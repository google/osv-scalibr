// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package cve2026140097 implements a SCALIBR detector for CVE-2026-140097
// (Vite network-exposed development server RCE).
package cve2026140097

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/detector"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagejson"
	"github.com/google/osv-scalibr/extractor/standalone/os/netports"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/semantic"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this detector.
	Name = "cve/cve-2026-140097"

	maxConfigFileBytes   = 2 << 20
	maxTotalConfigBytes  = 16 << 20
	maxConfigFilesRead   = 1024
	maxProjectRoots      = 4096
	maxProcPIDDirs       = 4096
	maxProcCmdlineBytes  = 64 << 10
	maxAncestorDepth     = 16
	maxHostValueBytes    = 64
	maxHostOrChain       = 64
	maxTSDeclHeaderBytes = 256
)

var (
	strictSemverRe = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+`)

	viteConfigCandidates = []string{
		"vite.config.js",
		"vite.config.ts",
		"vite.config.mjs",
		"vite.config.cjs",
		"vite.config.mts",
		"vite.config.cts",
	}

	// Note: string "false" is intentionally NOT safe here because Vite treats
	// string host values (e.g. server: { host: 'false' }) as bind hostnames,
	// whereas only boolean false disables network exposure.
	safeLoopbackHosts = map[string]bool{
		"":          true,
		"localhost": true,
		"127.0.0.1": true,
		"::1":       true,
		"[::1]":     true,
	}

	nonDevSubcommands = map[string]bool{
		"build":    true,
		"preview":  true,
		"optimize": true,
		"help":     true,
		"test":     true,
		"lint":     true,
		"check":    true,
		"fmt":      true,
		"pack":     true,
	}

	wrapperValueFlags = map[string]bool{
		"-r":                    true,
		"--require":             true,
		"--import":              true,
		"--loader":              true,
		"--experimental-loader": true,
		"--env-file":            true,
		"--conditions":          true,
		"-C":                    true,
		"--dir":                 true,
		"--prefix":              true,
		"-u":                    true,
	}

	viteValueFlags = map[string]bool{
		"-c":          true,
		"--config":    true,
		"--base":      true,
		"-l":          true,
		"--logLevel":  true,
		"-m":          true,
		"--mode":      true,
		"--port":      true,
		"--outDir":    true,
		"--assetsDir": true,
	}

	allowedProcBinaries = map[string]bool{
		"node":      true,
		"node.exe":  true,
		"nodejs":    true,
		"bun":       true,
		"bun.exe":   true,
		"deno":      true,
		"deno.exe":  true,
		"vite":      true,
		"vite.cmd":  true,
		"vite-plus": true,
		"vp":        true,
		"npm":       true,
		"npx":       true,
		"pnpm":      true,
		"yarn":      true,
	}

	commandWrapperTokens = map[string]bool{
		"env":       true,
		"cross-env": true,
		"dotenv":    true,
		"npx":       true,
		"pnpx":      true,
		"bunx":      true,
		"node":      true,
		"node.exe":  true,
		"nodejs":    true,
		"bun":       true,
		"bun.exe":   true,
		"deno":      true,
		"deno.exe":  true,
		"npm":       true,
		"pnpm":      true,
		"yarn":      true,
		"exec":      true,
		"run":       true,
		"dlx":       true,
	}

	// Nested Vite config sections that may contain unrelated server: { ... }
	// blocks (e.g. plugins, Vitest test config, preview).
	ignoredOuterBlocks = map[string]bool{
		"plugins": true,
		"test":    true,
		"preview": true,
		"build":   true,
	}
)

var (
	_ detector.Detector                   = (*Detector)(nil)
	_ detector.OptionalExtractorsProvider = (*Detector)(nil)
)

// Detector is a SCALIBR detector for CVE-2026-140097.
type Detector struct{}

// New returns a new CVE-2026-140097 detector.
func New(_ *cpb.PluginConfig) (detector.Detector, error) { return &Detector{}, nil }

// Name returns the unique name of the detector.
func (*Detector) Name() string { return Name }

// Version returns the detector version.
func (*Detector) Version() int { return 0 }

// Requirements declares RunningSystem: true because CVE-2026-140097 only
// triggers when a Vite dev server is actively exposed on the network; offline
// container image scans retain devDependencies without running Vite.
func (*Detector) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{RunningSystem: true}
}

// RequiredExtractors returns the package extractors required by the detector.
func (*Detector) RequiredExtractors() []string { return []string{packagejson.Name} }

// OptionalExtractors returns os/netports for cross-platform non-loopback
// listener detection on Linux, macOS, and Windows running hosts.
func (*Detector) OptionalExtractors() []string { return []string{netports.Name} }

// DetectedFinding returns generic vulnerability metadata for CVE-2026-140097.
func (*Detector) DetectedFinding() inventory.Finding { return newFinding(nil) }

type viteProject struct {
	pkgName     string
	version     string
	pkgLocation string
	projectRoot string
}

type viteInstallKey struct {
	root    string
	pkgName string
}

type viteInstallEntry struct {
	proj     viteProject
	isVuln   bool
	isDirect bool
}

type discoveredVite struct {
	installByRoot      map[viteInstallKey]viteInstallEntry
	vulnByFamily       map[string][]viteProject
	hasPatchedByFamily map[string]bool
}

type configExposure struct {
	exposed  bool
	evidence string
}

type liveHit struct {
	proj     viteProject
	hasProj  bool
	evidence string
}

type cliHostState int

const (
	cliHostUnset cliHostState = iota
	cliHostLoopback
	cliHostExposed
)

type configReader struct {
	fsys           scalibrfs.FS
	filesRead      int
	totalBytesRead int64
	cache          map[string]configExposure
}

// Scan checks a running system for a live, network-exposed vulnerable Vite or
// vite-plus dev server by correlating os/netports non-loopback listeners and
// Linux /proc processes against installed Vite packages and vite.config.*.
func (*Detector) Scan(ctx context.Context, scanRoot *scalibrfs.ScanRoot, px *packageindex.PackageIndex) (inventory.Finding, error) {
	if err := ctx.Err(); err != nil {
		return inventory.Finding{}, err
	}
	if scanRoot == nil || scanRoot.FS == nil || px == nil {
		return inventory.Finding{}, nil
	}

	disc := discoverProjects(px)
	if len(disc.vulnByFamily) == 0 {
		return inventory.Finding{}, nil
	}

	reader := &configReader{
		fsys:  scanRoot.FS,
		cache: make(map[string]configExposure),
	}

	var hits []liveHit
	// Signal 1 (cross-platform: Linux, macOS, Windows): os/netports reports
	// active non-loopback listening TCP sockets and their command lines.
	hits = append(hits, scanNetportsVite(ctx, px, disc)...)
	if err := ctx.Err(); err != nil {
		return inventory.Finding{}, err
	}

	// Signal 2 (Linux live hosts / GCE VMs): /proc/<pid>/cmdline + /proc/<pid>/cwd
	// catches both explicit `--host` CLI launches and bare `vite` processes whose
	// project vite.config.* binds server.host to a non-loopback interface.
	if !scanRoot.IsVirtual() {
		hits = append(hits, scanProcVite(ctx, scanRoot.FS, reader, disc)...)
	}
	if err := ctx.Err(); err != nil {
		return inventory.Finding{}, err
	}

	if len(hits) == 0 {
		return inventory.Finding{}, nil
	}

	// Group evidence per attributed project so dual netports + /proc hits for
	// the same live server merge cleanly without duplicate target lines.
	type groupKey struct {
		pkgName     string
		version     string
		projectRoot string
		hasProj     bool
	}
	type grouped struct {
		proj      viteProject
		hasProj   bool
		evidences []string
	}
	byKey := make(map[groupKey]*grouped)
	for _, h := range hits {
		key := groupKey{
			pkgName:     h.proj.pkgName,
			version:     h.proj.version,
			projectRoot: h.proj.projectRoot,
			hasProj:     h.hasProj,
		}
		g, exists := byKey[key]
		if !exists {
			g = &grouped{proj: h.proj, hasProj: h.hasProj}
			byKey[key] = g
		}
		g.evidences = append(g.evidences, h.evidence)
	}

	var instances []string
	for _, g := range byKey {
		slices.Sort(g.evidences)
		g.evidences = slices.Compact(g.evidences)
		if g.hasProj {
			instances = append(instances, fmt.Sprintf(
				"project=%s; package=%s@%s; location=%s; evidence=[%s]",
				displayRoot(g.proj.projectRoot), g.proj.pkgName, g.proj.version, g.proj.pkgLocation, strings.Join(g.evidences, ","),
			))
		} else {
			instances = append(instances, fmt.Sprintf(
				"package=%s@%s; evidence=[%s]",
				g.proj.pkgName, g.proj.version, strings.Join(g.evidences, ","),
			))
		}
	}
	slices.Sort(instances)
	return newFinding(&inventory.GenericFindingTargetDetails{
		Extra: strings.Join(instances, "\n"),
	}), nil
}

func newFinding(target *inventory.GenericFindingTargetDetails) inventory.Finding {
	finding := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID: &inventory.AdvisoryID{
				Publisher: "SCALIBR",
				Reference: "CVE-2026-140097",
			},
			Title: "CVE-2026-140097 - Vite Network-Exposed Dev Server RCE",
			Description: "Affected versions of Vite (4.0.0 to <6.4.6, 7.0.0 to <7.3.8, " +
				"8.0.0 to <8.1.7, 8.2.0 to <8.2.5, 8.3.0 to <8.3.7) and vite-plus (<1.5.1) " +
				"allow remote code execution and arbitrary file read when a running " +
				"development server is explicitly exposed on a non-loopback network interface.",
			Recommendation: "Upgrade vite to 6.4.6+, 7.3.8+, 8.1.7+, 8.2.5+, or 8.3.7+ " +
				"(or vite-plus to 1.5.1+), or stop exposing the dev server by removing " +
				"--host and binding server.host strictly to localhost/127.0.0.1.",
			Sev: inventory.SeverityCritical,
		},
	}
	if target != nil {
		finding.Target = target
	}
	return inventory.Finding{GenericFindings: []*inventory.GenericFinding{finding}}
}

func isVulnerableVersion(pkgName, rawVersion string) bool {
	verStr := strings.TrimSpace(strings.TrimPrefix(rawVersion, "v"))
	if !strictSemverRe.MatchString(verStr) {
		return false
	}
	ver, err := semantic.Parse(verStr, "npm")
	if err != nil {
		return false
	}
	switch pkgName {
	case "vite-plus":
		return cmpLT(ver, "1.5.1")
	case "vite":
		if cmpGE(ver, "4.0.0") && cmpLT(ver, "6.4.6") {
			return true
		}
		if cmpGE(ver, "7.0.0") && cmpLT(ver, "7.3.8") {
			return true
		}
		if cmpGE(ver, "8.0.0") && cmpLT(ver, "8.1.7") {
			return true
		}
		if cmpGE(ver, "8.2.0") && cmpLT(ver, "8.2.5") {
			return true
		}
		if cmpGE(ver, "8.3.0") && cmpLT(ver, "8.3.7") {
			return true
		}
	}
	return false
}

func cmpGE(v semantic.Version, target string) bool {
	c, err := v.CompareStr(target)
	return err == nil && c >= 0
}

func cmpLT(v semantic.Version, target string) bool {
	c, err := v.CompareStr(target)
	return err == nil && c < 0
}

func discoverProjects(px *packageindex.PackageIndex) *discoveredVite {
	var projects []viteProject
	seen := make(map[string]bool)
	installByRoot := make(map[viteInstallKey]viteInstallEntry)

	addProject := func(p viteProject) {
		if len(projects) >= maxProjectRoots {
			return
		}
		key := p.pkgName + "\x00" + p.version + "\x00" + p.projectRoot
		if seen[key] {
			return
		}
		seen[key] = true
		projects = append(projects, p)
	}

	for _, pkgName := range []string{"vite", "vite-plus"} {
		for _, pkg := range px.GetSpecific(pkgName, purl.TypeNPM) {
			loc := normalizeRelPath(pkg.Location.PathOrEmpty())
			if loc == "" || isIgnoredTestPath(loc) {
				continue
			}
			// Ignore transitive nested copies inside unrelated plugins
			// (e.g. app/node_modules/some-plugin/node_modules/vite/package.json)
			// so they neither FP a patched app nor mask a vulnerable direct install.
			root, isDirect, ok := directViteInstallRoot(loc, pkgName)
			if !ok {
				continue
			}
			vuln := isVulnerableVersion(pkgName, pkg.Version)
			key := viteInstallKey{root: root, pkgName: pkgName}
			var proj viteProject
			if vuln {
				proj = viteProject{
					pkgName:     pkgName,
					version:     pkg.Version,
					pkgLocation: loc,
					projectRoot: root,
				}
			}
			candidate := viteInstallEntry{proj: proj, isVuln: vuln, isDirect: isDirect}
			if existing, exists := installByRoot[key]; !exists || shouldReplaceInstall(existing, candidate) {
				installByRoot[key] = candidate
			}
			if vuln {
				addProject(proj)
			}
		}
	}

	slices.SortFunc(projects, func(a, b viteProject) int {
		if a.projectRoot != b.projectRoot {
			return strings.Compare(a.projectRoot, b.projectRoot)
		}
		return strings.Compare(a.pkgLocation, b.pkgLocation)
	})

	vulnByFamily := make(map[string][]viteProject)
	for _, p := range projects {
		// Skip vulnerable .pnpm copies overridden by a direct patched install in the same root.
		if entry, ok := installByRoot[viteInstallKey{root: p.projectRoot, pkgName: p.pkgName}]; ok && !entry.isVuln {
			continue
		}
		vulnByFamily[p.pkgName] = append(vulnByFamily[p.pkgName], p)
	}
	hasPatchedByFamily := make(map[string]bool)
	for key, entry := range installByRoot {
		if !entry.isVuln {
			hasPatchedByFamily[key.pkgName] = true
		}
	}
	return &discoveredVite{
		installByRoot:      installByRoot,
		vulnByFamily:       vulnByFamily,
		hasPatchedByFamily: hasPatchedByFamily,
	}
}

func shouldReplaceInstall(existing, candidate viteInstallEntry) bool {
	if candidate.isDirect != existing.isDirect {
		return candidate.isDirect
	}
	if candidate.isVuln != existing.isVuln {
		return candidate.isVuln
	}
	return candidate.isVuln && candidate.proj.pkgLocation < existing.proj.pkgLocation
}

// resolveProjectForDir resolves a runtime working directory or project root to
// its nearest ancestor direct Vite installation for the matching package family
// (hoisted monorepo support).
func resolveProjectForDir(dir, pkgName string, installByRoot map[viteInstallKey]viteInstallEntry) (viteProject, bool, bool) {
	for _, anc := range ancestorDirs(dir) {
		entry, ok := installByRoot[viteInstallKey{root: anc, pkgName: pkgName}]
		if !ok {
			continue
		}
		if !entry.isVuln {
			return viteProject{}, false, true
		}
		proj := entry.proj
		proj.projectRoot = dir
		return proj, true, true
	}
	return viteProject{}, false, false
}

// directViteInstallRoot extracts the owning project root for a direct Vite
// installation (`<root>/node_modules/<pkg>/package.json`, isDirect=true) or
// pnpm store copy (`<root>/node_modules/.pnpm/<pkg>@.../node_modules/<pkg>/package.json`,
// isDirect=false), rejecting transitive nested copies under another dependency.
func directViteInstallRoot(loc, pkgName string) (string, bool, bool) {
	nmIdx := strings.Index(loc, "/node_modules/")
	var root, rest string
	if nmIdx >= 0 {
		root = loc[:nmIdx]
		rest = loc[nmIdx+len("/node_modules/"):]
	} else if after, ok := strings.CutPrefix(loc, "node_modules/"); ok {
		root = ""
		rest = after
	} else {
		return "", false, false
	}

	if rest == pkgName+"/package.json" {
		return root, true, true
	}
	if strings.HasPrefix(rest, ".pnpm/"+pkgName+"@") && strings.HasSuffix(rest, "/node_modules/"+pkgName+"/package.json") {
		return root, false, true
	}
	return "", false, false
}

// binaryRootFromViteToken extracts the owning project root from an executable
// path such as `/srv/app/node_modules/.bin/vite` or
// `C:\Users\dev\app\node_modules\vite\bin\vite.js`.
func binaryRootFromViteToken(rawTok string) (string, bool) {
	norm := normalizeRelPath(rawTok)
	if norm == "" {
		return "", false
	}
	nmIdx := strings.Index(norm, "/node_modules/")
	if nmIdx >= 0 {
		return norm[:nmIdx], true
	}
	if strings.HasPrefix(norm, "node_modules/") {
		return "", true
	}
	return "", false
}

func scanNetportsVite(ctx context.Context, px *packageindex.PackageIndex, disc *discoveredVite) []liveHit {
	var hits []liveHit
	for _, pkg := range px.GetAllOfType("") {
		if ctx.Err() != nil {
			break
		}
		meta, ok := pkg.Metadata.(*netports.Metadata)
		if !ok || meta == nil || strings.TrimSpace(meta.Cmdline) == "" {
			continue
		}
		tokens := tokenizeShellArgs(meta.Cmdline)
		if len(tokens) == 0 || !allowedProcBinaries[strings.ToLower(path.Base(normalizeSlash(tokens[0])))] {
			continue
		}
		viteTok, isDev, hostState := parseViteCLIArgs(tokens)
		if !isDev || hostState == cliHostLoopback {
			continue
		}
		pkgFamily := vitePackageFamily(viteTok)
		proto := strings.ToLower(strings.TrimSpace(meta.Protocol))
		if proto == "" {
			proto = "tcp"
		}
		ev := fmt.Sprintf("netport=%s/%d", proto, meta.Port)

		if root, hasRoot := binaryRootFromViteToken(viteTok); hasRoot {
			if proj, isVuln, known := resolveProjectForDir(root, pkgFamily, disc.installByRoot); known && isVuln {
				hits = append(hits, liveHit{proj: proj, hasProj: true, evidence: ev})
			}
			continue
		}
		// Without an attributable project root in cmdline, emit only when all
		// discovered installations for this package family are vulnerable.
		if !disc.hasPatchedByFamily[pkgFamily] && len(disc.vulnByFamily[pkgFamily]) > 0 {
			hits = append(hits, liveHit{proj: disc.vulnByFamily[pkgFamily][0], hasProj: false, evidence: ev})
		}
	}
	return hits
}

func scanProcVite(ctx context.Context, fsys scalibrfs.FS, reader *configReader, disc *discoveredVite) []liveHit {
	// Require fs.ReadLinkFS so /proc verification fails closed on wrapped FS
	// implementations without falling back to unconfined host os.Readlink.
	rlfs, ok := fsys.(fs.ReadLinkFS)
	if !ok {
		return nil
	}
	procInfo, err := rlfs.Lstat("proc")
	if err != nil || !procInfo.IsDir() || procInfo.Mode()&fs.ModeSymlink != 0 {
		return nil
	}
	entries, err := fsys.ReadDir("proc")
	if err != nil {
		return nil
	}

	var hits []liveHit
	count := 0
	for _, entry := range entries {
		if ctx.Err() != nil || count >= maxProcPIDDirs {
			break
		}
		name := entry.Name()
		if !entry.IsDir() || !isNumericPID(name) {
			continue
		}
		count++
		data, ok := readProcCmdline(rlfs, fsys, path.Join("proc", name, "cmdline"))
		if !ok || len(data) == 0 {
			continue
		}
		parts := bytes.Split(bytes.TrimRight(data, "\x00"), []byte{0})
		var argv []string
		for _, p := range parts {
			if len(p) > 0 {
				argv = append(argv, string(p))
			}
		}
		if len(argv) == 0 || !allowedProcBinaries[strings.ToLower(path.Base(normalizeSlash(argv[0])))] {
			continue
		}
		viteTok, isDev, hostState := parseViteCLIArgs(argv)
		if !isDev || hostState == cliHostLoopback {
			continue
		}
		pkgFamily := vitePackageFamily(viteTok)

		pkgRoot, cfgRoot, hasRoot := resolveProcRoots(rlfs, name, viteTok, pkgFamily, disc.installByRoot)
		if hasRoot {
			proj, isVuln, known := resolveProjectForDir(pkgRoot, pkgFamily, disc.installByRoot)
			if !known || !isVuln {
				continue
			}
			proj.projectRoot = cfgRoot
			if hostState == cliHostExposed {
				hits = append(hits, liveHit{proj: proj, hasProj: true, evidence: "proc=" + name + "(--host)"})
				continue
			}
			// Bare `vite` (no --host CLI flag) is still network-exposed if the
			// running project's vite.config.* sets server.host to non-loopback.
			if cfgExp := reader.checkProjectConfig(ctx, cfgRoot); cfgExp.exposed {
				hits = append(hits, liveHit{
					proj:     proj,
					hasProj:  true,
					evidence: "proc=" + name + "(" + cfgExp.evidence + ")",
				})
			}
			continue
		}

		if hostState == cliHostExposed && !disc.hasPatchedByFamily[pkgFamily] && len(disc.vulnByFamily[pkgFamily]) > 0 {
			hits = append(hits, liveHit{
				proj:     disc.vulnByFamily[pkgFamily][0],
				hasProj:  false,
				evidence: "proc=" + name + "(--host)",
			})
		}
	}
	return hits
}

func (r *configReader) checkProjectConfig(ctx context.Context, projectRoot string) configExposure {
	if cached, ok := r.cache[projectRoot]; ok {
		return cached
	}
	var res configExposure
	for _, cfgName := range viteConfigCandidates {
		if ctx.Err() != nil {
			break
		}
		cfgPath := joinRel(projectRoot, cfgName)
		data, ok := r.readBounded(ctx, cfgPath)
		if !ok {
			continue
		}
		if hostVal, exposed := detectExposedServerHost(string(data)); exposed {
			res.exposed = true
			res.evidence = "config=" + cfgPath + ":server.host=" + sanitizeHostForExtra(hostVal)
			break
		}
	}
	r.cache[projectRoot] = res
	return res
}

func (r *configReader) readBounded(ctx context.Context, relPath string) ([]byte, bool) {
	if ctx.Err() != nil || r.filesRead >= maxConfigFilesRead || r.totalBytesRead >= maxTotalConfigBytes {
		return nil, false
	}
	if relPath == "" || !fs.ValidPath(relPath) {
		return nil, false
	}
	info, err := r.fsys.Stat(relPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxConfigFileBytes {
		return nil, false
	}
	if r.totalBytesRead+info.Size() > maxTotalConfigBytes {
		return nil, false
	}
	f, err := r.fsys.Open(relPath)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	remaining := min(maxConfigFileBytes, maxTotalConfigBytes-r.totalBytesRead)
	data, err := io.ReadAll(io.LimitReader(f, remaining))
	if err != nil {
		return nil, false
	}
	r.filesRead++
	r.totalBytesRead += int64(len(data))
	return data, true
}

// resolveProcRoots resolves the executing Vite package root (pkgRoot) and the
// config/working directory (cfgRoot) for a Linux /proc/<pid> process. Explicit
// node_modules/ paths in viteTok take precedence for package attribution so
// /proc/<pid>/cwd never misattributes Vite versions across workspace dirs;
// /proc/<pid>/cwd is used for vite.config.* lookup and as the package fallback
// for bare/global binaries without node_modules/ in viteTok.
func resolveProcRoots(rlfs fs.ReadLinkFS, pid, viteTok, pkgFamily string, installByRoot map[viteInstallKey]viteInstallEntry) (string, string, bool) {
	var normCwd string
	if cwd, err := rlfs.ReadLink(path.Join("proc", pid, "cwd")); err == nil && cwd != "" {
		normCwd = normalizeRelPath(cwd)
	}
	normTok := normalizeSlash(viteTok)
	if strings.Contains(normTok, "node_modules/") {
		candidate := normTok
		if normCwd != "" && !strings.HasPrefix(normTok, "/") {
			candidate = joinRel(normCwd, normTok)
		}
		if r, ok := binaryRootFromViteToken(candidate); ok {
			if normCwd != "" {
				return r, normCwd, true
			}
			return r, r, true
		}
		return "", "", false
	}
	if normCwd != "" {
		if _, _, known := resolveProjectForDir(normCwd, pkgFamily, installByRoot); known {
			return normCwd, normCwd, true
		}
	}
	return "", "", false
}

func readProcCmdline(rlfs fs.ReadLinkFS, fsys scalibrfs.FS, relPath string) ([]byte, bool) {
	if relPath == "" || !fs.ValidPath(relPath) {
		return nil, false
	}
	// Guard with Lstat + IsRegular (without rejecting Size() == 0, which real
	// Linux procfs reports) so a FIFO or symlink decoy in an unpacked rootfs
	// never blocks or escapes.
	info, err := rlfs.Lstat(relPath)
	if err != nil || !info.Mode().IsRegular() {
		return nil, false
	}
	f, err := fsys.Open(relPath)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxProcCmdlineBytes))
	if err != nil {
		return nil, false
	}
	return data, true
}

func ancestorDirs(start string) []string {
	var dirs []string
	cur := start
	for range maxAncestorDepth {
		dirs = append(dirs, cur)
		if cur == "" || cur == "." {
			break
		}
		parent := path.Dir(cur)
		if parent == "." {
			parent = ""
		}
		if parent == cur {
			break
		}
		cur = parent
	}
	return dirs
}

// detectExposedServerHost parses JS/TS Vite config source after stripping comments
// and skipping regex literals, locating root-level config `server: { ... }`
// blocks (skipping nested blocks inside plugins/test/preview/interfaces/types)
// and checking whether `host` binds a non-loopback interface.
func detectExposedServerHost(src string) (string, bool) {
	cleaned := stripJSComments(src)
	pos := 0
	for pos < len(cleaned) {
		braceIdx, ok := findTopLevelServerBlock(cleaned, pos)
		if !ok {
			return "", false
		}
		endIdx, ok := findMatchingBrace(cleaned, braceIdx)
		if !ok {
			return "", false
		}
		block := cleaned[braceIdx+1 : endIdx]
		if hostVal, exposed := extractTopLevelHost(block); exposed {
			return hostVal, true
		}
		pos = endIdx + 1
	}
	return "", false
}

// stripJSComments removes // and /* */ comments while preserving quoted strings
// and JavaScript regex literals (/.../flags) so slashes or quotes inside regex
// literals never corrupt comment stripping or brace matching.
func stripJSComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	i := 0
	prevKind := tokStart
	for i < len(src) {
		ch := src[i]
		if ch == '\'' || ch == '"' || ch == '`' {
			end := skipQuotedString(src, i)
			b.WriteString(src[i:end])
			i = end
			prevKind = tokValue
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '/' {
			i += 2
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		}
		if ch == '/' && i+1 < len(src) && src[i+1] == '*' {
			i += 2
			for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			if i+1 < len(src) {
				i += 2
			}
			b.WriteByte(' ')
			continue
		}
		if ch == '/' && prevKind == tokExpectExpr {
			// Replace regex literal body with a benign placeholder so quotes or
			// braces inside the regex never confuse downstream scanning.
			end := skipRegexLiteral(src, i)
			b.WriteString(" 0 ")
			i = end
			prevKind = tokValue
			continue
		}
		if isIdentStart(ch) {
			start := i
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			ident := src[start:i]
			b.WriteString(ident)
			switch ident {
			case "return", "case", "typeof", "void", "delete", "in", "of", "new", "throw", "yield", "await":
				prevKind = tokExpectExpr
			default:
				prevKind = tokValue
			}
			continue
		}
		b.WriteByte(ch)
		if !isSpace(ch) {
			switch ch {
			case ')', ']', '}':
				prevKind = tokValue
			case '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
				prevKind = tokValue
			default:
				prevKind = tokExpectExpr
			}
		}
		i++
	}
	return b.String()
}

type lexPrevKind int

const (
	tokStart lexPrevKind = iota
	tokExpectExpr
	tokValue
)

func skipRegexLiteral(src string, start int) int {
	i := start + 1
	inClass := false
	for i < len(src) {
		ch := src[i]
		if ch == '\n' {
			return i
		}
		if ch == '\\' && i+1 < len(src) {
			i += 2
			continue
		}
		if ch == '[' {
			inClass = true
			i++
			continue
		}
		if ch == ']' && inClass {
			inClass = false
			i++
			continue
		}
		if ch == '/' && !inClass {
			i++
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			return i
		}
		i++
	}
	return len(src)
}

// findTopLevelServerBlock locates a `server: { ... }` (or `"server": { ... }`)
// property inside a Vite config object while skipping nested plugin/test/preview
// blocks and TypeScript interface/type declarations in linear O(N) time.
func findTopLevelServerBlock(src string, start int) (int, bool) {
	i := start
	for i < len(src) {
		ch := src[i]
		if ch == '\'' || ch == '"' || ch == '`' {
			key, end := readQuotedKey(src, i)
			if key == "server" {
				if braceIdx, ok := matchColonOpenBrace(src, end); ok {
					return braceIdx, true
				}
			} else if ignoredOuterBlocks[key] {
				if next := skipIgnoredPropertyValue(src, end); next > end {
					i = next
					continue
				}
			}
			i = end
			continue
		}
		if isIdentStart(ch) {
			tokStart := i
			for i < len(src) && isIdentPart(src[i]) {
				i++
			}
			ident := src[tokStart:i]
			// Skip TypeScript `interface Foo { ... }` and `type Foo = { ... }`
			// declarations completely (advancing to EOF if unclosed).
			if (ident == "interface" || ident == "type") && (tokStart == 0 || !isPropertyAccessPrev(src, tokStart)) {
				if next := skipTSTypeOrInterfaceBlock(src, i, ident == "type"); next > i {
					i = next
					continue
				}
			}
			if ignoredOuterBlocks[ident] && (tokStart == 0 || !isPropertyAccessPrev(src, tokStart)) {
				if next := skipIgnoredPropertyValue(src, i); next > i {
					i = next
					continue
				}
			}
			if ident == "server" && (tokStart == 0 || !isPropertyAccessPrev(src, tokStart)) {
				if braceIdx, ok := matchColonOpenBrace(src, i); ok {
					return braceIdx, true
				}
			}
			continue
		}
		i++
	}
	return 0, false
}

func readQuotedKey(src string, idx int) (string, int) {
	end := skipQuotedString(src, idx)
	if end <= idx+1 {
		return "", end
	}
	return src[idx+1 : end-1], end
}

func matchColonOpenBrace(src string, idx int) (int, bool) {
	j := skipSpaces(src, idx)
	if j < len(src) && src[j] == ':' {
		k := skipSpaces(src, j+1)
		if k < len(src) && src[k] == '{' {
			return k, true
		}
	}
	return 0, false
}

// skipIgnoredPropertyValue advances past a `{...}` or `[...]` value; if the
// opening delimiter is unclosed, it advances to len(src) to prevent O(N^2) rescans.
func skipIgnoredPropertyValue(src string, idx int) int {
	j := skipSpaces(src, idx)
	if j >= len(src) || src[j] != ':' {
		return idx
	}
	k := skipSpaces(src, j+1)
	if k >= len(src) {
		return idx
	}
	if src[k] == '{' {
		if end, ok := findMatchingBrace(src, k); ok {
			return end + 1
		}
		return len(src)
	}
	if src[k] == '[' {
		if end, ok := findMatchingDelimiter(src, k, '[', ']'); ok {
			return end + 1
		}
		return len(src)
	}
	return idx
}

func skipTSTypeOrInterfaceBlock(src string, idx int, requireEquals bool) int {
	j := idx
	limit := min(len(src), idx+maxTSDeclHeaderBytes)
	sawEquals := !requireEquals
	for j < limit && src[j] != '{' && src[j] != ';' && src[j] != '\n' {
		if src[j] == '=' {
			sawEquals = true
		}
		j++
	}
	if sawEquals && j < limit && src[j] == '{' {
		if end, ok := findMatchingBrace(src, j); ok {
			return end + 1
		}
		return len(src)
	}
	return idx
}

func isPropertyAccessPrev(src string, idx int) bool {
	j := idx - 1
	for j >= 0 && isSpace(src[j]) {
		j--
	}
	return j >= 0 && src[j] == '.'
}

func findMatchingBrace(src string, openIdx int) (int, bool) {
	return findMatchingDelimiter(src, openIdx, '{', '}')
}

func findMatchingDelimiter(src string, openIdx int, openCh, closeCh byte) (int, bool) {
	depth := 0
	for i := openIdx; i < len(src); i++ {
		if src[i] == '\'' || src[i] == '"' || src[i] == '`' {
			i = skipQuotedString(src, i) - 1
			continue
		}
		switch src[i] {
		case openCh:
			depth++
		case closeCh:
			depth--
			if depth == 0 {
				return i, true
			}
		}
	}
	return 0, false
}

func extractTopLevelHost(block string) (string, bool) {
	depth := 0
	i := 0
	lastVal := ""
	lastExposed := false
	for i < len(block) {
		ch := block[i]
		if ch == '\'' || ch == '"' || ch == '`' {
			if depth == 0 {
				key, end := readQuotedKey(block, i)
				if key == "host" {
					j := skipSpaces(block, end)
					if j < len(block) && block[j] == ':' {
						valStart := skipSpaces(block, j+1)
						if val, exposed, recognized := parseHostExpression(block, valStart); recognized {
							lastVal = val
							lastExposed = exposed
						}
					}
				}
				i = end
				continue
			}
			i = skipQuotedString(block, i)
			continue
		}
		if ch == '{' || ch == '[' || ch == '(' {
			depth++
			i++
			continue
		}
		if ch == '}' || ch == ']' || ch == ')' {
			depth--
			i++
			continue
		}
		if depth == 0 && isIdentStart(ch) {
			tokStart := i
			for i < len(block) && isIdentPart(block[i]) {
				i++
			}
			if block[tokStart:i] == "host" {
				j := skipSpaces(block, i)
				if j < len(block) && block[j] == ':' {
					valStart := skipSpaces(block, j+1)
					if val, exposed, recognized := parseHostExpression(block, valStart); recognized {
						lastVal = val
						lastExposed = exposed
					}
				}
			}
			continue
		}
		i++
	}
	return lastVal, lastExposed
}

// parseHostExpression iteratively evaluates literal and fallback host
// expressions (`true`, `false`, `'0.0.0.0'`, `false || '0.0.0.0'`, and
// `process.env.HOST || '0.0.0.0'` / `?? '0.0.0.0'`) with a strict iteration cap.
func parseHostExpression(src string, start int) (string, bool, bool) {
	idx := start
	for range maxHostOrChain {
		if idx >= len(src) {
			return "", false, false
		}
		if strings.HasPrefix(src[idx:], "true") && (idx+4 == len(src) || !isIdentPart(src[idx+4])) {
			if isHostExprTerminator(src, idx+4) {
				return "true", true, true
			}
			return "", false, false
		}
		if strings.HasPrefix(src[idx:], "false") && (idx+5 == len(src) || !isIdentPart(src[idx+5])) {
			after := skipSpaces(src, idx+5)
			if after+1 < len(src) && ((src[after] == '|' && src[after+1] == '|') || (src[after] == '?' && src[after+1] == '?')) {
				idx = skipSpaces(src, after+2)
				continue
			}
			if isHostExprTerminator(src, idx+5) {
				return "false", false, true
			}
			return "", false, false
		}
		if src[idx] == '\'' || src[idx] == '"' || src[idx] == '`' {
			end := skipQuotedString(src, idx)
			if end <= idx+1 || !isHostExprTerminator(src, end) {
				return "", false, false
			}
			raw := strings.TrimSpace(src[idx+1 : end-1])
			if strings.Contains(raw, "${") {
				return "", false, false
			}
			return raw, isExposedHostString(raw), true
		}
		// Support env-var fallback patterns such as `process.env.HOST || '0.0.0.0'`
		// or `env.VITE_HOST ?? true` without matching ternary expressions.
		if isIdentStart(src[idx]) {
			end := skipMemberAccessExpr(src, idx)
			after := skipSpaces(src, end)
			if after+1 < len(src) && ((src[after] == '|' && src[after+1] == '|') || (src[after] == '?' && src[after+1] == '?')) {
				idx = skipSpaces(src, after+2)
				continue
			}
		}
		return "", false, false
	}
	return "", false, false
}

func skipMemberAccessExpr(src string, start int) int {
	i := start
	for i < len(src) {
		if !isIdentStart(src[i]) {
			break
		}
		for i < len(src) && isIdentPart(src[i]) {
			i++
		}
		if i < len(src) && src[i] == '.' {
			i++
			continue
		}
		break
	}
	return i
}

func isHostExprTerminator(src string, idx int) bool {
	j := idx
	for j < len(src) && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r') {
		j++
	}
	if j >= len(src) {
		return true
	}
	switch src[j] {
	case ',', '}', ';', '\n':
		return true
	}
	// Allow TypeScript `as const` / `as string` assertions.
	if strings.HasPrefix(src[j:], "as ") || strings.HasPrefix(src[j:], "as\t") {
		return true
	}
	return false
}

func isExposedHostString(raw string) bool {
	lower := strings.ToLower(strings.TrimSpace(raw))
	if safeLoopbackHosts[lower] {
		return false
	}
	trimmedBrackets := strings.TrimSuffix(strings.TrimPrefix(lower, "["), "]")
	if addr, err := netip.ParseAddr(trimmedBrackets); err == nil {
		return !addr.Unmap().IsLoopback()
	}
	return true
}

func sanitizeHostForExtra(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw) && b.Len() < maxHostValueBytes; i++ {
		ch := raw[i]
		if ch >= 0x20 && ch <= 0x7e && ch != ')' && ch != ',' && ch != ';' {
			b.WriteByte(ch)
		}
	}
	if b.Len() == 0 {
		return "exposed"
	}
	return b.String()
}

func vitePackageFamily(tok string) string {
	switch strings.ToLower(path.Base(normalizeSlash(tok))) {
	case "vite-plus", "vp":
		return "vite-plus"
	case "vite", "vite.js", "vite.cmd":
		return "vite"
	default:
		return ""
	}
}

func isViteBinaryToken(tok string) bool {
	return vitePackageFamily(tok) != ""
}

func isEnvAssignment(tok string) bool {
	eq := strings.IndexByte(tok, '=')
	if eq <= 0 {
		return false
	}
	for i := range eq {
		if !isIdentPart(tok[i]) {
			return false
		}
	}
	return true
}

// findViteCommandIndex returns the index of the vite binary token only when it
// appears in command position (after optional KEY=VAL assignments and known
// JS/shell execution wrappers), avoiding FPs on `grep vite --host`.
func findViteCommandIndex(tokens []string) int {
	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if isEnvAssignment(tok) {
			i++
			continue
		}
		if isViteBinaryToken(tok) {
			return i
		}
		base := strings.ToLower(path.Base(normalizeSlash(tok)))
		if commandWrapperTokens[base] {
			i++
			for i < len(tokens) && strings.HasPrefix(tokens[i], "-") {
				flagTok := tokens[i]
				if flagTok == "--" {
					i++
					break
				}
				i++
				if wrapperValueFlags[flagTok] && i < len(tokens) {
					i++
				}
			}
			continue
		}
		return -1
	}
	return -1
}

// parseViteCLIArgs classifies a command line as a Vite dev server invocation
// (rejecting build/preview/optimize/help subcommands) and returns any explicit
// CLI `--host` / `--no-host` override state.
func parseViteCLIArgs(tokens []string) (string, bool, cliHostState) {
	viteIdx := findViteCommandIndex(tokens)
	if viteIdx < 0 {
		return "", false, cliHostUnset
	}
	args := tokens[viteIdx+1:]
	hostState := cliHostUnset
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--no-host" {
			hostState = cliHostLoopback
			continue
		}
		if arg == "--host" {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") && !nonDevSubcommands[args[i+1]] {
				val := args[i+1]
				i++
				if strings.EqualFold(val, "true") || (!strings.EqualFold(val, "false") && isExposedHostString(val)) {
					hostState = cliHostExposed
				} else {
					hostState = cliHostLoopback
				}
			} else {
				hostState = cliHostExposed
			}
			continue
		}
		if val, ok := strings.CutPrefix(arg, "--host="); ok {
			if strings.EqualFold(val, "true") || (!strings.EqualFold(val, "false") && isExposedHostString(val)) {
				hostState = cliHostExposed
			} else {
				hostState = cliHostLoopback
			}
			continue
		}
		if viteValueFlags[arg] {
			i++
			continue
		}
		if !strings.HasPrefix(arg, "-") && nonDevSubcommands[arg] {
			return "", false, cliHostUnset
		}
	}
	return tokens[viteIdx], true, hostState
}

func isNumericPID(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func tokenizeShellArgs(segment string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(segment); i++ {
		ch := segment[i]
		if quote != 0 {
			// Only unescape \" inside double quotes so Windows backslash paths
			// such as `"C:\Program Files\nodejs\node.exe"` remain intact.
			if ch == '\\' && quote == '"' && i+1 < len(segment) && segment[i+1] == '"' {
				i++
				cur.WriteByte('"')
				continue
			}
			if ch == quote {
				quote = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			inTok = true
			continue
		}
		if isSpace(ch) {
			if inTok {
				tokens = append(tokens, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(ch)
		inTok = true
	}
	if inTok {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func skipQuotedString(src string, idx int) int {
	quote := src[idx]
	i := idx + 1
	for i < len(src) {
		if src[i] == '\\' && i+1 < len(src) {
			i += 2
			continue
		}
		if src[i] == quote {
			return i + 1
		}
		i++
	}
	return len(src)
}

func skipSpaces(src string, idx int) int {
	for idx < len(src) && isSpace(src[idx]) {
		idx++
	}
	return idx
}

func isSpace(ch byte) bool {
	return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n'
}

func isIdentStart(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_' || ch == '$'
}

func isIdentPart(ch byte) bool {
	return isIdentStart(ch) || (ch >= '0' && ch <= '9')
}

func normalizeSlash(raw string) string {
	return strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
}

func normalizeRelPath(raw string) string {
	cleaned := normalizeSlash(raw)
	// Strip Windows drive prefixes such as `C:/` so os/netports Windows cmdlines
	// match packageindex relative paths cleanly.
	if len(cleaned) >= 3 && ((cleaned[0] >= 'a' && cleaned[0] <= 'z') || (cleaned[0] >= 'A' && cleaned[0] <= 'Z')) && cleaned[1] == ':' && cleaned[2] == '/' {
		cleaned = cleaned[3:]
	}
	cleaned = strings.TrimPrefix(cleaned, "/")
	cleaned = path.Clean(cleaned)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func isIgnoredTestPath(relPath string) bool {
	padded := "/" + strings.ToLower(relPath) + "/"
	return strings.Contains(padded, "/testdata/") || strings.Contains(padded, "/__tests__/")
}

func joinRel(dir, elem string) string {
	if dir == "" || dir == "." {
		return elem
	}
	return path.Join(dir, elem)
}

func displayRoot(dir string) string {
	if dir == "" {
		return "."
	}
	return dir
}
