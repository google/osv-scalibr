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

// Package cve2026145650 implements a SCALIBR detector for CVE-2026-145650
// (pnpm v12 global virtual store path traversal).
package cve2026145650

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/detector"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagejson"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/semantic"
	"gopkg.in/yaml.v3"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this detector.
	Name = "cve/cve-2026-145650"

	minAffectedVersion = "12.0.0"
	firstFixedVersion  = "12.10.0"

	maxConfigFileBytes  = 2 << 20
	maxTotalConfigBytes = 16 << 20
	maxConfigFilesRead  = 2048
	maxPasswdBytes      = 1 << 20
	maxHomeDirEntries   = 256
	maxProbedAncestors  = 1024
	maxProjectRoots     = 4096
	maxAncestorDepth    = 32
)

var (
	strictSemverRe     = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+`)
	homebrewRevisionRe = regexp.MustCompile(`^([0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)_[0-9]+$`)

	_ detector.Detector = (*Detector)(nil)
)

// Detector is a SCALIBR detector for CVE-2026-145650.
type Detector struct{}

// New returns a new CVE-2026-145650 detector.
func New(_ *cpb.PluginConfig) (detector.Detector, error) { return &Detector{}, nil }

// Name returns the unique name of the detector.
func (*Detector) Name() string { return Name }

// Version returns the detector version.
func (*Detector) Version() int { return 0 }

// Requirements returns the scanning environment capabilities required by the detector.
func (*Detector) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// RequiredExtractors returns the package extractors required by the detector.
// Homebrew (os/homebrew, OSUnix) and pnpm-lockfile packages are consumed
// passively from PackageIndex when present so cross-OS and ExplicitPlugins
// scans never fail capability validation.
func (*Detector) RequiredExtractors() []string { return []string{packagejson.Name} }

// DetectedFinding returns generic vulnerability metadata for CVE-2026-145650.
func (*Detector) DetectedFinding() inventory.Finding { return newFinding(nil) }

type gvsState int

const (
	gvsUnset gvsState = iota
	gvsDisabled
	gvsEnabled
)

type parsedYAMLSettings struct {
	exists                   bool
	configPath               string
	hasEnableGVS             bool
	enableGVS                bool
	virtualStoreType         string
	virtualStoreTypeProvided bool
}

type gvsDecision struct {
	state      gvsState
	configPath string
	setting    string
}

type pnpmInstallation struct {
	version  string
	location string
	isGlobal bool
}

// pnpmYAMLConfig matches the camelCase settings empirically honored by pnpm v12
// in pnpm-workspace.yaml and ~/.config/pnpm/config.yaml. pnpm v12 ignores
// legacy .npmrc keys and kebab-case YAML keys for global virtual store.
type pnpmYAMLConfig struct {
	EnableGlobalVirtualStore *bool  `yaml:"enableGlobalVirtualStore"`
	VirtualStoreType         string `yaml:"virtualStoreType"`
}

type rootPackageJSON struct {
	PackageManager string `json:"packageManager"`
}

type pkgManagerResult struct {
	hasField bool
	isPnpm   bool
	version  string
}

type scanState struct {
	fsys             scalibrfs.FS
	yamlCache        map[string]parsedYAMLSettings
	pkgMgrCache      map[string]pkgManagerResult
	filesRead        int
	totalBytesRead   int64
	systemGlobalPnpm pnpmInstallation
	hasSystemGlobal  bool
	userGlobalPnpms  map[string]pnpmInstallation
	localPnpms       map[string]pnpmInstallation
}

// Scan checks scanRoot and px for vulnerable pnpm v12 installations with global
// virtual store enabled via pnpm-workspace.yaml or user pnpm config.yaml.
func (*Detector) Scan(ctx context.Context, scanRoot *scalibrfs.ScanRoot, px *packageindex.PackageIndex) (inventory.Finding, error) {
	if err := ctx.Err(); err != nil {
		return inventory.Finding{}, err
	}
	if scanRoot == nil || scanRoot.FS == nil || px == nil {
		return inventory.Finding{}, nil
	}

	st := &scanState{
		fsys:            scanRoot.FS,
		yamlCache:       make(map[string]parsedYAMLSettings),
		pkgMgrCache:     make(map[string]pkgManagerResult),
		userGlobalPnpms: make(map[string]pnpmInstallation),
		localPnpms:      make(map[string]pnpmInstallation),
	}

	homes := st.discoverHomeDirs(ctx, px)
	if err := ctx.Err(); err != nil {
		return inventory.Finding{}, err
	}
	st.indexPnpmInstallations(px, homes)
	if err := ctx.Err(); err != nil {
		return inventory.Finding{}, err
	}

	projectRoots := discoverProjectRoots(px)
	userSettings := st.evaluateUserConfigs(ctx, homes)
	if err := ctx.Err(); err != nil {
		return inventory.Finding{}, err
	}

	var instances []string
	homesWithPnpmProjects := make(map[string]bool)
	for _, projectRoot := range projectRoots {
		if err := ctx.Err(); err != nil {
			return inventory.Finding{}, err
		}
		pnpmInst, ok := st.resolveProjectPnpm(ctx, projectRoot)
		if !ok {
			continue
		}
		for homeDir := range userSettings {
			if projectRoot == homeDir || strings.HasPrefix(projectRoot, homeDir+"/") {
				homesWithPnpmProjects[homeDir] = true
			}
		}
		decision := st.evaluateProjectGVS(ctx, projectRoot, userSettings)
		if decision.state != gvsEnabled {
			continue
		}
		instances = append(instances, formatInstance(projectRoot, pnpmInst, decision))
	}

	// Report standalone vulnerable user global configs for homes without
	// overriding pnpm projects, even when other projects already matched.
	instances = append(instances, st.evaluateStandaloneUserGVS(userSettings, homesWithPnpmProjects)...)

	if len(instances) == 0 {
		return inventory.Finding{}, nil
	}
	slices.Sort(instances)
	instances = slices.Compact(instances)
	return newFinding(&inventory.GenericFindingTargetDetails{
		Extra: strings.Join(instances, "\n"),
	}), nil
}

func newFinding(target *inventory.GenericFindingTargetDetails) inventory.Finding {
	finding := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID: &inventory.AdvisoryID{
				Publisher: "SCALIBR",
				Reference: "CVE-2026-145650",
			},
			Title: "CVE-2026-145650 - pnpm v12 Global Virtual Store Path Traversal",
			Description: "pnpm versions 12.0.0 through 12.9.x fail to validate dependency " +
				"manifest version segments when the global virtual store is enabled, " +
				"allowing arbitrary file writes outside the store during installation.",
			Recommendation: "Upgrade pnpm to version 12.10.0 or later, or disable the " +
				"global virtual store (set enableGlobalVirtualStore: false or " +
				"virtualStoreType: project in pnpm-workspace.yaml and ~/.config/pnpm/config.yaml).",
			Sev: inventory.SeverityCritical,
		},
	}
	if target != nil {
		finding.Target = target
	}
	return inventory.Finding{GenericFindings: []*inventory.GenericFinding{finding}}
}

// normalizeSemverString strips a leading "v" and any trailing Homebrew bottle
// revision suffix (e.g. "_1" in "12.10.0_1") so semantic.Parse does not treat
// bottle revisions as pre-release versions sorting below the base release.
func normalizeSemverString(rawVersion string) string {
	verStr := strings.TrimPrefix(strings.TrimSpace(rawVersion), "v")
	if m := homebrewRevisionRe.FindStringSubmatch(verStr); len(m) == 2 {
		return m[1]
	}
	return verStr
}

func isVulnerableVersion(rawVersion string) bool {
	verStr := normalizeSemverString(rawVersion)
	if !strictSemverRe.MatchString(verStr) {
		return false
	}
	ver, err := semantic.Parse(verStr, "npm")
	if err != nil {
		return false
	}
	cmpMin, err := ver.CompareStr(minAffectedVersion)
	if err != nil || cmpMin < 0 {
		return false
	}
	cmpFix, err := ver.CompareStr(firstFixedVersion)
	if err != nil || cmpFix >= 0 {
		return false
	}
	return true
}

func compareSemverDesc(a, b string) int {
	va, erra := semantic.Parse(normalizeSemverString(a), "npm")
	vb, errb := semantic.Parse(normalizeSemverString(b), "npm")
	if erra == nil && errb == nil {
		if cmpRes, err := va.Compare(vb); err == nil && cmpRes != 0 {
			return -cmpRes
		}
	}
	return strings.Compare(b, a)
}

func isPinActivationCachePath(relPath string) bool {
	lower := "/" + strings.ToLower(relPath)
	for _, marker := range []string{
		"/.cache/node/corepack/",
		"/library/caches/node/corepack/",
		"/.corepack/",
		"/.local/share/pnpm/.tools/",
		"/appdata/local/pnpm/.tools/",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

func homebrewCellarRoot(loc string) (string, bool) {
	lower := strings.ToLower(loc)
	if idx := strings.Index(lower, "cellar/pnpm/"); idx >= 0 {
		return loc[:idx+len("cellar/pnpm")], true
	}
	return "", false
}

func scopeForGlobalPath(loc string, homes []string) string {
	best := ""
	for _, h := range homes {
		if (loc == h || strings.HasPrefix(loc, h+"/")) && len(h) > len(best) {
			best = h
		}
	}
	return best
}

func (st *scanState) indexPnpmInstallations(px *packageindex.PackageIndex, homes []string) {
	// Keep only the highest SemVer keg per Homebrew Cellar root so unlinked
	// older kegs do not produce FPs alongside a patched active keg.
	cellarBest := make(map[string]pnpmInstallation)
	scopedGlobals := make(map[string][]pnpmInstallation)

	addScoped := func(scope string, inst pnpmInstallation) {
		scopedGlobals[scope] = append(scopedGlobals[scope], inst)
	}
	recordCellar := func(root string, inst pnpmInstallation) {
		if cur, ok := cellarBest[root]; !ok || compareSemverDesc(inst.version, cur.version) < 0 {
			cellarBest[root] = inst
		}
	}

	for _, pkg := range px.GetSpecific("pnpm", purl.TypeNPM) {
		loc := normalizeRelPath(pkg.Location.PathOrEmpty())
		if loc == "" || isIgnoredTestPath(loc) || isPinActivationCachePath(loc) {
			continue
		}
		if cellarRoot, ok := homebrewCellarRoot(loc); ok {
			recordCellar(cellarRoot, pnpmInstallation{version: pkg.Version, location: loc, isGlobal: true})
			continue
		}
		if isGlobalPnpmPath(loc) {
			scope := scopeForGlobalPath(loc, homes)
			addScoped(scope, pnpmInstallation{version: pkg.Version, location: loc, isGlobal: true})
			continue
		}
		if projRoot, ok := directLocalPnpmRoot(loc); ok {
			cand := pnpmInstallation{version: pkg.Version, location: loc}
			if cur, exists := st.localPnpms[projRoot]; !exists || compareSemverDesc(cand.version, cur.version) < 0 {
				st.localPnpms[projRoot] = cand
			}
		}
	}

	// Passively consume Homebrew pnpm installs (e.g. macOS os/homebrew).
	for _, pkg := range px.GetSpecific("pnpm", purl.TypeBrew) {
		loc := normalizeRelPath(pkg.Location.PathOrEmpty())
		if loc == "" {
			loc = "homebrew:pnpm"
		}
		cellarRoot := "homebrew:pnpm"
		if cr, ok := homebrewCellarRoot(loc); ok {
			cellarRoot = cr
		}
		recordCellar(cellarRoot, pnpmInstallation{version: pkg.Version, location: loc, isGlobal: true})
	}

	for _, inst := range cellarBest {
		scope := scopeForGlobalPath(inst.location, homes)
		addScoped(scope, inst)
	}

	for scope, list := range scopedGlobals {
		chosen := selectScopeGlobalPnpm(list)
		if scope == "" {
			st.systemGlobalPnpm = chosen
			st.hasSystemGlobal = true
		} else {
			st.userGlobalPnpms[scope] = chosen
		}
	}
}

func selectScopeGlobalPnpm(list []pnpmInstallation) pnpmInstallation {
	var vuln []pnpmInstallation
	var nonVuln []pnpmInstallation
	for _, inst := range list {
		if isVulnerableVersion(inst.version) {
			vuln = append(vuln, inst)
		} else {
			nonVuln = append(nonVuln, inst)
		}
	}
	pool := vuln
	if len(pool) == 0 {
		pool = nonVuln
	}
	slices.SortFunc(pool, func(a, b pnpmInstallation) int {
		if a.location != b.location {
			return strings.Compare(a.location, b.location)
		}
		return strings.Compare(a.version, b.version)
	})
	return pool[0]
}

func isGlobalPnpmPath(relPath string) bool {
	lower := "/" + strings.ToLower(relPath)
	for _, marker := range []string{
		"/usr/local/lib/node_modules/",
		"/usr/lib/node_modules/",
		"/opt/homebrew/lib/node_modules/",
		"/opt/homebrew/cellar/pnpm/",
		"/usr/local/cellar/pnpm/",
		"/lib/node_modules/pnpm/",
		"/.nvm/",
		"/.volta/",
		"/.local/share/pnpm/",
		"/appdata/roaming/npm/node_modules/",
		"/appdata/roaming/nvm/",
		"/appdata/local/pnpm/",
		"/program files/nodejs/node_modules/",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}

// directLocalPnpmRoot returns the owning project root only when loc is a direct
// project-local pnpm installation (<proj>/node_modules/pnpm/package.json or
// <proj>/node_modules/.pnpm/pnpm@.../node_modules/pnpm/package.json), ignoring
// transitive nested copies inside unrelated dependencies.
func directLocalPnpmRoot(loc string) (string, bool) {
	var root, rest string
	if idx := strings.Index(loc, "/node_modules/"); idx >= 0 {
		root = loc[:idx]
		rest = loc[idx+len("/node_modules/"):]
	} else if after, ok := strings.CutPrefix(loc, "node_modules/"); ok {
		root = ""
		rest = after
	} else {
		return "", false
	}
	if rest == "pnpm/package.json" {
		return root, true
	}
	if strings.HasPrefix(rest, ".pnpm/pnpm@") && strings.HasSuffix(rest, "/node_modules/pnpm/package.json") {
		return root, true
	}
	return "", false
}

func projectRootFromNodeModules(loc string) (string, bool) {
	if idx := strings.Index(loc, "/node_modules/"); idx >= 0 {
		return loc[:idx], true
	}
	if strings.HasPrefix(loc, "node_modules/") {
		return "", true
	}
	return "", false
}

func discoverProjectRoots(px *packageindex.PackageIndex) []string {
	seen := make(map[string]bool)
	var roots []string
	add := func(dir string) {
		if dir == "." {
			dir = ""
		}
		if seen[dir] || len(roots) >= maxProjectRoots {
			return
		}
		seen[dir] = true
		roots = append(roots, dir)
	}

	for _, pkg := range px.GetAllOfType(purl.TypeNPM) {
		loc := normalizeRelPath(pkg.Location.PathOrEmpty())
		if loc == "" || isIgnoredTestPath(loc) || isPinActivationCachePath(loc) || isGlobalPnpmPath(loc) {
			continue
		}
		// Derive project roots from node_modules prefixes too so versionless
		// pnpm monorepo root package.json files (skipped by javascript/packagejson)
		// are still discovered.
		if nmRoot, ok := projectRootFromNodeModules(loc); ok {
			add(nmRoot)
			continue
		}
		base := path.Base(loc)
		if base == "package.json" || base == "pnpm-lock.yaml" {
			add(path.Dir(loc))
		}
	}
	slices.Sort(roots)
	return roots
}

func (st *scanState) resolveProjectPnpm(ctx context.Context, projectRoot string) (pnpmInstallation, bool) {
	for _, dir := range ancestorDirs(projectRoot) {
		if ctx.Err() != nil {
			return pnpmInstallation{}, false
		}
		pkgPath := joinRel(dir, "package.json")
		pm := st.readPackageManager(ctx, pkgPath)
		if !pm.hasField {
			continue
		}
		if !pm.isPnpm {
			// Project explicitly pins another package manager (npm/yarn/bun).
			return pnpmInstallation{}, false
		}
		if isVulnerableVersion(pm.version) {
			return pnpmInstallation{version: pm.version, location: pkgPath}, true
		}
		return pnpmInstallation{}, false
	}

	// Check direct project-local node_modules/pnpm along ancestors before global
	// pnpm. A local patched or non-v12 pnpm shadows a vulnerable global install.
	for _, dir := range ancestorDirs(projectRoot) {
		if ctx.Err() != nil {
			return pnpmInstallation{}, false
		}
		if localInst, ok := st.localPnpms[dir]; ok {
			return localInst, isVulnerableVersion(localInst.version)
		}
	}
	if globalInst, ok := st.resolveGlobalForPath(projectRoot); ok && isVulnerableVersion(globalInst.version) {
		return globalInst, true
	}
	return pnpmInstallation{}, false
}

func (st *scanState) resolveGlobalForPath(relPath string) (pnpmInstallation, bool) {
	bestHome := ""
	var userInst pnpmInstallation
	for homeDir, inst := range st.userGlobalPnpms {
		if (relPath == homeDir || strings.HasPrefix(relPath, homeDir+"/")) && len(homeDir) > len(bestHome) {
			bestHome = homeDir
			userInst = inst
		}
	}
	if bestHome != "" {
		return userInst, true
	}
	if st.hasSystemGlobal {
		return st.systemGlobalPnpm, true
	}
	if len(st.userGlobalPnpms) == 1 {
		for _, onlyInst := range st.userGlobalPnpms {
			return onlyInst, true
		}
	}
	return pnpmInstallation{}, false
}

func (st *scanState) readPackageManager(ctx context.Context, pkgPath string) pkgManagerResult {
	if cached, ok := st.pkgMgrCache[pkgPath]; ok {
		return cached
	}
	res := pkgManagerResult{}
	if data, ok := st.readConfigBounded(ctx, pkgPath); ok {
		var parsed rootPackageJSON
		if json.Unmarshal(data, &parsed) == nil {
			trimmed := strings.TrimSpace(parsed.PackageManager)
			if trimmed != "" {
				res.hasField = true
				if ver, ok := parsePnpmPackageManager(trimmed); ok {
					res.isPnpm = true
					res.version = ver
				}
			}
		}
	}
	st.pkgMgrCache[pkgPath] = res
	return res
}

func parsePnpmPackageManager(field string) (string, bool) {
	trimmed := strings.TrimSpace(field)
	after, ok := strings.CutPrefix(trimmed, "pnpm@")
	if !ok {
		return "", false
	}
	ver, _, _ := strings.Cut(after, "+")
	ver = strings.TrimSpace(ver)
	if ver == "" {
		return "", false
	}
	return ver, true
}

func (st *scanState) evaluateUserConfigs(ctx context.Context, homes []string) map[string]parsedYAMLSettings {
	out := make(map[string]parsedYAMLSettings)
	for _, homeDir := range homes {
		if ctx.Err() != nil {
			return out
		}
		var merged parsedYAMLSettings
		for _, cfgPath := range userConfigCandidates(homeDir) {
			if ctx.Err() != nil {
				return out
			}
			next := st.parsePnpmYAMLFile(ctx, cfgPath)
			merged = mergeYAMLSettings(merged, next)
		}
		if merged.hasEnableGVS || merged.virtualStoreTypeProvided {
			out[homeDir] = merged
		}
	}
	return out
}

func userConfigCandidates(homeDir string) []string {
	return []string{
		joinRel(homeDir, ".config/pnpm/config.yaml"),
		joinRel(homeDir, "Library/Preferences/pnpm/config.yaml"),
		joinRel(homeDir, "AppData/Local/pnpm/config/config.yaml"),
	}
}

// discoverHomeDirs locates user home directories across standard roots
// (/root, /home/*, /Users/*), /etc/passwd entries, and ancestors of discovered
// packages that hold pnpm user config or tool directories (supporting custom
// non-/home mount layouts without hardcoding environment-specific paths).
func (st *scanState) discoverHomeDirs(ctx context.Context, px *packageindex.PackageIndex) []string {
	seen := make(map[string]bool)
	var homes []string
	addHome := func(h string) {
		norm := normalizeRelPath(h)
		if norm == "" || seen[norm] || len(homes) >= maxHomeDirEntries {
			return
		}
		seen[norm] = true
		homes = append(homes, norm)
	}

	addHome("root")
	for _, parent := range []string{"home", "Users"} {
		if ctx.Err() != nil {
			break
		}
		entries, err := st.fsys.ReadDir(parent)
		if err != nil {
			continue
		}
		count := 0
		for _, entry := range entries {
			if ctx.Err() != nil || count >= maxHomeDirEntries {
				break
			}
			if !entry.IsDir() {
				continue
			}
			addHome(path.Join(parent, entry.Name()))
			count++
		}
	}

	if data, ok := readSmallFileBounded(st.fsys, "etc/passwd", maxPasswdBytes); ok {
		for _, line := range strings.Split(string(data), "\n") {
			if ctx.Err() != nil || len(homes) >= maxHomeDirEntries {
				break
			}
			fields := strings.Split(line, ":")
			if len(fields) < 6 {
				continue
			}
			home := normalizeRelPath(fields[5])
			if isPlausibleUserHome(home) {
				addHome(home)
			}
		}
	}

	// Probe bounded ancestor directories of npm project roots to capture
	// NSS/SSSD or custom-mounted home directories not listed in /etc/passwd.
	probedAncestors := make(map[string]bool)
	for _, pkg := range px.GetAllOfType(purl.TypeNPM) {
		if ctx.Err() != nil || len(homes) >= maxHomeDirEntries || len(probedAncestors) >= maxProbedAncestors {
			break
		}
		loc := normalizeRelPath(pkg.Location.PathOrEmpty())
		if loc == "" || isIgnoredTestPath(loc) || isPinActivationCachePath(loc) {
			continue
		}
		baseDir := path.Dir(loc)
		if nmRoot, ok := projectRootFromNodeModules(loc); ok {
			baseDir = nmRoot
		}
		for _, anc := range ancestorDirs(baseDir) {
			if ctx.Err() != nil || len(homes) >= maxHomeDirEntries || len(probedAncestors) >= maxProbedAncestors {
				break
			}
			if anc == "" || seen[anc] || probedAncestors[anc] || !isPlausibleUserHome(anc) {
				continue
			}
			probedAncestors[anc] = true
			if st.hasUserPnpmMarker(anc) {
				addHome(anc)
			}
		}
	}
	slices.Sort(homes)
	return homes
}

func isPlausibleUserHome(norm string) bool {
	if norm == "" || !strings.Contains(norm, "/") {
		return norm == "root"
	}
	for _, skip := range []string{
		"bin", "sbin", "dev", "proc", "sys", "run", "tmp", "nonexistent",
		"var/empty", "var/run", "var/lib", "var/spool", "usr/sbin", "usr/bin",
	} {
		if norm == skip || strings.HasPrefix(norm, skip+"/") {
			return false
		}
	}
	return true
}

func (st *scanState) hasUserPnpmMarker(dir string) bool {
	for _, rel := range []string{
		".config/pnpm/config.yaml",
		"Library/Preferences/pnpm/config.yaml",
		"AppData/Local/pnpm/config/config.yaml",
	} {
		candidate := joinRel(dir, rel)
		if fs.ValidPath(candidate) {
			if _, err := st.fsys.Stat(candidate); err == nil {
				return true
			}
		}
	}
	return false
}

func (st *scanState) evaluateProjectGVS(ctx context.Context, projectRoot string, userSettings map[string]parsedYAMLSettings) gvsDecision {
	var base parsedYAMLSettings
	bestHomeLen := -1
	for homeDir, userCfg := range userSettings {
		if projectRoot == homeDir || strings.HasPrefix(projectRoot, homeDir+"/") {
			if len(homeDir) > bestHomeLen {
				bestHomeLen = len(homeDir)
				base = userCfg
			}
		}
	}
	if bestHomeLen < 0 {
		if rootCfg, ok := userSettings["root"]; ok {
			base = rootCfg
		} else if len(userSettings) == 1 {
			// Single-user workstation with repo outside $HOME (e.g. /workspace).
			for _, onlyCfg := range userSettings {
				base = onlyCfg
			}
		}
	}

	// pnpm stops workspace discovery at the nearest existing pnpm-workspace.yaml,
	// even if that file is empty or does not set GVS keys.
	var wsCfg parsedYAMLSettings
	for _, dir := range ancestorDirs(projectRoot) {
		if ctx.Err() != nil {
			return gvsDecision{state: gvsUnset}
		}
		cand := st.parsePnpmYAMLFile(ctx, joinRel(dir, "pnpm-workspace.yaml"))
		if cand.exists {
			wsCfg = cand
			break
		}
	}
	// Workspace pnpm-workspace.yaml takes precedence over inherited user config
	// in both directions: if workspace sets enableGlobalVirtualStore without
	// virtualStoreType, clear any inherited user virtualStoreType.
	if wsCfg.hasEnableGVS && !wsCfg.virtualStoreTypeProvided {
		base.virtualStoreTypeProvided = false
		base.virtualStoreType = ""
	}
	effective := mergeYAMLSettings(base, wsCfg)
	return resolveGVSFromSettings(effective)
}

func mergeYAMLSettings(base, override parsedYAMLSettings) parsedYAMLSettings {
	out := base
	if override.hasEnableGVS {
		out.hasEnableGVS = true
		out.enableGVS = override.enableGVS
		out.configPath = override.configPath
	}
	if override.virtualStoreTypeProvided {
		out.virtualStoreTypeProvided = true
		out.virtualStoreType = override.virtualStoreType
		out.configPath = override.configPath
	}
	return out
}

func resolveGVSFromSettings(s parsedYAMLSettings) gvsDecision {
	// In pnpm v12, virtualStoreType takes precedence over enableGlobalVirtualStore.
	if s.virtualStoreTypeProvided {
		switch s.virtualStoreType {
		case "global":
			return gvsDecision{state: gvsEnabled, configPath: s.configPath, setting: "virtualStoreType=global"}
		case "project":
			return gvsDecision{state: gvsDisabled, configPath: s.configPath, setting: "virtualStoreType=project"}
		}
	}
	if s.hasEnableGVS {
		if s.enableGVS {
			return gvsDecision{state: gvsEnabled, configPath: s.configPath, setting: "enableGlobalVirtualStore=true"}
		}
		return gvsDecision{state: gvsDisabled, configPath: s.configPath, setting: "enableGlobalVirtualStore=false"}
	}
	return gvsDecision{state: gvsUnset}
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

func (st *scanState) evaluateStandaloneUserGVS(userSettings map[string]parsedYAMLSettings, homesWithPnpmProjects map[string]bool) []string {
	var instances []string
	var homeKeys []string
	for homeDir := range userSettings {
		homeKeys = append(homeKeys, homeDir)
	}
	slices.Sort(homeKeys)
	for _, homeDir := range homeKeys {
		if homesWithPnpmProjects[homeDir] {
			continue
		}
		inst, ok := st.resolveGlobalForPath(homeDir)
		if !ok || !isVulnerableVersion(inst.version) {
			continue
		}
		dec := resolveGVSFromSettings(userSettings[homeDir])
		if dec.state == gvsEnabled {
			instances = append(instances, formatInstance(homeDir, inst, dec))
		}
	}
	return instances
}

func (st *scanState) parsePnpmYAMLFile(ctx context.Context, relPath string) parsedYAMLSettings {
	if cached, ok := st.yamlCache[relPath]; ok {
		return cached
	}
	var res parsedYAMLSettings
	if data, ok := st.readConfigBounded(ctx, relPath); ok {
		res.exists = true
		res.configPath = relPath
		var parsed pnpmYAMLConfig
		if yaml.Unmarshal(data, &parsed) == nil {
			if parsed.EnableGlobalVirtualStore != nil {
				res.hasEnableGVS = true
				res.enableGVS = *parsed.EnableGlobalVirtualStore
			}
			vst := strings.ToLower(strings.TrimSpace(parsed.VirtualStoreType))
			if vst == "global" || vst == "project" {
				res.virtualStoreTypeProvided = true
				res.virtualStoreType = vst
			}
		}
	} else if relPath != "" && fs.ValidPath(relPath) {
		// Treat an existing 0-byte regular file (e.g. empty pnpm-workspace.yaml)
		// as present so workspace ancestor walks stop at the boundary.
		if info, err := st.fsys.Stat(relPath); err == nil && info.Mode().IsRegular() && info.Size() == 0 {
			res.exists = true
			res.configPath = relPath
		}
	}
	st.yamlCache[relPath] = res
	return res
}

func (st *scanState) readConfigBounded(ctx context.Context, relPath string) ([]byte, bool) {
	if ctx.Err() != nil || st.filesRead >= maxConfigFilesRead || st.totalBytesRead >= maxTotalConfigBytes {
		return nil, false
	}
	if relPath == "" || !fs.ValidPath(relPath) {
		return nil, false
	}
	info, err := st.fsys.Stat(relPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxConfigFileBytes {
		return nil, false
	}
	if st.totalBytesRead+info.Size() > maxTotalConfigBytes {
		return nil, false
	}
	f, err := st.fsys.Open(relPath)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	remaining := min(int64(maxConfigFileBytes), maxTotalConfigBytes-st.totalBytesRead)
	data, err := io.ReadAll(io.LimitReader(f, remaining))
	if err != nil {
		return nil, false
	}
	st.filesRead++
	st.totalBytesRead += int64(len(data))
	return data, true
}

func readSmallFileBounded(fsys scalibrfs.FS, relPath string, limit int64) ([]byte, bool) {
	if relPath == "" || !fs.ValidPath(relPath) {
		return nil, false
	}
	info, err := fsys.Stat(relPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		return nil, false
	}
	f, err := fsys.Open(relPath)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, limit))
	if err != nil {
		return nil, false
	}
	return data, true
}

func normalizeRelPath(raw string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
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

func formatInstance(projectRoot string, inst pnpmInstallation, decision gvsDecision) string {
	rootDisplay := projectRoot
	if rootDisplay == "" {
		rootDisplay = "."
	}
	return fmt.Sprintf("project=%s; pnpm_version=%s; pnpm_location=%s; config=%s; setting=%s",
		rootDisplay, inst.version, inst.location, decision.configPath, decision.setting)
}
