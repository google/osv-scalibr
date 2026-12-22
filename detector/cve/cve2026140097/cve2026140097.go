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
// (Vite network-exposed development server remote code execution).
package cve2026140097

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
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

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name of the detector.
	Name = "cve/cve-2026-140097"

	// maxConfigBytes bounds reads of vite.config.*, package.json, and workspace files.
	maxConfigBytes = 256 * 1024

	// maxWorkspacePatterns bounds workspace globs expanded per monorepo root.
	maxWorkspacePatterns = 32

	// maxWorkspaceDirs bounds hoisted monorepo workspace expansion per root.
	maxWorkspaceDirs = 64
)

var (
	_ detector.Detector = (*Detector)(nil)

	viteConfigFilenames = []string{
		"vite.config.ts",
		"vite.config.js",
		"vite.config.mts",
		"vite.config.mjs",
		"vite.config.cts",
		"vite.config.cjs",
	}

	lockfileNames = map[string]bool{
		"package-lock.json":   true,
		"npm-shrinkwrap.json": true,
		"yarn.lock":           true,
		"pnpm-lock.yaml":      true,
	}

	runnerPrefixes = map[string]bool{
		"npm":       true,
		"npx":       true,
		"pnpm":      true,
		"pnpx":      true,
		"yarn":      true,
		"bun":       true,
		"bunx":      true,
		"exec":      true,
		"dlx":       true,
		"run":       true,
		"env":       true,
		"cross-env": true,
		"dotenv":    true,
	}

	runnerValueFlags = map[string]bool{
		"-e":          true,
		"-c":          true,
		"-p":          true,
		"-F":          true,
		"--filter":    true,
		"--cwd":       true,
		"--dir":       true,
		"--prefix":    true,
		"--workspace": true,
		"--package":   true,
	}

	regexPrefixKeywords = map[string]bool{
		"return": true,
		"case":   true,
		"throw":  true,
		"in":     true,
		"of":     true,
		"typeof": true,
		"void":   true,
		"delete": true,
		"else":   true,
		"do":     true,
		"yield":  true,
		"await":  true,
	}

	viteAffectedRanges = []versionRange{
		{minInclusive: "4.0.0-0", maxExclusive: "6.4.6"},
		{minInclusive: "7.0.0-0", maxExclusive: "7.3.8"},
		{minInclusive: "8.0.0-0", maxExclusive: "8.1.7"},
		{minInclusive: "8.2.0-0", maxExclusive: "8.2.5"},
		{minInclusive: "8.3.0-0", maxExclusive: "8.3.7"},
	}

	serverBlockStartRe = regexp.MustCompile(`(?:^|[{,\n;\s])(?:\bserver|'server'|"server")\s*:\s*\{`)
	serverHostAssignRe = regexp.MustCompile(`\bserver\.host\s*=\s*([^\s;,}\)]+)`)
	hostPropRe         = regexp.MustCompile(`(?:^|[{,\n;])\s*(?:\bhost|'host'|"host")\s*:\s*([^\s,}\)]+)`)
	cmdSeparatorRe     = regexp.MustCompile(`\s*(?:&&|\|\||[;&|])\s*`)
)

type versionRange struct {
	minInclusive string
	maxExclusive string
}

type projectHit struct {
	projectRoot string
	pkgName     string
	pkgVersion  string
	exposure    string
}

// Detector is a SCALIBR Detector for CVE-2026-140097.
type Detector struct{}

// New returns a new CVE-2026-140097 detector.
func New(_ *cpb.PluginConfig) (detector.Detector, error) {
	return &Detector{}, nil
}

// Name of the detector.
func (*Detector) Name() string { return Name }

// Version of the detector.
func (*Detector) Version() int { return 0 }

// Requirements of the detector.
func (*Detector) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

// RequiredExtractors returns the package.json extractor already enabled across
// SCALIBR targets; packages discovered by lockfile extractors are also inspected
// when present in PackageIndex.
func (*Detector) RequiredExtractors() []string {
	return []string{packagejson.Name}
}

// DetectedFinding returns the static advisory metadata for CVE-2026-140097.
func (*Detector) DetectedFinding() inventory.Finding {
	return inventory.Finding{
		GenericFindings: []*inventory.GenericFinding{{
			Adv: advisory(),
		}},
	}
}

// Scan inspects installed Vite NPM packages in PackageIndex and checks each
// project's (and hoisted workspace members') vite.config.* and package.json
// scripts via scanRoot.FS.
func (*Detector) Scan(ctx context.Context, scanRoot *scalibrfs.ScanRoot, px *packageindex.PackageIndex) (inventory.Finding, error) {
	if px == nil || scanRoot == nil || scanRoot.FS == nil {
		return inventory.Finding{}, nil
	}

	npmPkgs := px.GetAllOfType(purl.TypeNPM)
	// Index projects with direct node_modules/<pkg>/package.json installs so
	// stale or transitive .pnpm/lockfile entries cannot trigger FPs when the
	// project directly installs a patched version.
	directInstalls := make(map[string]bool)
	for _, pkg := range npmPkgs {
		if pkg.Name != "vite" && pkg.Name != "vite-plus" {
			continue
		}
		if root, direct, ok := projectRootFromLocation(pkg.Location.PathOrEmpty(), pkg.Name); ok && direct {
			directInstalls[root+"|"+pkg.Name] = true
		}
	}

	seen := make(map[string]struct{})
	var hits []projectHit

	for _, pkg := range npmPkgs {
		if ctx.Err() != nil {
			return inventory.Finding{}, ctx.Err()
		}
		if !isVulnerableVersion(pkg.Name, pkg.Version) {
			continue
		}
		projectRoot, direct, ok := projectRootFromLocation(pkg.Location.PathOrEmpty(), pkg.Name)
		if !ok {
			continue
		}
		if !direct && directInstalls[projectRoot+"|"+pkg.Name] {
			continue
		}
		candidateRoots, err := candidateProjectRoots(ctx, scanRoot.FS, projectRoot, pkg.Name)
		if err != nil {
			return inventory.Finding{}, err
		}
		for _, candidate := range candidateRoots {
			dedupeKey := candidate + "|" + pkg.Name + "|" + pkg.Version
			if _, exists := seen[dedupeKey]; exists {
				continue
			}
			exposure, exposed := detectNetworkExposure(scanRoot.FS, candidate)
			if !exposed {
				continue
			}
			seen[dedupeKey] = struct{}{}
			hits = append(hits, projectHit{
				projectRoot: candidate,
				pkgName:     pkg.Name,
				pkgVersion:  pkg.Version,
				exposure:    exposure,
			})
		}
	}

	if len(hits) == 0 {
		return inventory.Finding{}, nil
	}

	slices.SortFunc(hits, func(a, b projectHit) int {
		if a.projectRoot != b.projectRoot {
			return strings.Compare(a.projectRoot, b.projectRoot)
		}
		if a.pkgName != b.pkgName {
			return strings.Compare(a.pkgName, b.pkgName)
		}
		return strings.Compare(a.pkgVersion, b.pkgVersion)
	})

	findings := make([]*inventory.GenericFinding, 0, len(hits))
	for _, hit := range hits {
		findings = append(findings, &inventory.GenericFinding{
			Adv: advisory(),
			Target: &inventory.GenericFindingTargetDetails{
				Extra: fmt.Sprintf(
					"project=%s; package=%s@%s; exposure=%s",
					hit.projectRoot, hit.pkgName, hit.pkgVersion, hit.exposure,
				),
			},
		})
	}
	return inventory.Finding{GenericFindings: findings}, nil
}

func advisory() *inventory.GenericFindingAdvisory {
	return &inventory.GenericFindingAdvisory{
		ID: &inventory.AdvisoryID{
			Publisher: "SCALIBR",
			Reference: "CVE-2026-140097",
		},
		Title: "Vite Network-Exposed Development Server Remote Code Execution (CVE-2026-140097)",
		Description: "Vulnerable versions of Vite (4.0.0-<6.4.6, 7.0.0-<7.3.8, " +
			"8.0.0-<8.1.7, 8.2.0-<8.2.5, 8.3.0-<8.3.7) and vite-plus (<1.5.1) allow " +
			"unauthenticated code injection via virtual module IDs when the Vite dev " +
			"server is explicitly exposed to the network using server.host or --host.",
		Recommendation: "Upgrade vite to 6.4.6, 7.3.8, 8.1.7, 8.2.5, or 8.3.7+ " +
			"(or vite-plus to 1.5.1+) and avoid exposing the Vite dev server on " +
			"non-loopback network interfaces.",
		Sev: inventory.SeverityCritical,
	}
}

func isVulnerableVersion(pkgName, version string) bool {
	if pkgName != "vite" && pkgName != "vite-plus" {
		return false
	}
	parsed, err := semantic.Parse(strings.TrimSpace(version), "npm")
	if err != nil {
		return false
	}
	if pkgName == "vite-plus" {
		cmpMax, errMax := parsed.CompareStr("1.5.1")
		return errMax == nil && cmpMax < 0
	}
	for _, r := range viteAffectedRanges {
		cmpMin, errMin := parsed.CompareStr(r.minInclusive)
		cmpMax, errMax := parsed.CompareStr(r.maxExclusive)
		if errMin == nil && errMax == nil && cmpMin >= 0 && cmpMax < 0 {
			return true
		}
	}
	return false
}

func projectRootFromLocation(loc, pkgName string) (string, bool, bool) {
	if strings.TrimSpace(loc) == "" {
		return "", false, false
	}
	normalized := strings.ReplaceAll(loc, "\\", "/")
	normalized = strings.TrimLeft(normalized, "/")
	cleaned := path.Clean(normalized)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return "", false, false
	}

	// Map direct node_modules/<pkg> or matching pnpm store (.pnpm/<pkg>@...)
	// installs back to the owning project root, rejecting transitive nested
	// node_modules/<other-pkg>/node_modules/vite installs to avoid FPs.
	if rest, ok := strings.CutPrefix(cleaned, "node_modules/"); ok {
		direct, valid := classifyNodeModulesInstall(rest, pkgName)
		if !valid {
			return "", false, false
		}
		return ".", direct, true
	}
	if idx := strings.Index(cleaned, "/node_modules/"); idx >= 0 {
		rest := cleaned[idx+len("/node_modules/"):]
		direct, valid := classifyNodeModulesInstall(rest, pkgName)
		if !valid {
			return "", false, false
		}
		root := path.Clean(cleaned[:idx])
		if root == ".." || strings.HasPrefix(root, "../") {
			return "", false, false
		}
		return root, direct, true
	}

	base := path.Base(cleaned)
	if lockfileNames[base] || base == "package.json" {
		dir := path.Dir(cleaned)
		if dir == ".." || strings.HasPrefix(dir, "../") {
			return "", false, false
		}
		return dir, false, true
	}
	return "", false, false
}

func classifyNodeModulesInstall(afterNodeModules, pkgName string) (direct, valid bool) {
	firstSeg, tail, _ := strings.Cut(afterNodeModules, "/")
	if firstSeg == pkgName {
		return true, true
	}
	if firstSeg == ".pnpm" {
		storeEntry, _, _ := strings.Cut(tail, "/")
		if strings.HasPrefix(storeEntry, pkgName+"@") {
			return false, true
		}
	}
	return false, false
}

// candidateProjectRoots returns projectRoot plus any bounded monorepo workspace
// member directories that inherit a hoisted vite/vite-plus install without a
// local override.
func candidateProjectRoots(ctx context.Context, fsys fs.FS, projectRoot, pkgName string) ([]string, error) {
	roots := []string{projectRoot}
	patterns := extractWorkspacePatterns(fsys, projectRoot)
	if len(patterns) == 0 {
		return roots, nil
	}
	if len(patterns) > maxWorkspacePatterns {
		patterns = patterns[:maxWorkspacePatterns]
	}

	seen := map[string]bool{projectRoot: true}
	for _, pat := range patterns {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if len(roots) >= maxWorkspaceDirs {
			break
		}
		cleanPat := strings.Trim(strings.TrimPrefix(strings.TrimSpace(pat), "./"), "/")
		if cleanPat == "" || strings.HasPrefix(cleanPat, "!") || strings.Contains(cleanPat, "..") {
			continue
		}
		// Reject complex globs to bound fs.Glob traversal cost on adversarial repos.
		if strings.Count(cleanPat, "*") > 2 || strings.ContainsAny(cleanPat, "?[") {
			continue
		}
		matches, err := fs.Glob(fsys, path.Join(projectRoot, cleanPat))
		if err != nil {
			continue
		}
		slices.Sort(matches)
		for _, m := range matches {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if len(roots) >= maxWorkspaceDirs {
				break
			}
			cleanMember := path.Clean(m)
			if seen[cleanMember] {
				continue
			}
			info, err := fs.Stat(fsys, cleanMember)
			if err != nil || !info.IsDir() {
				continue
			}
			// Skip workspace members that install their own local copy of the
			// package (their own PackageIndex entry will be audited separately).
			localOverride := path.Join(cleanMember, "node_modules", pkgName, "package.json")
			if _, err := fs.Stat(fsys, localOverride); err == nil {
				continue
			}
			seen[cleanMember] = true
			roots = append(roots, cleanMember)
		}
	}
	return roots, nil
}

func extractWorkspacePatterns(fsys fs.FS, projectRoot string) []string {
	var patterns []string
	if content, ok := readBoundedFile(fsys, path.Join(projectRoot, "package.json")); ok {
		var parsed struct {
			Workspaces json.RawMessage `json:"workspaces"`
		}
		if json.Unmarshal([]byte(content), &parsed) == nil && len(parsed.Workspaces) > 0 {
			var list []string
			if json.Unmarshal(parsed.Workspaces, &list) == nil {
				patterns = append(patterns, list...)
			} else {
				var obj struct {
					Packages []string `json:"packages"`
				}
				if json.Unmarshal(parsed.Workspaces, &obj) == nil {
					patterns = append(patterns, obj.Packages...)
				}
			}
		}
	}
	if content, ok := readBoundedFile(fsys, path.Join(projectRoot, "pnpm-workspace.yaml")); ok {
		inPackages := false
		for _, rawLine := range strings.Split(content, "\n") {
			line := stripYAMLComment(rawLine)
			if line == "" {
				continue
			}
			if line == "packages:" {
				inPackages = true
				continue
			}
			if !inPackages {
				continue
			}
			if !strings.HasPrefix(line, "-") {
				break
			}
			item := strings.TrimSpace(strings.TrimPrefix(line, "-"))
			item = strings.Trim(item, `"'`)
			if item != "" {
				patterns = append(patterns, item)
			}
		}
	}
	return patterns
}

func stripYAMLComment(line string) string {
	var quote byte
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func detectNetworkExposure(fsys fs.FS, projectRoot string) (string, bool) {
	for _, cfgName := range viteConfigFilenames {
		relPath := path.Join(projectRoot, cfgName)
		content, ok := readBoundedFile(fsys, relPath)
		if !ok {
			continue
		}
		if reason, exposed := hasExposedServerHostInConfig(content); exposed {
			return fmt.Sprintf("%s:%s", relPath, reason), true
		}
	}

	pkgJSONPath := path.Join(projectRoot, "package.json")
	if content, ok := readBoundedFile(fsys, pkgJSONPath); ok {
		if reason, exposed := hasExposedViteHostInPackageJSON(content); exposed {
			return fmt.Sprintf("%s:%s", pkgJSONPath, reason), true
		}
	}
	return "", false
}

func readBoundedFile(fsys fs.FS, relPath string) (string, bool) {
	f, err := fsys.Open(relPath)
	if err != nil {
		return "", false
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxConfigBytes))
	if err != nil {
		return "", false
	}
	return string(data), true
}

func hasExposedServerHostInConfig(src string) (string, bool) {
	stripped := stripJSComments(src)
	// Mask string literal interiors (preserving exact byte offsets and quotes
	// for identifier/property scanning) so strings like "server.host = true" or
	// "host: true" inside server:{} never match structural regexes, while RHS
	// values are sliced from stripped.
	structural := maskStringInteriors(stripped, map[string]bool{
		"server": true,
		"host":   true,
	})

	for _, loc := range serverHostAssignRe.FindAllStringSubmatchIndex(structural, -1) {
		rawVal := stripped[loc[2]:loc[3]]
		if val, exposed := parseExposedHostLiteral(rawVal); exposed {
			return "server.host=" + val, true
		}
	}

	// Track lastEnd to guarantee O(n) time and memory even on adversarial nested
	// "server:{server:{..." inputs.
	lastEnd := 0
	for _, loc := range serverBlockStartRe.FindAllStringIndex(structural, -1) {
		openBrace := loc[1] - 1
		if openBrace < lastEnd {
			continue
		}
		topLevel, closeBrace, ok := extractTopLevelBlock(structural, openBrace)
		if !ok {
			continue
		}
		lastEnd = closeBrace + 1
		for _, m := range hostPropRe.FindAllStringSubmatchIndex(topLevel, -1) {
			if precededByQuestionMark(topLevel, m[0]) {
				continue
			}
			rawVal := stripped[openBrace+1+m[2] : openBrace+1+m[3]]
			if val, exposed := parseExposedHostLiteral(rawVal); exposed {
				return "server.host=" + val, true
			}
		}
	}
	return "", false
}

// extractTopLevelBlock scans structural (which already has string interiors
// masked) starting at openBrace, returning its body with nested {...} masked
// to spaces at matching byte offsets, along with the matching closing brace.
func extractTopLevelBlock(structural string, openBrace int) (string, int, bool) {
	depth := 0
	var b strings.Builder
	for i := openBrace; i < len(structural); i++ {
		ch := structural[i]
		switch ch {
		case '{':
			depth++
			if depth > 1 {
				b.WriteByte(' ')
			}
		case '}':
			depth--
			if depth == 0 {
				return b.String(), i, true
			}
			b.WriteByte(' ')
		default:
			if depth == 1 {
				b.WriteByte(ch)
			} else {
				b.WriteByte(' ')
			}
		}
	}
	return "", 0, false
}

func precededByQuestionMark(body string, matchStart int) bool {
	if matchStart < 0 || matchStart >= len(body) || body[matchStart] != '\n' {
		return false
	}
	for i := matchStart - 1; i >= 0; i-- {
		switch body[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case '?':
			return true
		default:
			return false
		}
	}
	return false
}

// stripJSComments removes // and /* */ comments while preserving quoted strings
// and JavaScript regex literals.
func stripJSComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	n := len(src)
	var quote byte
	var lastTok byte
	var lastWord string

	for i := 0; i < n; i++ {
		ch := src[i]
		if quote != 0 {
			b.WriteByte(ch)
			if ch == '\\' && i+1 < n {
				i++
				b.WriteByte(src[i])
			} else if ch == quote {
				quote = 0
				lastTok = '"'
				lastWord = ""
			}
			continue
		}
		if ch == '\'' || ch == '"' || ch == '`' {
			quote = ch
			b.WriteByte(ch)
			continue
		}
		if ch == '/' && i+1 < n && src[i+1] == '/' {
			for i < n && src[i] != '\n' {
				i++
			}
			if i < n {
				b.WriteByte('\n')
				lastTok = '\n'
				lastWord = ""
			}
			continue
		}
		if ch == '/' && i+1 < n && src[i+1] == '*' {
			i += 2
			for i+1 < n && !(src[i] == '*' && src[i+1] == '/') {
				i++
			}
			i++
			b.WriteByte(' ')
			continue
		}
		if ch == '/' && canStartRegexLiteral(lastTok, lastWord) {
			if end := skipRegexLiteral(src, i); end > i {
				b.WriteString(src[i : end+1])
				i = end
				lastTok = '/'
				lastWord = ""
				continue
			}
		}
		b.WriteByte(ch)
		lastTok, lastWord = advanceLexContext(src, i, lastTok, lastWord)
	}
	return b.String()
}

// maskStringInteriors replaces characters inside string literals with '_' while
// keeping exact byte lengths, skipping regex literals, and preserving exact
// quoted keys listed in keepKeys.
func maskStringInteriors(src string, keepKeys map[string]bool) string {
	buf := []byte(src)
	n := len(buf)
	var lastTok byte
	var lastWord string

	for i := 0; i < n; i++ {
		ch := buf[i]
		if ch == '/' && canStartRegexLiteral(lastTok, lastWord) {
			if end := skipRegexLiteral(src, i); end > i {
				for j := i + 1; j < end; j++ {
					buf[j] = '_'
				}
				i = end
				lastTok = '/'
				lastWord = ""
				continue
			}
		}
		if ch != '\'' && ch != '"' && ch != '`' {
			lastTok, lastWord = advanceLexContext(src, i, lastTok, lastWord)
			continue
		}
		quote := ch
		start := i + 1
		i++
		for i < n {
			if buf[i] == '\\' && i+1 < n {
				i += 2
				continue
			}
			if buf[i] == quote {
				break
			}
			i++
		}
		end := i
		if end <= n && !keepKeys[src[start:end]] {
			for j := start; j < end; j++ {
				buf[j] = '_'
			}
		}
		lastTok = '"'
		lastWord = ""
	}
	return string(buf)
}

func canStartRegexLiteral(lastTok byte, lastWord string) bool {
	if lastTok == 0 || regexPrefixKeywords[lastWord] {
		return true
	}
	return strings.ContainsRune("=(,[!&|?:;{}\n+*-~^%<>", rune(lastTok))
}

func skipRegexLiteral(src string, start int) int {
	inClass := false
	for i := start + 1; i < len(src); i++ {
		ch := src[i]
		if ch == '\n' || ch == '\r' {
			return -1
		}
		if ch == '\\' && i+1 < len(src) {
			i++
			continue
		}
		if ch == '[' {
			inClass = true
		} else if ch == ']' {
			inClass = false
		} else if ch == '/' && !inClass {
			return i
		}
	}
	return -1
}

func advanceLexContext(src string, idx int, lastTok byte, lastWord string) (byte, string) {
	ch := src[idx]
	if ch == ' ' || ch == '\t' || ch == '\r' {
		return lastTok, lastWord
	}
	if isIdentByte(ch) {
		if idx > 0 && isIdentByte(src[idx-1]) {
			return ch, lastWord + string(ch)
		}
		return ch, string(ch)
	}
	return ch, ""
}

func isIdentByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
		(ch >= '0' && ch <= '9') || ch == '_' || ch == '$'
}

func parseExposedHostLiteral(raw string) (string, bool) {
	tok := strings.TrimSpace(strings.TrimRight(raw, ";,"))
	if tok == "true" {
		return "true", true
	}
	if len(tok) >= 2 && (tok[0] == '\'' || tok[0] == '"' || tok[0] == '`') && tok[len(tok)-1] == tok[0] {
		val := strings.TrimSpace(tok[1 : len(tok)-1])
		if val == "" || strings.Contains(val, "${") {
			return "", false
		}
		if isLoopbackOrFalse(val) {
			return "", false
		}
		return val, true
	}
	return "", false
}

func isLoopbackOrFalse(val string) bool {
	lower := strings.ToLower(strings.TrimSpace(val))
	if lower == "" || lower == "false" || lower == "localhost" {
		return true
	}
	ipStr := strings.TrimSuffix(strings.TrimPrefix(lower, "["), "]")
	if addr, err := netip.ParseAddr(ipStr); err == nil {
		return addr.IsLoopback()
	}
	return false
}

func hasExposedViteHostInPackageJSON(src string) (string, bool) {
	var parsed struct {
		Scripts map[string]string `json:"scripts"`
	}
	if err := json.Unmarshal([]byte(src), &parsed); err != nil || len(parsed.Scripts) == 0 {
		return "", false
	}

	for _, name := range slices.Sorted(maps.Keys(parsed.Scripts)) {
		if scriptExposesViteDevHost(parsed.Scripts[name]) {
			return "scripts." + name + "(--host)", true
		}
	}
	return "", false
}

func scriptExposesViteDevHost(script string) bool {
	for _, segment := range cmdSeparatorRe.Split(script, -1) {
		tokens := strings.Fields(segment)
		viteIdx := findViteInvocationIndex(tokens)
		if viteIdx < 0 {
			continue
		}
		rest := tokens[viteIdx+1:]
		if slices.ContainsFunc(rest, func(tok string) bool {
			return tok == "build" || tok == "preview" || tok == "optimize"
		}) {
			continue
		}
		for i := 0; i < len(rest); i++ {
			tok := rest[i]
			if tok == "--host" {
				if i+1 >= len(rest) || strings.HasPrefix(rest[i+1], "-") {
					return true
				}
				val := strings.Trim(rest[i+1], `"'`)
				if !isLoopbackOrFalse(val) {
					return true
				}
				i++
			} else if strings.HasPrefix(tok, "--host=") {
				val := strings.Trim(strings.TrimPrefix(tok, "--host="), `"'`)
				if val == "" || !isLoopbackOrFalse(val) {
					return true
				}
			}
		}
	}
	return false
}

func findViteInvocationIndex(tokens []string) int {
	seenRunner := false
	for i := 0; i < len(tokens); i++ {
		tok := tokens[i]
		if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
			continue
		}
		if seenRunner {
			if tok == "--" {
				continue
			}
			if runnerValueFlags[tok] {
				i++
				continue
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
		}
		base := path.Base(strings.ReplaceAll(tok, "\\", "/"))
		if runnerPrefixes[base] {
			seenRunner = true
			continue
		}
		if base == "vite" || base == "vp" {
			return i
		}
		return -1
	}
	return -1
}
