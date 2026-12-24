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

package npmsource

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagejson/metadata"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/internal/dependencyfile/packagelockjson"
	"github.com/tidwall/jsonc"
	"gopkg.in/yaml.v3"
)

const (
	yarnMaxLineBytes = 1024 * 1024
	yarnMaxPatchWrap = 5
)

type lockfileKind int

const (
	lockfileKindNPM lockfileKind = iota
	lockfileKindYarn
	lockfileKindPnpm
	lockfileKindBun
)

type lockfileCandidate struct {
	relPath string
	kind    lockfileKind
}

// lockfilesByPriority is the ordered list of supported lockfiles checked in each candidate directory.
// Explicit root lockfiles are checked before node_modules/.package-lock.json so a stale hidden
// file does not shadow an active yarn.lock, pnpm-lock.yaml, or bun.lock.
var lockfilesByPriority = []lockfileCandidate{
	{relPath: "npm-shrinkwrap.json", kind: lockfileKindNPM},
	{relPath: "package-lock.json", kind: lockfileKindNPM},
	{relPath: "yarn.lock", kind: lockfileKindYarn},
	{relPath: "pnpm-lock.yaml", kind: lockfileKindPnpm},
	{relPath: "bun.lock", kind: lockfileKindBun},
	{relPath: nodeModulesDirectory + "/.package-lock.json", kind: lockfileKindNPM},
}

type nameVersionKey struct {
	name    string
	version string
}

type resolvedLockfileData struct {
	byPath        map[string]metadata.NPMPackageSource
	byNameVersion map[nameVersionKey]metadata.NPMPackageSource
	byName        map[string]metadata.NPMPackageSource
	skippedPaths  map[string]bool
}

func newResolvedLockfileData() *resolvedLockfileData {
	return &resolvedLockfileData{
		byPath:        make(map[string]metadata.NPMPackageSource),
		byNameVersion: make(map[nameVersionKey]metadata.NPMPackageSource),
		byName:        make(map[string]metadata.NPMPackageSource),
		skippedPaths:  make(map[string]bool),
	}
}

type resolvedDirEntry struct {
	data        *resolvedLockfileData
	lockRootDir string
	err         error
}

func resolveLockfileWithAncestors(ctx context.Context, startDir string, fsys scalibrfs.FS, cache map[string]resolvedDirEntry) resolvedDirEntry {
	var visited []string
	dir := startDir
	var found resolvedDirEntry
	for {
		if entry, ok := cache[dir]; ok {
			found = entry
			break
		}
		if err := ctx.Err(); err != nil {
			return resolvedDirEntry{err: err}
		}
		data, err := resolveLockfileInDir(ctx, dir, fsys)
		if err != nil {
			found = resolvedDirEntry{err: err}
			if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
				cache[dir] = found
			}
			break
		}
		if data != nil {
			found = resolvedDirEntry{data: data, lockRootDir: dir}
			cache[dir] = found
			break
		}
		visited = append(visited, dir)
		if dir == "." {
			cache[dir] = found
			break
		}
		parent := path.Dir(dir)
		if parent == dir || parent == ".." || strings.HasPrefix(parent, "../") {
			break
		}
		dir = parent
	}
	if !errors.Is(found.err, context.Canceled) && !errors.Is(found.err, context.DeadlineExceeded) {
		for _, v := range visited {
			cache[v] = found
		}
	}
	return found
}

func resolveLockfileInDir(ctx context.Context, root string, fsys scalibrfs.FS) (*resolvedLockfileData, error) {
	var errs []error
	cleanRoot := filepath.ToSlash(root)
	for _, candidate := range lockfilesByPriority {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lockfilePath := path.Join(cleanRoot, candidate.relPath)
		data, err := parseLockfile(ctx, lockfilePath, candidate.kind, fsys)
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return nil, err
			}
			errs = append(errs, fmt.Errorf("failed to resolve lockfile: %w", err))
			continue
		}
		if data == nil {
			continue
		}
		return data, nil
	}
	return nil, errors.Join(errs...)
}

func parseLockfile(ctx context.Context, lockfilePath string, kind lockfileKind, fsys scalibrfs.FS) (*resolvedLockfileData, error) {
	switch kind {
	case lockfileKindNPM:
		return parseNPMLockfile(ctx, lockfilePath, fsys)
	case lockfileKindYarn:
		return parseYarnLockfile(ctx, lockfilePath, fsys)
	case lockfileKindPnpm:
		return parsePnpmLockfile(ctx, lockfilePath, fsys)
	case lockfileKindBun:
		return parseBunLockfile(ctx, lockfilePath, fsys)
	default:
		return nil, fmt.Errorf("unsupported lockfile kind %d", kind)
	}
}

func parseNPMLockfile(ctx context.Context, lockfilePath string, fsys scalibrfs.FS) (*resolvedLockfileData, error) {
	raw, err := fs.ReadFile(fsys, lockfilePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	parsed := &packagelockjson.LockFile{}
	if err := json.Unmarshal(raw, parsed); err != nil {
		return nil, err
	}
	if parsed.Packages == nil && parsed.Dependencies == nil {
		return nil, fmt.Errorf("lockfile %q is empty", lockfilePath)
	}

	res := newResolvedLockfileData()
	if parsed.Packages != nil {
		if err := populateNPMPackages(ctx, parsed.Packages, res); err != nil {
			return nil, err
		}
	}
	if parsed.Dependencies != nil {
		if err := populateNPMDependencies(ctx, parsed.Dependencies, "", res); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func populateNPMPackages(ctx context.Context, packages map[string]packagelockjson.Package, res *resolvedLockfileData) error {
	keys := slices.Collect(maps.Keys(packages))
	slices.SortFunc(keys, compareNPMPackagePaths)

	for _, namePath := range keys {
		if err := ctx.Err(); err != nil {
			return err
		}
		if namePath == "" {
			continue
		}
		cleanPath := path.Clean(filepath.ToSlash(namePath))
		pkg := packages[namePath]
		if pkg.Link {
			res.skippedPaths[cleanPath] = true
			continue
		}
		pkgName := pkg.Name
		if pkgName == "" {
			pkgName = packageName(cleanPath)
		}
		src := NPMPackageSource(pkg.Resolved)
		res.byPath[cleanPath] = src
		if pkgName != "" && pkg.Version != "" {
			nv := nameVersionKey{name: pkgName, version: pkg.Version}
			if _, exists := res.byNameVersion[nv]; !exists {
				res.byNameVersion[nv] = src
			}
		}
		if pkgName != "" {
			if _, exists := res.byName[pkgName]; !exists {
				res.byName[pkgName] = src
			}
		}
	}
	return nil
}

func compareNPMPackagePaths(a string, b string) int {
	ca := path.Clean(filepath.ToSlash(a))
	cb := path.Clean(filepath.ToSlash(b))
	aNM := countNodeModulesSegments(ca)
	bNM := countNodeModulesSegments(cb)
	// Prefer entries inside node_modules over workspace root manifests.
	aHasNM := aNM > 0
	bHasNM := bNM > 0
	if aHasNM != bHasNM {
		if aHasNM {
			return -1
		}
		return 1
	}
	// Prefer shallower (hoisted) entries over deeply nested entries.
	if aNM != bNM {
		return cmp.Compare(aNM, bNM)
	}
	return cmp.Compare(ca, cb)
}

func countNodeModulesSegments(cleanSlashPath string) int {
	count := 0
	for seg := range strings.SplitSeq(cleanSlashPath, "/") {
		if seg == nodeModulesDirectory {
			count++
		}
	}
	return count
}

func populateNPMDependencies(ctx context.Context, deps map[string]packagelockjson.Dependency, parentPath string, res *resolvedLockfileData) error {
	for _, name := range slices.Sorted(maps.Keys(deps)) {
		if err := ctx.Err(); err != nil {
			return err
		}
		detail := deps[name]
		identifier, version := dependencyNameAndVersion(name, detail.Version)
		src := NPMPackageSource(detail.Resolved)
		if hasLocalScheme(detail.Version) {
			src = metadata.Local
		}
		var syntheticPath string
		if parentPath == "" {
			syntheticPath = nodeModulesDirectory + "/" + name
		} else {
			syntheticPath = parentPath + "/" + nodeModulesDirectory + "/" + name
		}
		if !res.skippedPaths[syntheticPath] {
			if _, exists := res.byPath[syntheticPath]; !exists {
				res.byPath[syntheticPath] = src
			}
		}
		if identifier != "" && version != "" {
			nv := nameVersionKey{name: identifier, version: version}
			if _, exists := res.byNameVersion[nv]; !exists {
				res.byNameVersion[nv] = src
			}
		}
		if identifier != "" {
			if _, exists := res.byName[identifier]; !exists {
				res.byName[identifier] = src
			}
		}
		if detail.Dependencies != nil {
			if err := populateNPMDependencies(ctx, detail.Dependencies, syntheticPath, res); err != nil {
				return err
			}
		}
	}
	return nil
}

func dependencyNameAndVersion(name string, version string) (string, string) {
	if rest, ok := strings.CutPrefix(version, "npm:"); ok {
		pkgName, ver, found := splitNameAtSpec(rest)
		if found && pkgName != "" {
			return pkgName, ver
		}
	}
	return name, version
}

func packageName(name string) string {
	maybeScope := path.Base(path.Dir(name))
	pkgName := path.Base(name)
	if strings.HasPrefix(maybeScope, "@") {
		pkgName = maybeScope + "/" + pkgName
	}
	return pkgName
}

type yarnBlock struct {
	header string
	props  []string
}

func parseYarnLockfile(ctx context.Context, lockfilePath string, fsys scalibrfs.FS) (*resolvedLockfileData, error) {
	f, err := fsys.Open(lockfilePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	if info, statErr := f.Stat(); statErr == nil && info.Size() == 0 {
		return nil, fmt.Errorf("lockfile %q is empty", lockfilePath)
	}

	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), yarnMaxLineBytes)

	var blocks []yarnBlock
	var current *yarnBlock
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line := strings.TrimRight(scanner.Text(), "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			if current != nil {
				blocks = append(blocks, *current)
			}
			current = &yarnBlock{header: trimmed}
			continue
		}
		if current == nil {
			return nil, fmt.Errorf("malformed yarn.lock %q: indented line before header", lockfilePath)
		}
		current.props = append(current.props, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if current != nil {
		blocks = append(blocks, *current)
	}

	res := newResolvedLockfileData()
	for _, block := range blocks {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if block.header == "__metadata:" {
			continue
		}
		headerBody := strings.TrimSuffix(block.header, ":")
		if strings.HasSuffix(headerBody, `@workspace:."`) || strings.HasSuffix(headerBody, "@workspace:.") {
			continue
		}
		addYarnBlock(block, res)
	}
	return res, nil
}

func addYarnBlock(block yarnBlock, res *resolvedLockfileData) {
	var version, resolved, resolution string
	for _, prop := range block.props {
		// Only inspect top-level 2-space indented properties of the package block.
		if !strings.HasPrefix(prop, "  ") || strings.HasPrefix(prop, "   ") {
			continue
		}
		trimmed := strings.TrimSpace(prop)
		if val, ok := parseYarnPropValue(trimmed, "version"); ok {
			version = val
		} else if val, ok := parseYarnPropValue(trimmed, "resolved"); ok {
			resolved = val
		} else if val, ok := parseYarnPropValue(trimmed, "resolution"); ok {
			resolution = val
		}
	}

	var src metadata.NPMPackageSource
	var names []string
	switch {
	case resolved != "":
		src = NPMPackageSource(resolved)
		names = extractYarnHeaderNames(block.header)
	case resolution != "":
		resName, locator, hasLoc := splitNameAtSpec(resolution)
		if hasLoc {
			src = classifyYarnBerryLocator(locator, 0)
		} else {
			src = metadata.Unknown
		}
		if resName != "" {
			names = []string{resName}
		} else {
			names = extractYarnHeaderNames(block.header)
		}
	default:
		var hasLocal bool
		names, hasLocal = extractYarnHeaderNamesAndLocal(block.header)
		if hasLocal {
			src = metadata.Local
		} else {
			src = metadata.Unknown
		}
	}

	for _, name := range names {
		if name == "" {
			continue
		}
		if version != "" {
			nv := nameVersionKey{name: name, version: version}
			if _, exists := res.byNameVersion[nv]; !exists {
				res.byNameVersion[nv] = src
			}
		}
		if _, exists := res.byName[name]; !exists {
			res.byName[name] = src
		}
	}
}

func parseYarnPropValue(trimmed string, key string) (string, bool) {
	for _, prefix := range []string{key + ":", key + " ", `"` + key + `":`, `"` + key + `" `} {
		if rest, ok := strings.CutPrefix(trimmed, prefix); ok {
			val := strings.TrimSpace(rest)
			val = strings.Trim(val, `"`)
			return val, true
		}
	}
	return "", false
}

func extractYarnHeaderNames(header string) []string {
	names, _ := extractYarnHeaderNamesAndLocal(header)
	return names
}

func extractYarnHeaderNamesAndLocal(header string) ([]string, bool) {
	body := strings.TrimSuffix(strings.TrimSpace(header), ":")
	seen := make(map[string]bool)
	var names []string
	hasLocal := false
	for part := range strings.SplitSeq(body, ",") {
		specEntry := strings.Trim(strings.TrimSpace(part), `"`)
		if specEntry == "" {
			continue
		}
		name, spec, hasSpec := splitNameAtSpec(specEntry)
		if hasSpec {
			if hasLocalScheme(spec) {
				hasLocal = true
			}
			if aliasRest, ok := strings.CutPrefix(spec, "npm:"); ok {
				if aliasName, _, found := splitNameAtSpec(aliasRest); found && aliasName != "" {
					name = aliasName
				}
			}
		}
		if name != "" && !seen[name] {
			seen[name] = true
			names = append(names, name)
		}
	}
	return names, hasLocal
}

func classifyYarnBerryLocator(locator string, depth int) metadata.NPMPackageSource {
	if locator == "" {
		return metadata.Unknown
	}
	if depth > yarnMaxPatchWrap {
		return metadata.Other
	}
	if rest, ok := strings.CutPrefix(locator, "virtual:"); ok {
		if _, inner, found := strings.Cut(rest, "#"); found {
			return classifyYarnBerryLocator(inner, depth+1)
		}
		return metadata.Unknown
	}
	if rest, ok := strings.CutPrefix(locator, "patch:"); ok {
		inner, _, _ := strings.Cut(rest, "#")
		inner, _, _ = strings.Cut(inner, "::")
		if unescaped, err := url.PathUnescape(inner); err == nil {
			inner = unescaped
		}
		if _, innerLoc, found := splitNameAtSpec(inner); found {
			return classifyYarnBerryLocator(innerLoc, depth+1)
		}
		return metadata.Unknown
	}
	if hasLocalScheme(locator) || hasSchemePrefix(locator, "exec:") {
		return metadata.Local
	}
	if hasHTTPScheme(locator) {
		rawURL, _, _ := strings.Cut(locator, "::")
		return NPMPackageSource(rawURL)
	}
	if hasSchemePrefix(locator, "npm:") {
		return metadata.Unknown
	}
	return metadata.Other
}

type pnpmLockPackageResolution struct {
	Tarball   string `yaml:"tarball"`
	Commit    string `yaml:"commit"`
	Repo      string `yaml:"repo"`
	Type      string `yaml:"type"`
	Directory string `yaml:"directory"`
}

type pnpmLockPackage struct {
	Resolution pnpmLockPackageResolution `yaml:"resolution"`
	Name       string                    `yaml:"name"`
	Version    string                    `yaml:"version"`
}

type pnpmLockfileDoc struct {
	Version  string                     `yaml:"lockfileVersion"`
	Packages map[string]pnpmLockPackage `yaml:"packages,omitempty"`
}

func parsePnpmLockfile(ctx context.Context, lockfilePath string, fsys scalibrfs.FS) (*resolvedLockfileData, error) {
	f, err := fsys.Open(lockfilePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer func() { _ = f.Close() }()

	if info, statErr := f.Stat(); statErr == nil && info.Size() == 0 {
		return nil, fmt.Errorf("lockfile %q is empty", lockfilePath)
	}

	dec := yaml.NewDecoder(f)
	res := newResolvedLockfileData()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var doc pnpmLockfileDoc
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		var lockVer float64
		if v, parseErr := strconv.ParseFloat(strings.Trim(doc.Version, `'"`), 64); parseErr == nil {
			lockVer = v
		}
		for _, key := range slices.Sorted(maps.Keys(doc.Packages)) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			pkg := doc.Packages[key]
			addPnpmPackage(key, lockVer, pkg, res)
		}
	}
	return res, nil
}

func addPnpmPackage(rawKey string, lockVer float64, pkg pnpmLockPackage, res *resolvedLockfileData) {
	info := parsePnpmKey(rawKey, lockVer)
	name := info.name
	if pkg.Name != "" {
		name = pkg.Name
	}
	version := info.version
	if pkg.Version != "" {
		version = pkg.Version
	}
	if name == "" {
		return
	}

	var src metadata.NPMPackageSource
	switch {
	case pkg.Resolution.Tarball != "":
		src = NPMPackageSource(pkg.Resolution.Tarball)
	case pkg.Resolution.Type == "directory" || pkg.Resolution.Directory != "" || info.isLocal:
		src = metadata.Local
	case pkg.Resolution.Repo != "" || pkg.Resolution.Commit != "" || pkg.Resolution.Type == "git" || info.isGit:
		src = metadata.Other
	case info.urlSpec != "":
		src = NPMPackageSource(info.urlSpec)
	default:
		src = metadata.Unknown
	}

	if version != "" {
		nv := nameVersionKey{name: name, version: version}
		if _, exists := res.byNameVersion[nv]; !exists {
			res.byNameVersion[nv] = src
		}
	}
	if _, exists := res.byName[name]; !exists {
		res.byName[name] = src
	}
}

type pnpmKeyInfo struct {
	name    string
	version string
	urlSpec string
	isLocal bool
	isGit   bool
}

func parsePnpmKey(rawKey string, lockVer float64) pnpmKeyInfo {
	key := strings.Trim(rawKey, `'"`)
	if hasLocalScheme(key) {
		return pnpmKeyInfo{isLocal: true}
	}
	if lockVer < 9.0 && hasPnpmDomainPrefix(key) {
		_, rest, _ := strings.Cut(key, "/")
		info := parsePnpmSlashKey("/" + rest)
		info.urlSpec = "https://" + key
		return info
	}
	if strings.HasPrefix(key, "/") {
		return parsePnpmSlashKey(key)
	}
	cleanKey, _, _ := strings.Cut(key, "(")
	name, spec, hasSpec := splitNameAtSpec(cleanKey)
	if !hasSpec {
		return pnpmKeyInfo{name: name}
	}
	if hasLocalScheme(spec) {
		return pnpmKeyInfo{name: name, isLocal: true}
	}
	if hasHTTPScheme(spec) {
		return pnpmKeyInfo{name: name, urlSpec: spec}
	}
	if isGitSpec(spec) {
		return pnpmKeyInfo{name: name, isGit: true}
	}
	version, _, _ := strings.Cut(spec, "_")
	return pnpmKeyInfo{name: name, version: version}
}

func parsePnpmSlashKey(key string) pnpmKeyInfo {
	cleanKey, _, _ := strings.Cut(strings.TrimPrefix(key, "/"), "(")
	parts := strings.Split(cleanKey, "/")
	if len(parts) == 0 {
		return pnpmKeyInfo{}
	}
	var name string
	var rest []string
	if strings.HasPrefix(parts[0], "@") && len(parts) >= 2 {
		name = parts[0] + "/" + parts[1]
		rest = parts[2:]
	} else {
		name = parts[0]
		rest = parts[1:]
	}
	var version string
	if len(rest) > 0 {
		version = rest[0]
	} else if parsedName, spec, ok := splitNameAtSpec(name); ok {
		name = parsedName
		version = spec
	}
	if hasLocalScheme(version) {
		return pnpmKeyInfo{name: name, isLocal: true}
	}
	if hasHTTPScheme(version) {
		return pnpmKeyInfo{name: name, urlSpec: version}
	}
	if isGitSpec(version) {
		return pnpmKeyInfo{name: name, isGit: true}
	}
	version, _, _ = strings.Cut(version, "_")
	return pnpmKeyInfo{name: name, version: version}
}

func hasPnpmDomainPrefix(key string) bool {
	if strings.HasPrefix(key, "/") || strings.HasPrefix(key, "@") || strings.HasPrefix(key, ".") {
		return false
	}
	first, _, ok := strings.Cut(key, "/")
	if !ok || !strings.Contains(first, ".") {
		return false
	}
	return !strings.ContainsAny(first, "@:")
}

type bunLockfile struct {
	Version  int              `json:"lockfileVersion"`
	Packages map[string][]any `json:"packages"`
}

func parseBunLockfile(ctx context.Context, lockfilePath string, fsys scalibrfs.FS) (*resolvedLockfileData, error) {
	raw, err := fs.ReadFile(fsys, lockfilePath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}

	var parsed bunLockfile
	if err := json.Unmarshal(jsonc.ToJSON(raw), &parsed); err != nil {
		return nil, err
	}

	res := newResolvedLockfileData()
	keys := slices.Collect(maps.Keys(parsed.Packages))
	slices.SortFunc(keys, func(a string, b string) int {
		aPath := bunKeyToNodeModulesPath(a)
		bPath := bunKeyToNodeModulesPath(b)
		if c := cmp.Compare(countNodeModulesSegments(aPath), countNodeModulesSegments(bPath)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})

	for _, key := range keys {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		tuple := parsed.Packages[key]
		if len(tuple) == 0 {
			continue
		}
		first, ok := tuple[0].(string)
		if !ok {
			continue
		}
		realName, spec, _ := splitNameAtSpec(first)
		var version string
		var src metadata.NPMPackageSource
		switch {
		case hasLocalScheme(spec) || strings.HasPrefix(spec, "./") || strings.HasPrefix(spec, "../") || strings.HasPrefix(spec, "/"):
			src = metadata.Local
		case hasHTTPScheme(spec):
			src = NPMPackageSource(spec)
		case isGitSpec(spec) || strings.ContainsAny(spec, "#/"):
			src = metadata.Other
		default:
			version = spec
			src = metadata.Unknown
			if len(tuple) >= 2 {
				if resolvedURL, isStr := tuple[1].(string); isStr && resolvedURL != "" {
					src = NPMPackageSource(resolvedURL)
				}
			}
		}

		if nmPath := bunKeyToNodeModulesPath(key); nmPath != "" {
			res.byPath[nmPath] = src
		}
		if realName != "" && version != "" {
			nv := nameVersionKey{name: realName, version: version}
			if _, exists := res.byNameVersion[nv]; !exists {
				res.byNameVersion[nv] = src
			}
		}
		if realName != "" {
			if _, exists := res.byName[realName]; !exists {
				res.byName[realName] = src
			}
		}
	}
	return res, nil
}

func bunKeyToNodeModulesPath(key string) string {
	clean := strings.Trim(path.Clean(filepath.ToSlash(key)), "/")
	if clean == "" || clean == "." {
		return ""
	}
	parts := strings.Split(clean, "/")
	var nmParts []string
	for i := 0; i < len(parts); i++ {
		if parts[i] == "" || parts[i] == "." || parts[i] == ".." {
			return ""
		}
		if strings.HasPrefix(parts[i], "@") && i+1 < len(parts) {
			nmParts = append(nmParts, nodeModulesDirectory, parts[i]+"/"+parts[i+1])
			i++
		} else {
			nmParts = append(nmParts, nodeModulesDirectory, parts[i])
		}
	}
	return strings.Join(nmParts, "/")
}

func splitNameAtSpec(s string) (string, string, bool) {
	trimmed, isScoped := strings.CutPrefix(s, "@")
	name, spec, found := strings.Cut(trimmed, "@")
	if isScoped {
		name = "@" + name
	}
	return name, spec, found
}

func hasHTTPScheme(s string) bool {
	return hasSchemePrefix(s, "http://") || hasSchemePrefix(s, "https://")
}

func isGitSpec(s string) bool {
	return hasSchemePrefix(s, "git+") ||
		hasSchemePrefix(s, "git:") ||
		hasSchemePrefix(s, "github:") ||
		hasSchemePrefix(s, "gitlab:") ||
		hasSchemePrefix(s, "bitbucket:") ||
		hasSchemePrefix(s, "ssh:")
}
