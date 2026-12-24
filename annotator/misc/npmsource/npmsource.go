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

// Package npmsource implements an annotator for packages to determine where they were installed from.
// This is used to determine if NPM package is a locally-published package or not to
// identify package name collisions on the NPM registry.
package npmsource

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/annotator"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagejson/metadata"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name of the Annotator.
	Name = "misc/npm-source"
	// nodeModulesDirectory is the NPM node_modules directory.
	nodeModulesDirectory = "node_modules"
)

// Annotator adds annotations to NPM packages that are installed from the NPM repositories.
// This is used to determine if NPM package is a locally-published package or not to
// identify package name collisions on the NPM registry.
type Annotator struct{}

// New returns a new Annotator.
func New(_ *cpb.PluginConfig) (annotator.Annotator, error) { return &Annotator{}, nil }

// Name of the annotator.
func (*Annotator) Name() string { return "misc/npm-source" }

// Version of the annotator.
func (*Annotator) Version() int { return 1 }

// Requirements of the annotator.
func (*Annotator) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

// Annotate adds annotations to NPM packages from node_modules/.../package.json based on their lockfile sources.
func (a *Annotator) Annotate(ctx context.Context, input *annotator.ScanInput, results *inventory.Inventory) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if input == nil || input.ScanRoot == nil || results == nil {
		return nil
	}
	rootDirToPackages := MapNPMProjectRootsToPackages(results.Packages)
	var errs []error
	dirCache := make(map[string]resolvedDirEntry)
	for _, rootDir := range slices.Sorted(maps.Keys(rootDirToPackages)) {
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			return errors.Join(errs...)
		}
		pkgs := rootDirToPackages[rootDir]
		relRoot, relErr := toScanRootRelPath(rootDir, input.ScanRoot.Path)
		if relErr != nil {
			errs = append(errs, fmt.Errorf("%s failed to get relative path for %q from base %q: %w", a.Name(), rootDir, input.ScanRoot.Path, relErr))
			continue
		}
		entry := resolveLockfileWithAncestors(ctx, relRoot, input.ScanRoot.FS, dirCache)
		if entry.err != nil {
			if errors.Is(entry.err, context.Canceled) || errors.Is(entry.err, context.DeadlineExceeded) {
				errs = append(errs, entry.err)
				return errors.Join(errs...)
			}
			errs = append(errs, fmt.Errorf("%s failed to resolve lockfile in %q: %w", a.Name(), rootDir, entry.err))
		}
		for _, pkg := range pkgs {
			if err := ctx.Err(); err != nil {
				errs = append(errs, err)
				return errors.Join(errs...)
			}
			if pkg.Metadata == nil {
				pkg.Metadata = &metadata.JavascriptPackageJSONMetadata{}
			}
			castedMetadata, ok := pkg.Metadata.(*metadata.JavascriptPackageJSONMetadata)
			if !ok {
				errs = append(errs, fmt.Errorf("%s expected type *metadata.JavascriptPackageJSONMetadata but got %T for package %q", a.Name(), pkg.Metadata, pkg.Name))
				continue
			}
			castedMetadata.Source = lookupPackageSource(pkg, input.ScanRoot.Path, entry.lockRootDir, entry.data)
		}
	}
	return errors.Join(errs...)
}

// ResolvedFromLockfile looks for lockfiles in the given root directory and returns a map of package
// names in the lockfile and the source of the package.
// The first non-empty lockfile it finds per the priority list gets parsed and returned.
// Supported lockfiles (in priority order):
// 1. npm-shrinkwrap.json
// 2. package-lock.json
// 3. yarn.lock
// 4. pnpm-lock.yaml
// 5. bun.lock
// 6. node_modules/.package-lock.json
//
// Unsupported or binary formats (such as bun.lockb, deno.lock, and Yarn PnP zip caches)
// and entries that omit registry URLs fail closed to metadata.Unknown.
func ResolvedFromLockfile(root string, fsys scalibrfs.FS) (map[string]metadata.NPMPackageSource, error) {
	data, err := resolveLockfileInDir(context.Background(), root, fsys)
	if err != nil {
		return nil, err
	}
	if data == nil {
		return nil, nil
	}
	return data.byName, nil
}

// NPMPackageSource returns the source of the NPM package based on the resolved field in the lockfile.
func NPMPackageSource(resolved string) metadata.NPMPackageSource {
	if resolved == "" {
		return metadata.Unknown
	}
	if hasLocalScheme(resolved) {
		return metadata.Local
	}
	u, err := url.Parse(resolved)
	if err != nil || u.User != nil || strings.Contains(u.Path, `\`) {
		return metadata.Other
	}
	scheme, ok := toASCIILower(u.Scheme)
	if !ok {
		return metadata.Other
	}
	host, ok := toASCIILower(u.Hostname())
	if !ok || host == "" {
		return metadata.Other
	}
	port := u.Port()
	cleanPath := path.Clean(u.Path)
	if scheme == "https" && (port == "" || port == "443") &&
		(host == "registry.npmjs.org" || host == "registry.yarnpkg.com") &&
		strings.HasPrefix(cleanPath, "/") {
		return metadata.PublicRegistry
	}
	return metadata.Other
}

// MapNPMProjectRootsToPackages maps the root-level directories to packages where they were installed from.
// Note that only NPM packages from root/node_modules/.../package.json (including scan-root
// node_modules/.../package.json) are considered.
func MapNPMProjectRootsToPackages(packages []*extractor.Package) map[string][]*extractor.Package {
	rootsToPackages := map[string][]*extractor.Package{}
	for _, pkg := range packages {
		if pkg.Location.Descriptor == nil || pkg.Location.Descriptor.File == nil || pkg.PURLType != purl.TypeNPM {
			continue
		}

		root := npmProjectRootDirectory(pkg.Location.Descriptor.File.Path)
		if root == "" {
			continue
		}
		rootsToPackages[root] = append(rootsToPackages[root], pkg)
	}
	return rootsToPackages
}

func npmProjectRootDirectory(rawPath string) string {
	if rawPath == "" {
		return ""
	}
	slash := filepath.ToSlash(rawPath)
	segs := strings.Split(slash, "/")
	if len(segs) < 2 || segs[len(segs)-1] != "package.json" {
		return ""
	}
	nmIdx := slices.Index(segs, nodeModulesDirectory)
	if nmIdx < 0 || nmIdx >= len(segs)-1 || slices.Contains(segs[nmIdx+1:], "..") {
		return ""
	}
	if nmIdx == 0 {
		return "."
	}
	if nmIdx == 1 && segs[0] == "" {
		return "/"
	}
	if nmIdx == 1 && isWindowsDrive(segs[0]) {
		return filepath.FromSlash(segs[0] + "/")
	}
	rootSlash := strings.Join(segs[:nmIdx], "/")
	if filepath.IsAbs(rawPath) {
		return filepath.FromSlash(rootSlash)
	}
	return rootSlash
}

func toScanRootRelPath(rawPath string, scanRootPath string) (string, error) {
	if rawPath == "" {
		return "", errors.New("empty path")
	}
	if filepath.IsAbs(rawPath) {
		if scanRootPath == "" {
			clean := path.Clean(strings.TrimPrefix(filepath.ToSlash(rawPath), "/"))
			if clean == ".." || strings.HasPrefix(clean, "../") {
				return "", fmt.Errorf("path %q escapes scan root", rawPath)
			}
			return clean, nil
		}
		rel, err := filepath.Rel(scanRootPath, rawPath)
		if err != nil {
			return "", err
		}
		clean := path.Clean(filepath.ToSlash(rel))
		if clean == ".." || strings.HasPrefix(clean, "../") {
			return "", fmt.Errorf("path %q escapes scan root %q", rawPath, scanRootPath)
		}
		return clean, nil
	}
	clean := path.Clean(filepath.ToSlash(rawPath))
	if clean == ".." || strings.HasPrefix(clean, "../") || strings.HasPrefix(clean, "/") {
		return "", fmt.Errorf("path %q escapes scan root", rawPath)
	}
	return clean, nil
}

func relFromLockRoot(relPkgDir string, lockRootDir string) (string, bool) {
	if lockRootDir == "" || lockRootDir == "." {
		return relPkgDir, true
	}
	if relPkgDir == lockRootDir {
		return ".", true
	}
	return strings.CutPrefix(relPkgDir, lockRootDir+"/")
}

func lookupPackageSource(pkg *extractor.Package, scanRootPath string, lockRootDir string, data *resolvedLockfileData) metadata.NPMPackageSource {
	if data == nil {
		return metadata.Unknown
	}
	if pkg.Location.Descriptor != nil && pkg.Location.Descriptor.File != nil {
		if relFile, err := toScanRootRelPath(pkg.Location.Descriptor.File.Path, scanRootPath); err == nil {
			relPkgDir := path.Dir(relFile)
			if relFromLock, ok := relFromLockRoot(relPkgDir, lockRootDir); ok {
				if data.skippedPaths[relFromLock] {
					return metadata.Unknown
				}
				if src, found := data.byPath[relFromLock]; found {
					return src
				}
			}
		}
	}
	if pkg.Version != "" {
		if src, found := data.byNameVersion[nameVersionKey{name: pkg.Name, version: pkg.Version}]; found {
			return src
		}
	}
	if src, found := data.byName[pkg.Name]; found {
		return src
	}
	return metadata.Unknown
}

func isWindowsDrive(seg string) bool {
	if len(seg) != 2 || seg[1] != ':' {
		return false
	}
	c := seg[0]
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func hasSchemePrefix(s string, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func hasLocalScheme(s string) bool {
	return hasSchemePrefix(s, "file:") ||
		hasSchemePrefix(s, "link:") ||
		hasSchemePrefix(s, "workspace:") ||
		hasSchemePrefix(s, "portal:")
}

func toASCIILower(s string) (string, bool) {
	var b strings.Builder
	b.Grow(len(s))
	for i := range len(s) {
		c := s[i]
		if c >= 0x80 {
			return "", false
		}
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		b.WriteByte(c)
	}
	return b.String(), true
}
