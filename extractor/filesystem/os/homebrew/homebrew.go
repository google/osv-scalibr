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

// Package homebrew extracts package information from OSX homebrew INSTALL_RECEIPT.json files.
package homebrew

import (
	"bufio"
	"context"
	"io/fs"
	"path"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/os/homebrew/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this extractor.
	Name = "os/homebrew"

	caskPath       = "caskroom"
	cellarPath     = "cellar"
	cellarFileName = "install_receipt.json"
	caskFileName1  = ".wrapper.sh"
	caskFileName2  = "source.properties"
	caskFileName3  = ".app"
)

// BrewPackage struct holds homebrew package information from homebrew package path.
// ../${appClass}/${appName}/${version}/${appFile}
// e.g. ../Caskroom/firefox/1.1/firefox.wrapper.sh or ../Cellar/tree/1.1/INSTALL_RECEIPT.json
type BrewPackage struct {
	AppName        string
	AppVersion     string
	AppFile        string
	AppExt         string
	AppFormulaPath string
}

// Extractor extracts software details from a OSX Homebrew package path.
type Extractor struct{}

var _ filesystem.PathOnlyExtractor = Extractor{}

// New returns a new instance of the extractor.
func New(_ *cpb.PluginConfig) (filesystem.Extractor, error) { return &Extractor{}, nil }

// Name of the extractor.
func (e Extractor) Name() string { return Name }

// Version of the extractor.
func (e Extractor) Version() int { return 0 }

// Requirements of the extractor.
func (e Extractor) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{OS: plugin.OSUnix}
}

// FileRequired returns true if the specified file path matches the homebrew path.
func (e Extractor) FileRequired(api filesystem.FileAPI) bool {
	filePath := strings.ToLower(api.Path())
	// Homebrew installs are in the following paths:
	// ../Cellar/${appName}/${version}/... or ../Caskroom/${appName}/${version}/...
	// Example of paths:
	// /usr/local/Cellar/... ; /opt/homebrew/Caskroom/... ; /usr/local/Caskroom/...;
	// /Users/emat/homebrew/Caskroom/... etc.
	// Ensure correct Homebrew path and file-name relationships are met for both Cellar and Caskroom.
	return isCellar(filePath) || isCaskroom(api.Path())
}

// PathOnlyRequired reports whether path is a Caskroom .app bundle directory or
// symlink. Homebrew leaves that bundle in the version directory as a real
// directory or as a symlink to the installed app. The bundle is identified
// from its path, so the walker does not need to open or follow it.
func (e Extractor) PathOnlyRequired(api filesystem.FileAPI) bool {
	return isCaskApp(api.Path())
}

// isCellar verifies Path to filename relationship.
func isCellar(filePath string) bool {
	// ../Cellar/${appName}/${version}/INSTALL_RECEIPT.json
	return strings.HasSuffix(filePath, cellarFileName) && strings.Contains(filePath, cellarPath)
}

// isCaskroom reports whether filePath is a Homebrew cask marker.
// The path must contain a "caskroom" component, then a token, version, and
// marker (.wrapper.sh, source.properties, or an .app artifact). Markers nested
// inside an .app bundle are not casks of their own.
func isCaskroom(filePath string) bool {
	_, rel, ok := caskSplit(filePath)
	if !ok || insideAppBundle(rel) {
		return false
	}
	base := strings.ToLower(rel[len(rel)-1])
	switch {
	case strings.HasSuffix(base, caskFileName1):
		return true
	case strings.HasSuffix(base, caskFileName2):
		return true
	default:
		return path.Ext(base) == caskFileName3
	}
}

// isCaskApp reports whether filePath is a Caskroom .app artifact rather than
// another cask marker. The .app component may live in a subdirectory of the
// version directory (app "subdir/Foo.app") but not inside another .app bundle.
func isCaskApp(filePath string) bool {
	_, rel, ok := caskSplit(filePath)
	if !ok || insideAppBundle(rel) {
		return false
	}
	return path.Ext(strings.ToLower(rel[len(rel)-1])) == caskFileName3
}

// Extract parses the recognised Homebrew file path and returns information about the installed package.
func (e Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	p := SplitPath(input.Path)
	if p == nil || !keepCaskMarker(input.FS, input.Path) {
		return inventory.Inventory{}, nil
	}
	pkg := &extractor.Package{
		Name:     p.AppName,
		Version:  p.AppVersion,
		PURLType: purl.TypeBrew,
		Location: extractor.LocationFromPath(input.Path),
	}

	// If we found a formula file path, parse it and attach the metadata to the package.
	if p.AppFormulaPath != "" {
		pkg.Metadata = parseFormula(input.FS, p.AppFormulaPath)
	}

	return inventory.Inventory{Packages: []*extractor.Package{pkg}}, nil
}

// keepCaskMarker reports whether this cask path should produce a package.
// Cellar receipts and non-cask paths are unchanged. A version directory that
// contains an .app artifact is represented by exactly one of those artifacts,
// so sibling apps, nested bundles, and other marker files are not emitted again.
func keepCaskMarker(fsys fs.FS, origPath string) bool {
	if fsys == nil {
		return true
	}
	_, rel, ok := caskSplit(origPath)
	if !ok {
		return true
	}
	// A file inside an app bundle is not a second cask, even if Extract is
	// called on it directly.
	if insideAppBundle(rel) {
		return false
	}
	if !isCaskroom(origPath) {
		return true
	}
	return emitCaskMarker(fsys, origPath)
}

// emitCaskMarker chooses the single .app that represents a cask version when
// one is present. ReadDir lists symlink entries and does not follow them.
func emitCaskMarker(fsys fs.FS, origPath string) bool {
	versionDir, rel, ok := caskSplit(origPath)
	if !ok {
		return true
	}
	if insideAppBundle(rel) {
		return false
	}
	direct, found, err := canonicalDirectApp(fsys, versionDir)
	if err != nil {
		return true
	}
	if found {
		return len(rel) == 1 && rel[0] == direct
	}
	base := rel[len(rel)-1]
	if path.Ext(strings.ToLower(base)) != caskFileName3 {
		return true
	}
	best, okBest, err := canonicalDirectApp(fsys, parentDir(versionDir, rel))
	if err != nil || !okBest {
		return true
	}
	return base == best
}

// canonicalDirectApp returns the deterministic .app entry directly inside dir.
// Names are ordered case-insensitively, with a byte-order tie break.
func canonicalDirectApp(fsys fs.FS, dir string) (string, bool, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return "", false, err
	}
	best := ""
	found := false
	for _, ent := range entries {
		name := ent.Name()
		if path.Ext(strings.ToLower(name)) != caskFileName3 {
			continue
		}
		if !found || appNameLess(name, best) {
			best = name
			found = true
		}
	}
	return best, found, nil
}

func appNameLess(a, b string) bool {
	la := strings.ToLower(a)
	lb := strings.ToLower(b)
	if la != lb {
		return la < lb
	}
	return a < b
}

// caskSplit splits a Homebrew cask path into the version directory
// (caskroom/<token>/<version>) and the artifact path relative to it.
func caskSplit(origPath string) (string, []string, bool) {
	parts := strings.Split(origPath, "/")
	for i, part := range parts {
		if strings.ToLower(part) != caskPath || len(parts) < i+4 {
			continue
		}
		return strings.Join(parts[:i+3], "/"), parts[i+3:], true
	}
	return "", nil, false
}

// insideAppBundle reports whether rel, relative to a cask version directory,
// names something stored inside an .app bundle.
func insideAppBundle(rel []string) bool {
	if len(rel) < 2 {
		return false
	}
	for _, c := range rel[:len(rel)-1] {
		if path.Ext(strings.ToLower(c)) == caskFileName3 {
			return true
		}
	}
	return false
}

func parentDir(versionDir string, rel []string) string {
	if len(rel) <= 1 {
		return versionDir
	}
	parts := strings.Split(versionDir, "/")
	return strings.Join(append(parts, rel[:len(rel)-1]...), "/")
}

// SplitPath takes the package path and splits it into its recognised struct components
func SplitPath(origPath string) *BrewPackage {
	lowerPath := strings.ToLower(origPath)
	pathParts := strings.Split(lowerPath, "/")
	for i, pathPart := range pathParts {
		// Check if the path is a homebrew path and if the path is of a valid length.
		if (pathPart == cellarPath || pathPart == caskPath) && len(pathParts) > (i+3) {
			brewPackage := BrewPackage{
				AppName:    pathParts[i+1],
				AppVersion: pathParts[i+2],
				AppFile:    pathParts[i+3],
				AppExt:     pathParts[len(pathParts)-1],
			}
			// For Cellar packages, attempt to extract the formula file path.
			if pathPart == cellarPath {
				origPathParts := strings.Split(origPath, "/")
				formulaFilePath := path.Join(strings.Join(origPathParts[:i+3], "/"), ".brew", brewPackage.AppName+".rb")
				brewPackage.AppFormulaPath = formulaFilePath
			}
			return &brewPackage
		}
	}
	return nil
}

// Function parses Cellar/*/*/.brew/*.rb files to extract URL, Head, and Mirrors if possible.
func parseFormula(fs fs.FS, formulaFilePath string) *metadata.Metadata {
	metadata := &metadata.Metadata{}
	file, err := fs.Open(formulaFilePath)
	if err != nil {
		return metadata
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		s := scanner.Text()

		switch {
		case strings.HasPrefix(s, "  url "):
			metadata.URL = extractField(s)
		case strings.HasPrefix(s, "  head "):
			metadata.Head = extractField(s)
		case strings.HasPrefix(s, "  mirror "):
			mirror := extractField(s)
			if mirror != "" {
				metadata.Mirrors = append(metadata.Mirrors, mirror)
			}
		}
	}

	return metadata
}

func extractField(line string) string {
	parsed := strings.SplitN(line, "\"", 3)
	if len(parsed) < 2 {
		return ""
	}

	return parsed[1]
}
