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

// Package pipfilelock extracts Pipfile.lock files.
package pipfilelock

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/osv"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this extractor.
	Name = "python/pipfilelock"

	// Top-level JSON keys in Pipfile.lock. Every key other than jsonMeta is a package category,
	// and projects can define their own in addition to default and develop.
	// https://pipenv.pypa.io/en/latest/pipfile.html#custom-package-categories
	jsonMeta         = "_meta"
	jsonGroupDefault = "default"
	jsonGroupDevelop = "develop"

	// Keyword that SCALIBR uses for packages in the dev group.
	groupDev = "dev"
)

type pipenvPackage struct {
	Version string `json:"version"`
}

// Extractor extracts python packages from Pipfile.lock files.
type Extractor struct{}

// New returns a new instance of the extractor.
func New(_ *cpb.PluginConfig) (filesystem.Extractor, error) { return &Extractor{}, nil }

// Name of the extractor
func (e Extractor) Name() string { return Name }

// Version of the extractor
func (e Extractor) Version() int { return 0 }

// Requirements of the extractor
func (e Extractor) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

// FileRequired returns true if the specified file matches Pipenv lockfile patterns.
func (e Extractor) FileRequired(api filesystem.FileAPI) bool {
	return filepath.Base(api.Path()) == "Pipfile.lock"
}

// Extract extracts packages from Pipfile.lock files passed through the scan input.
func (e Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	content, err := io.ReadAll(input.Reader)
	if err != nil {
		return inventory.Inventory{}, fmt.Errorf("could not read: %w", err)
	}

	if len(strings.TrimSpace(string(content))) == 0 {
		return inventory.Inventory{}, nil
	}

	var sections map[string]json.RawMessage
	if err := json.Unmarshal(content, &sections); err != nil {
		return inventory.Inventory{}, fmt.Errorf("could not extract: %w", err)
	}
	delete(sections, jsonMeta)

	details := make(map[string]*extractor.Package)

	for _, category := range sortedCategories(sections) {
		var packages map[string]pipenvPackage
		if err := json.Unmarshal(sections[category], &packages); err != nil {
			return inventory.Inventory{}, fmt.Errorf("could not extract category %q: %w", category, err)
		}
		addPkgDetails(input.Path, content, details, packages, category)
	}

	return inventory.Inventory{Packages: slices.Collect(maps.Values(details))}, nil
}

// sortedCategories returns the category names with default and develop first, since the first
// category a package is found in determines its location.
func sortedCategories(sections map[string]json.RawMessage) []string {
	categories := make([]string, 0, len(sections))
	for _, category := range []string{jsonGroupDefault, jsonGroupDevelop} {
		if _, ok := sections[category]; ok {
			categories = append(categories, category)
		}
	}
	for _, category := range slices.Sorted(maps.Keys(sections)) {
		if category != jsonGroupDefault && category != jsonGroupDevelop {
			categories = append(categories, category)
		}
	}
	return categories
}

// depGroups returns the dependency groups for packages in the given category.
func depGroups(category string) []string {
	switch category {
	case jsonGroupDefault:
		return []string{}
	case jsonGroupDevelop:
		return []string{groupDev}
	default:
		return []string{category}
	}
}

func addPkgDetails(path string, content []byte, details map[string]*extractor.Package, packages map[string]pipenvPackage, category string) {
	groups := depGroups(category)

	for name, pipenvPackage := range packages {
		if pipenvPackage.Version == "" {
			continue
		}

		// All pipenv package versions should be pinned with a ==
		// If it is not, this lockfile is not in the format we expect.
		if !strings.HasPrefix(pipenvPackage.Version, "==") || len(pipenvPackage.Version) < 3 {
			// Potentially log a warning here
			continue
		}

		version := pipenvPackage.Version[2:]

		if existing, ok := details[name+"@"+version]; ok {
			// Packages without groups are in default, so they stay ungrouped.
			metadata := existing.Metadata.(*osv.DepGroupMetadata)
			if len(metadata.DepGroupVals) > 0 && !slices.Contains(metadata.DepGroupVals, groups[0]) {
				metadata.DepGroupVals = append(metadata.DepGroupVals, groups[0])
			}
			continue
		}

		line := findLineNumber(content, category, name)

		var loc extractor.PackageLocation
		if line > 0 {
			loc = extractor.LocationFromPathAndLine(path, line)
		} else {
			log.Debugf("Failed to find line number for package %s in category %s of %s", name, category, path)
			loc = extractor.LocationFromPath(path)
		}

		pkg := &extractor.Package{
			Name:     name,
			Version:  version,
			PURLType: purl.TypePyPi,
			Metadata: &osv.DepGroupMetadata{
				DepGroupVals: slices.Clone(groups),
			},
			Location: loc,
		}

		details[name+"@"+version] = pkg
	}
}

// findLineNumber scans the JSON content to find the line number of a package in the given category.
func findLineNumber(content []byte, category string, pkgName string) int {
	scanner := bufio.NewScanner(bytes.NewReader(content))
	inCategory := false
	lineIdx := 0
	// Number of objects that are open at the start of the line. Categories are keys at depth 1 and
	// packages are keys at depth 2, which matters when a package and a category share a name.
	depth := 0

	categoryKey := fmt.Sprintf("%q:", category)
	pkgKey := fmt.Sprintf("%q:", pkgName)

	for scanner.Scan() {
		lineIdx++
		trimmed := strings.TrimSpace(scanner.Text())

		if strings.HasPrefix(trimmed, "}") {
			depth--
		}
		if depth == 1 {
			inCategory = strings.HasPrefix(trimmed, categoryKey)
		}
		if depth == 2 && inCategory && strings.HasPrefix(trimmed, pkgKey) {
			return lineIdx
		}
		if strings.HasSuffix(trimmed, "{") {
			depth++
		}
	}
	return 0
}

var _ filesystem.Extractor = Extractor{}
