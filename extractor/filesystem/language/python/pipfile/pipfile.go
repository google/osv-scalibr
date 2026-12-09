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

// Package pipfile extracts Pipfile dependencies.
package pipfile

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"
	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	pyinternal "github.com/google/osv-scalibr/extractor/filesystem/language/python/internal"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
)

const (
	// Name is the unique name of this extractor.
	Name = "python/pipfile"
)

type pipfileDoc struct {
	Packages    map[string]any `toml:"packages"`
	DevPackages map[string]any `toml:"dev-packages"`
}

// Extractor extracts Python packages from Pipfile manifests.
type Extractor struct{}

// New returns a new instance of the extractor.
func New(_ *cpb.PluginConfig) (filesystem.Extractor, error) { return &Extractor{}, nil }

// Name of the extractor.
func (e Extractor) Name() string { return Name }

// Version of the extractor.
func (e Extractor) Version() int { return 0 }

// Requirements of the extractor.
func (e Extractor) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

// FileRequired returns true if the specified file matches Pipfile manifests.
func (e Extractor) FileRequired(api filesystem.FileAPI) bool {
	return filepath.Base(api.Path()) == "Pipfile"
}

// Extract extracts packages from Pipfile files passed through the scan input.
func (e Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	if err := ctx.Err(); err != nil {
		return inventory.Inventory{}, err
	}
	var doc pipfileDoc
	if _, err := toml.NewDecoder(input.Reader).Decode(&doc); err != nil {
		return inventory.Inventory{}, fmt.Errorf("could not extract: %w", err)
	}

	details := make(map[string]*extractor.Package)
	addPackages(details, doc.Packages, []string{}, input.Path)
	addPackages(details, doc.DevPackages, []string{"dev"}, input.Path)

	return inventory.Inventory{Packages: sortedPackages(details)}, nil
}

func addPackages(details map[string]*extractor.Package, packages map[string]any, groups []string, path string) {
	for rawName, val := range packages {
		name := pyinternal.NormalizeName(rawName)
		// Production packages take precedence over dev packages with the same name.
		if details[name] != nil || !pyinternal.IsValidName(name) {
			continue
		}

		rawSpec, extras, ok := extractSpec(val)
		if !ok {
			continue
		}

		verPart, _, _ := strings.Cut(rawSpec, ";")
		version, comparator := pyinternal.ParseVersionSpec(verPart)
		requirement := pyinternal.BuildRequirement(name, extras, rawSpec)

		details[name] = &extractor.Package{
			Name:     name,
			Version:  version,
			PURLType: purl.TypePyPi,
			Location: extractor.LocationFromPath(path),
			Metadata: &requirements.Metadata{
				DepGroupVals:      groups,
				Requirement:       requirement,
				VersionComparator: comparator,
			},
		}
	}
}

// extractSpec retrieves the raw version spec string and any extras from a
// Pipfile dependency value (a plain string or TOML inline table).
// It returns ok=true for PyPI dependencies and ok=false for VCS, path, URI,
// editable=true, env-var, or unsupported TOML value types that must be skipped.
func extractSpec(val any) (string, []string, bool) {
	switch v := val.(type) {
	case string:
		spec := strings.TrimSpace(v)
		if isNonPyPISpec(spec) {
			return "", nil, false
		}
		return spec, nil, true
	case map[string]any:
		// Skip entries that declare a non-PyPI source or editable = true.
		for k, attr := range v {
			switch strings.ToLower(k) {
			case "git", "hg", "svn", "bzr", "path", "file", "url", "uri":
				return "", nil, false
			case "editable":
				if editable, isBool := attr.(bool); isBool && editable {
					return "", nil, false
				}
			}
		}
		extras := extractExtras(v["extras"])
		verVal, hasVer := v["version"]
		if !hasVer {
			return "", extras, true
		}
		ver, isStr := verVal.(string)
		if !isStr {
			return "", nil, false
		}
		spec := strings.TrimSpace(ver)
		if isNonPyPISpec(spec) {
			return "", nil, false
		}
		return spec, extras, true
	}
	return "", nil, false
}

func isNonPyPISpec(spec string) bool {
	verPart, _, _ := strings.Cut(spec, ";")
	verPart = strings.TrimSpace(verPart)
	if verPart == "" || verPart == "*" {
		return false
	}
	if strings.ContainsAny(spec, "$@") || strings.Contains(verPart, "://") ||
		strings.ContainsAny(verPart, `/\:`) {
		return true
	}
	lower := strings.ToLower(verPart)
	for _, prefix := range []string{"git+", "hg+", "svn+", "bzr+", "file:", "."} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	for clause := range strings.SplitSeq(verPart, ",") {
		clause = strings.TrimSpace(clause)
		if clause == "" {
			return true
		}
		for _, sep := range []string{"===", "==", ">=", "<=", "~=", "!=", ">", "<"} {
			if after, ok := strings.CutPrefix(clause, sep); ok {
				clause = strings.TrimSpace(after)
				break
			}
		}
		if strings.ContainsAny(clause, " \t") {
			return true
		}
	}
	return false
}

func extractExtras(raw any) []string {
	var extras []string
	switch v := raw.(type) {
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					extras = append(extras, trimmed)
				}
			}
		}
	case []string:
		for _, s := range v {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				extras = append(extras, trimmed)
			}
		}
	}
	return extras
}

func sortedPackages(packages map[string]*extractor.Package) []*extractor.Package {
	pkgs := slices.Collect(maps.Values(packages))
	slices.SortFunc(pkgs, func(a, b *extractor.Package) int {
		return cmp.Compare(a.Name, b.Name)
	})
	return pkgs
}

var _ filesystem.Extractor = Extractor{}
