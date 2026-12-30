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

// Package gomod extracts go.mod files.
package gomod

import (
	"context"
	"fmt"
	"go/version"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	gocommon "github.com/google/osv-scalibr/extractor/filesystem/language/golang/common"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/location"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"golang.org/x/mod/modfile"
)

const (
	// Name is the unique name of this extractor.
	Name = "go/gomod"
)

// Extractor extracts go packages from a go.mod file.
//
// The output is not sorted and will not be in a consistent order
type Extractor struct {
	excludeIndirect bool
	includeStdlib   bool
}

// New returns a new instance of the extractor with the default configuration.
func New(cfg *cpb.PluginConfig) (filesystem.Extractor, error) {
	specific := plugin.FindConfig(cfg, func(c *cpb.PluginSpecificConfig) *cpb.GoModConfig { return c.GetGoMod() })
	return &Extractor{
		excludeIndirect: specific.GetExcludeIndirect(),
		includeStdlib:   specific.GetIncludeStdlib(),
	}, nil
}

// Name of the extractor.
func (e Extractor) Name() string { return Name }

// Version of the extractor.
func (e Extractor) Version() int { return 1 }

// Requirements of the extractor.
func (e Extractor) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

// FileRequired returns true if the specified file matches go.mod files.
//
// go.sum is not considered since the 'go.mod' file
// is necessary to determine the Go version before opening it.
func (e Extractor) FileRequired(api filesystem.FileAPI) bool {
	return filepath.Base(api.Path()) == "go.mod"
}

type goVersion = string

type pkgKey struct {
	name    string
	version string
}

// Extract extracts packages from a go.mod file passed through the scan input.
func (e Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	pkgs, goVersion, err := e.extractGoMod(input)
	if err != nil {
		return inventory.Inventory{}, fmt.Errorf("could not extract: %w", err)
	}

	// At go 1.17 and above, the go command adds an indirect requirement for each module that provides any
	// package imported (even indirectly) by a package or test in the main module or passed as an argument to go get.
	// goVersion is that language version. A missing go directive means 1.16,
	// and a toolchain line does not change it.
	// https://go.dev/ref/mod#go-mod-file-go
	if version.Compare("go"+goVersion, "go1.17") >= 0 {
		return inventory.Inventory{Packages: slices.Collect(maps.Values(pkgs))}, nil
	}

	// For versions below 1.17 extract indirect dependencies from the go.sum file
	sumPkgs, err := extractFromSum(input)
	if err != nil {
		log.Debugf("could not extract from %s's sum file: %v", input.Path, err)
		return inventory.Inventory{Packages: slices.Collect(maps.Values(pkgs))}, nil
	}

	// merge go.sum packages with go.mod ones
	for k, sumPkg := range sumPkgs {
		if pkg, ok := pkgs[k]; ok {
			// if the dependency is already present then add `go.sum` to its related locations
			pkg.Location.Related = append(pkg.Location.Related, *sumPkg.Location.Descriptor)
		} else if !e.excludeIndirect {
			// otherwise add a new dependency to the package
			pkgs[k] = sumPkg
		}
	}

	return inventory.Inventory{Packages: slices.Collect(maps.Values(pkgs))}, nil
}

func (e Extractor) extractGoMod(input *filesystem.ScanInput) (map[pkgKey]*extractor.Package, goVersion, error) {
	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return nil, "", err
	}

	parsedLockfile, err := modfile.Parse(input.Path, b, nil)
	if err != nil {
		return nil, "", err
	}

	// Store the packages in a map since they might be overwritten by later entries.
	packages := map[pkgKey]*extractor.Package{}

	for _, require := range parsedLockfile.Require {
		// Skip indirect dependencies based on the configuration.
		if e.excludeIndirect && require.Indirect {
			continue
		}

		name := require.Mod.Path
		version := strings.TrimPrefix(require.Mod.Version, "v")
		pkg := &extractor.Package{
			Name:     name,
			Version:  version,
			PURLType: purl.TypeGolang,
			Location: extractor.LocationFromPathAndLine(input.Path, require.Syntax.Start.Line),
		}
		gocommon.SetVersionMetadata(pkg)
		packages[pkgKey{name: name, version: version}] = pkg
	}

	// Apply go.mod replace directives to the identified packages by updating their
	// names+versions as instructed by the directive.
	for _, replace := range parsedLockfile.Replace {
		var replacements []pkgKey

		if replace.Old.Version == "" {
			// If the version to replace is omitted, all versions of the module are replaced.
			for k, pkg := range packages {
				if pkg.Name == replace.Old.Path {
					replacements = append(replacements, k)
				}
			}
		} else {
			// If the version to replace is specified only that specific version of the
			// module is replaced.
			s := pkgKey{name: replace.Old.Path, version: strings.TrimPrefix(replace.Old.Version, "v")}

			// A `replace` directive has no effect if the name or version to replace is not present.
			if _, ok := packages[s]; ok {
				replacements = []pkgKey{s}
			}
		}

		for _, replacement := range replacements {
			pkg := packages[replacement]
			pkg.Location = extractor.LocationFromPathAndLine(input.Path, replace.Syntax.Start.Line)
			gocommon.ApplyReplacement(pkg, replace.New.Path, replace.New.Version)
		}
	}

	// moduleGoVersion is the language version from the go directive.
	// A missing directive is go 1.16 (https://go.dev/ref/mod#go-mod-file-go).
	// Indirect dependencies come from go.sum only below 1.17.
	// A toolchain line selects the stdlib version and does not change it.
	moduleGoVersion := "1.16"
	stdlibVersion := ""
	stdlibLine := 0
	if parsedLockfile.Go != nil && parsedLockfile.Go.Version != "" {
		moduleGoVersion = parsedLockfile.Go.Version
		stdlibVersion = moduleGoVersion
		stdlibLine = parsedLockfile.Go.Syntax.Start.Line
	}

	// Give the toolchain version priority for the stdlib package, if present.
	if parsedLockfile.Toolchain != nil && parsedLockfile.Toolchain.Name != "" {
		toolchainVersion, _, _ := strings.Cut(parsedLockfile.Toolchain.Name, "-")
		stdlibVersion = strings.TrimPrefix(toolchainVersion, "go")
		stdlibLine = parsedLockfile.Toolchain.Syntax.Start.Line
	}

	// Add the Go stdlib as an explicit dependency when configured.
	if e.includeStdlib && stdlibVersion != "" {
		packages[pkgKey{name: "stdlib"}] = &extractor.Package{
			Name:     "stdlib",
			Version:  stdlibVersion,
			PURLType: purl.TypeGolang,
			Location: extractor.PackageLocation{
				Descriptor: &location.Location{
					File: &location.File{
						Path:       input.Path,
						LineNumber: stdlibLine,
					},
				},
			},
		}
	}

	// An additional deduplication pass is required.
	// This is necessary because the values in the map may have changed after the replacement
	dedupedPs := map[pkgKey]*extractor.Package{}
	for _, p := range packages {
		s := pkgKey{name: p.Name, version: p.Version}
		dedupedPs[s] = p
	}
	return dedupedPs, moduleGoVersion, nil
}

var _ filesystem.Extractor = Extractor{}
