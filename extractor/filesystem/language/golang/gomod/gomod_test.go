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

package gomod_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gomod"
	golangmeta "github.com/google/osv-scalibr/extractor/filesystem/language/golang/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/location"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/testing/extracttest"
)

func TestExtractor_FileRequired(t *testing.T) {
	tests := []struct {
		name      string
		inputPath string
		want      bool
	}{
		{
			inputPath: "",
			want:      false,
		},
		{
			inputPath: "go.mod",
			want:      true,
		},
		{
			inputPath: "path/to/my/go.mod",
			want:      true,
		},
		{
			inputPath: "path/to/my/go.mod/file",
			want:      false,
		},
		{
			inputPath: "path/to/my/go.mod.file",
			want:      false,
		},
		{
			inputPath: "path.to.my.go.mod",
			want:      false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.inputPath, func(t *testing.T) {
			e, err := gomod.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("gomod.New() error: %v", err)
			}
			got := e.FileRequired(simplefileapi.New(tt.inputPath, nil))
			if got != tt.want {
				t.Errorf("FileRequired(%s) got = %v, want %v", tt.inputPath, got, tt.want)
			}
		})
	}
}

func TestExtractor_Extract(t *testing.T) {
	tests := []*extracttest.TestTableEntry{
		{
			Name: "invalid",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/not-go-mod.mod",
			},
			WantErr: extracttest.ContainsErrStr{Str: "could not extract"},
		},
		{
			Name: "no packages",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/empty.mod",
			},
			WantPackages: nil,
		},
		{
			Name: "one package",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/one-package.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "github.com/BurntSushi/toml",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/one-package.mod", 4),
				},
			},
		},
		{
			Name: "two packages",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/two-packages.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "github.com/BurntSushi/toml",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-packages.mod", 6),
				},
				{
					Name:     "gopkg.in/yaml.v2",
					Version:  "2.4.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-packages.mod", 7),
				},
			},
		},
		{
			Name: "indirect packages",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/indirect-packages.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "github.com/BurntSushi/toml",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 6),
				},
				{
					Name:     "gopkg.in/yaml.v2",
					Version:  "2.4.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 7),
				},
				{
					Name:     "github.com/mattn/go-colorable",
					Version:  "0.1.9",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 11),
				},
				{
					Name:     "github.com/mattn/go-isatty",
					Version:  "0.0.14",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 12),
				},
				{
					Name:     "golang.org/x/sys",
					Version:  "0.0.0-20210630005230-0f9fa26af87c",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 13),
				},
			},
		},
		{
			Name: "replacements_ one",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/replace-one.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "example.com/fork/net",
					Version:  "1.4.5",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-one.mod", 5),
				},
			},
		},
		{
			Name: "replacements_ mixed",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/replace-mixed.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "example.com/fork/net",
					Version:  "1.4.5",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-mixed.mod", 7),
				},
				{
					Name:     "golang.org/x/net",
					Version:  "0.5.6",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-mixed.mod", 3),
				},
			},
		},
		{
			Name: "replacements_ local",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/replace-local.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "golang.org/x/net",
					Version:  "1.2.3",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-local.mod", 8),
					Metadata: &golangmeta.Metadata{LocalReplacePath: "./fork/net"},
				},
				{
					Name:     "github.com/BurntSushi/toml",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-local.mod", 3),
				},
				{
					Name:     "example.com/zero",
					Version:  "0.0.0-00010101000000-000000000000",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-local.mod", 9),
					Metadata: &golangmeta.Metadata{LocalReplacePath: "./fork/zero", IsZeroPseudoVersion: true},
				},
			},
		},
		{
			Name: "replacements_ different",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/replace-different.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "example.com/fork/foe",
					Version:  "1.4.5",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-different.mod", 7),
				},
				{
					Name:     "example.com/fork/foe",
					Version:  "1.4.2",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-different.mod", 8),
				},
			},
		},
		{
			Name: "replacements_ not required",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/replace-not-required.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "golang.org/x/net",
					Version:  "0.5.6",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-not-required.mod", 2),
				},
				{
					Name:     "github.com/BurntSushi/toml",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-not-required.mod", 3),
				},
			},
		},
		{
			Name: "replacements_ no version",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/replace-no-version.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "example.com/fork/net",
					Version:  "1.4.5",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace-no-version.mod", 7),
				},
			},
		},
		{
			Name: "test extractor for go > 1.16",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/indirect-1.23.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "github.com/sirupsen/logrus",
					Version:  "1.9.3",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-1.23.mod", 5),
				},
				{
					Name:     "golang.org/x/sys",
					Version:  "0.0.0-20220715151400-c0bba94af5f8",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-1.23.mod", 7),
				},
			},
		},
		{
			Name: "test extractor for go <=1.16",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/indirect-1.16.mod",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "github.com/davecgh/go-spew",
					Version:  "1.1.1",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-1.16.sum", 2),
				},
				{
					Name:     "github.com/pmezard/go-difflib",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-1.16.sum", 4),
				},
				{
					Name:     "github.com/sirupsen/logrus",
					Version:  "1.9.3",
					PURLType: purl.TypeGolang,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/indirect-1.16.mod", LineNumber: 5}},
						Related:    []location.Location{{File: &location.File{Path: "testdata/indirect-1.16.sum", LineNumber: 6}}},
					},
				},
				{
					Name:     "github.com/stretchr/testify",
					Version:  "1.7.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-1.16.sum", 9),
				},
				{
					Name:     "golang.org/x/sys",
					Version:  "0.0.0-20220715151400-c0bba94af5f8",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-1.16.sum", 11),
				},
				{
					Name:     "gopkg.in/yaml.v3",
					Version:  "3.0.0-20200313102051-9f266ea9e77c",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-1.16.sum", 14),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			extr, err := gomod.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("gomod.New() error: %v", err)
			}

			scanInput := extracttest.GenerateScanInputMock(t, tt.InputConfig)
			defer extracttest.CloseTestScanInput(t, scanInput)

			got, err := extr.Extract(t.Context(), &scanInput)

			if diff := cmp.Diff(tt.WantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("%s.Extract(%q) error diff (-want +got):\n%s", extr.Name(), tt.InputConfig.Path, diff)
				return
			}

			wantInv := inventory.Inventory{Packages: tt.WantPackages}
			if diff := cmp.Diff(wantInv, got, cmpopts.SortSlices(extracttest.PackageCmpLess)); diff != "" {
				t.Errorf("%s.Extract(%q) diff (-want +got):\n%s", extr.Name(), tt.InputConfig.Path, diff)
			}
		})
	}
}

func TestExtractor_Extract_WithConfig(t *testing.T) {
	tests := []struct {
		name            string
		excludeIndirect bool
		includeStdlib   bool
		inputPath       string
		wantPackages    []*extractor.Package
		wantNotPackages []*extractor.Package
		wantErr         error
	}{
		{
			name:            "exclude indirect",
			excludeIndirect: true,
			inputPath:       "testdata/indirect-packages.mod",
			wantPackages: []*extractor.Package{
				{
					Name:     "github.com/BurntSushi/toml",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 6),
				},
				{
					Name:     "gopkg.in/yaml.v2",
					Version:  "2.4.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 7),
				},
			},
			wantNotPackages: []*extractor.Package{
				{
					Name:     "github.com/mattn/go-colorable",
					Version:  "0.1.9",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 11),
				},
				{
					Name:     "github.com/mattn/go-isatty",
					Version:  "0.0.14",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 12),
				},
				{
					Name:     "golang.org/x/sys",
					Version:  "0.0.0-20210630005230-0f9fa26af87c",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/indirect-packages.mod", 13),
				},
			},
		},
		{
			name:            "exclude indirect with go.sum",
			excludeIndirect: true,
			inputPath:       "testdata/indirect-1.16.mod",
			wantPackages: []*extractor.Package{
				{
					Name:     "github.com/sirupsen/logrus",
					Version:  "1.9.3",
					PURLType: purl.TypeGolang,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/indirect-1.16.mod", LineNumber: 5}},
						Related:    []location.Location{{File: &location.File{Path: "testdata/indirect-1.16.sum", LineNumber: 6}}},
					},
				},
			},
			wantNotPackages: []*extractor.Package{
				{
					Name:    "github.com/davecgh/go-spew",
					Version: "1.1.1",
				},
				{
					Name:    "github.com/pmezard/go-difflib",
					Version: "1.0.0",
				},
				{
					Name:    "github.com/stretchr/testify",
					Version: "1.7.0",
				},
				{
					Name:    "golang.org/x/sys",
					Version: "0.0.0-20220715151400-c0bba94af5f8",
				},
				{
					Name:    "gopkg.in/yaml.v3",
					Version: "3.0.0-20200313102051-9f266ea9e77c",
				},
			},
		},
		{
			name:          "include stdlib from go directive",
			includeStdlib: true,
			inputPath:     "testdata/two-packages.mod",
			wantPackages: []*extractor.Package{
				{
					Name:     "github.com/BurntSushi/toml",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-packages.mod", 6),
				},
				{
					Name:     "gopkg.in/yaml.v2",
					Version:  "2.4.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-packages.mod", 7),
				},
				{
					Name:     "stdlib",
					Version:  "1.17",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-packages.mod", 3),
				},
			},
		},
		{
			name:          "include stdlib from toolchain directive",
			includeStdlib: true,
			inputPath:     "testdata/toolchain.mod",
			wantPackages: []*extractor.Package{
				{
					Name:     "github.com/BurntSushi/toml",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/toolchain.mod", 8),
				},
				{
					Name:     "stdlib",
					Version:  "1.23.6",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/toolchain.mod", 5),
				},
			},
		},
		{
			name:          "include stdlib from toolchain with suffix",
			includeStdlib: true,
			inputPath:     "testdata/toolchain-with-suffix.mod",
			wantPackages: []*extractor.Package{
				{
					Name:     "github.com/BurntSushi/toml",
					Version:  "1.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/toolchain-with-suffix.mod", 8),
				},
				{
					Name:     "stdlib",
					Version:  "1.23.6",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/toolchain-with-suffix.mod", 5),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &cpb.PluginConfig{
				PluginSpecific: []*cpb.PluginSpecificConfig{
					{Config: &cpb.PluginSpecificConfig_GoMod{
						GoMod: &cpb.GoModConfig{
							ExcludeIndirect: tt.excludeIndirect,
							IncludeStdlib:   tt.includeStdlib,
						},
					}},
				},
			}
			extr, err := gomod.New(cfg)
			if err != nil {
				t.Fatalf("gomod.New(%v) error: %v", cfg, err)
			}

			scanInput := extracttest.GenerateScanInputMock(t, extracttest.ScanInputMockConfig{
				Path: tt.inputPath,
			})
			defer extracttest.CloseTestScanInput(t, scanInput)

			got, err := extr.Extract(t.Context(), &scanInput)

			if tt.wantErr != nil {
				if err == nil {
					t.Errorf("want error %v, got nil", tt.wantErr)
				}

				if diff := cmp.Diff(tt.wantErr, err, cmpopts.EquateErrors()); diff != "" {
					t.Errorf("%s.Extract(%q) error diff (-want +got):\n%s", extr.Name(), scanInput.Path, diff)
				}

				return
			}

			wantInv := inventory.Inventory{Packages: tt.wantPackages}
			if diff := cmp.Diff(wantInv, got, cmpopts.SortSlices(extracttest.PackageCmpLess)); diff != "" {
				t.Errorf("%s.Extract(%q) diff (-want +got):\n%s", extr.Name(), scanInput.Path, diff)
			}

			// Verify that packages that should not be included are actually excluded
			for _, shouldNotHave := range tt.wantNotPackages {
				for _, gotPkg := range got.Packages {
					if gotPkg.Name == shouldNotHave.Name && gotPkg.Version == shouldNotHave.Version {
						t.Errorf("Package %s@%s should not be included but was found in results", shouldNotHave.Name, shouldNotHave.Version)
					}
				}
			}
		})
	}
}

// TestExtractor_Extract_LegacyGoSum covers pre-1.17 modules whose go.sum
// indirect dependencies were skipped: a missing go directive (treated as 1.16)
// and a go 1.16 module that also has a toolchain line.
// go 1.23 with a toolchain line is the control that still ignores go.sum and
// still reports stdlib from the toolchain.
func TestExtractor_Extract_LegacyGoSum(t *testing.T) {
	tests := []struct {
		name            string
		inputPath       string
		requireLine     int
		mergeSum        bool
		excludeIndirect bool
		includeStdlib   bool
		stdlibVersion   string
		stdlibLine      int
	}{
		{
			name:        "no_go_directive",
			inputPath:   "testdata/no-go-directive.mod",
			requireLine: 3,
			mergeSum:    true,
		},
		{
			name:          "no_go_directive_without_stdlib",
			inputPath:     "testdata/no-go-directive.mod",
			requireLine:   3,
			mergeSum:      true,
			includeStdlib: true,
		},
		{
			name:        "go_1_16_toolchain",
			inputPath:   "testdata/toolchain-1.16.mod",
			requireLine: 7,
			mergeSum:    true,
		},
		{
			name:            "go_1_16_toolchain_exclude_indirect",
			inputPath:       "testdata/toolchain-1.16.mod",
			requireLine:     7,
			mergeSum:        true,
			excludeIndirect: true,
		},
		{
			name:          "go_1_16_toolchain_stdlib",
			inputPath:     "testdata/toolchain-1.16.mod",
			requireLine:   7,
			mergeSum:      true,
			includeStdlib: true,
			stdlibVersion: "1.21.0",
			stdlibLine:    5,
		},
		{
			name:        "go_1_23_toolchain_ignores_gosum",
			inputPath:   "testdata/toolchain-1.23.mod",
			requireLine: 7,
		},
		{
			name:          "go_1_23_toolchain_stdlib",
			inputPath:     "testdata/toolchain-1.23.mod",
			requireLine:   7,
			includeStdlib: true,
			stdlibVersion: "1.23.6",
			stdlibLine:    5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &cpb.PluginConfig{
				PluginSpecific: []*cpb.PluginSpecificConfig{
					{Config: &cpb.PluginSpecificConfig_GoMod{
						GoMod: &cpb.GoModConfig{
							ExcludeIndirect: tt.excludeIndirect,
							IncludeStdlib:   tt.includeStdlib,
						},
					}},
				},
			}
			extr, err := gomod.New(cfg)
			if err != nil {
				t.Fatalf("gomod.New(%v) error: %v", cfg, err)
			}

			scanInput := extracttest.GenerateScanInputMock(t, extracttest.ScanInputMockConfig{
				Path: tt.inputPath,
			})
			defer extracttest.CloseTestScanInput(t, scanInput)

			got, err := extr.Extract(t.Context(), &scanInput)
			if err != nil {
				t.Fatalf("%s.Extract(%q) unexpected error: %v", extr.Name(), tt.inputPath, err)
			}

			var stdlib *extractor.Package
			if tt.includeStdlib && tt.stdlibVersion != "" {
				stdlib = &extractor.Package{
					Name:     "stdlib",
					Version:  tt.stdlibVersion,
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine(tt.inputPath, tt.stdlibLine),
				}
			}
			wantPkgs := legacyGoSumPackages(
				tt.inputPath, tt.requireLine, tt.mergeSum, tt.excludeIndirect, stdlib,
			)
			wantInv := inventory.Inventory{Packages: wantPkgs}
			if diff := cmp.Diff(wantInv, got, cmpopts.SortSlices(extracttest.PackageCmpLess)); diff != "" {
				t.Errorf("%s.Extract(%q) diff (-want +got):\n%s", extr.Name(), tt.inputPath, diff)
			}
		})
	}
}

// legacyGoSumPackages is the inventory shared by the pre-1.17 go.sum fixtures.
// The paired go.sum lists the same modules as testdata/indirect-1.16.sum.
func legacyGoSumPackages(
	modPath string, requireLine int, mergeSum, excludeIndirect bool, stdlib *extractor.Package,
) []*extractor.Package {
	sumPath := strings.TrimSuffix(modPath, ".mod") + ".sum"
	logrusLoc := extractor.LocationFromPathAndLine(modPath, requireLine)
	if mergeSum {
		logrusLoc.Related = []location.Location{{File: &location.File{Path: sumPath, LineNumber: 6}}}
	}

	pkgs := []*extractor.Package{{
		Name:     "github.com/sirupsen/logrus",
		Version:  "1.9.3",
		PURLType: purl.TypeGolang,
		Location: logrusLoc,
	}}
	if mergeSum && !excludeIndirect {
		pkgs = append(pkgs,
			&extractor.Package{
				Name:     "github.com/davecgh/go-spew",
				Version:  "1.1.1",
				PURLType: purl.TypeGolang,
				Location: extractor.LocationFromPathAndLine(sumPath, 2),
			},
			&extractor.Package{
				Name:     "github.com/pmezard/go-difflib",
				Version:  "1.0.0",
				PURLType: purl.TypeGolang,
				Location: extractor.LocationFromPathAndLine(sumPath, 4),
			},
			&extractor.Package{
				Name:     "github.com/stretchr/testify",
				Version:  "1.7.0",
				PURLType: purl.TypeGolang,
				Location: extractor.LocationFromPathAndLine(sumPath, 9),
			},
			&extractor.Package{
				Name:     "golang.org/x/sys",
				Version:  "0.0.0-20220715151400-c0bba94af5f8",
				PURLType: purl.TypeGolang,
				Location: extractor.LocationFromPathAndLine(sumPath, 11),
			},
			&extractor.Package{
				Name:     "gopkg.in/yaml.v3",
				Version:  "3.0.0-20200313102051-9f266ea9e77c",
				PURLType: purl.TypeGolang,
				Location: extractor.LocationFromPathAndLine(sumPath, 14),
			},
		)
	}
	if stdlib != nil {
		pkgs = append(pkgs, stdlib)
	}
	return pkgs
}
