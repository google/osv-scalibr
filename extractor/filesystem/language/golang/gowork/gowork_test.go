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

package gowork_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/golang/gowork"
	golangmeta "github.com/google/osv-scalibr/extractor/filesystem/language/golang/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/testing/extracttest"
)

func TestFileRequired(t *testing.T) {
	tests := []struct {
		inputPath string
		want      bool
	}{
		{inputPath: "go.work", want: true},
		{inputPath: "path/to/go.work", want: true},
		{inputPath: "go.work.sum", want: false},
		{inputPath: "go.mod", want: false},
		{inputPath: "go.work.bak", want: false},
		{inputPath: "path/to/go.work/file", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.inputPath, func(t *testing.T) {
			e, err := gowork.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("gowork.New() error: %v", err)
			}
			got := e.FileRequired(simplefileapi.New(tt.inputPath, nil))
			if got != tt.want {
				t.Errorf("FileRequired(%q) = %v, want %v", tt.inputPath, got, tt.want)
			}
		})
	}
}

func TestExtract(t *testing.T) {
	tests := []*extracttest.TestTableEntry{
		{
			Name: "invalid",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/invalid.work",
			},
			WantErr: extracttest.ContainsErrStr{Str: "could not parse go.work"},
		},
		{
			Name: "no_sum_file_emits_no_packages_by_default",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/empty.work",
			},
			WantPackages: nil,
		},
		{
			Name: "two_modules_with_sum",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/two-modules.work",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "github.com/davecgh/go-spew",
					Version:  "1.1.1",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-modules.work.sum", 1),
				},
				{
					Name:     "gopkg.in/yaml.v2",
					Version:  "2.4.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-modules.work.sum", 3),
				},
			},
		},
		{
			// replace directives are applied as mutations to packages found in
			// go.work.sum. The old entry is replaced with the new name/version.
			// Local path replacements (no version on the new side) result in a
			// package with version "" since the actual version is unknown.
			Name: "replace_applied_to_sum_packages",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/replace.work",
			},
			WantPackages: []*extractor.Package{
				// example.com/bad/thing v1.4.5 is replaced by
				// example.com/good/thing v1.4.5 (specific version replace).
				{
					Name:     "example.com/good/thing",
					Version:  "1.4.5",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace.work", 5),
				},
				// example.com/any/version (all versions) is replaced by
				// example.com/replaced/any v2.0.0 — both v1.0.0 and v1.1.0
				// collapse to the same replacement entry (deduplication keeps one).
				{
					Name:     "example.com/replaced/any",
					Version:  "2.0.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace.work", 9),
				},
				// example.com/local/thing v1.0.0 has a local path replacement
				// (no version on the new side) so the version is set to "" since
				// we cannot know the actual version of a local directory.
				{
					Name:     "example.com/local/thing",
					Version:  "",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace.work", 7),
				},
				{
					Name:     "example.com/zero",
					Version:  "0.0.0-00010101000000-000000000000",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/replace.work.sum", 9),
					Metadata: &golangmeta.Metadata{IsZeroPseudoVersion: true},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			e, err := gowork.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("gowork.New() error: %v", err)
			}

			scanInput := extracttest.GenerateScanInputMock(t, tt.InputConfig)
			defer extracttest.CloseTestScanInput(t, scanInput)

			got, err := e.Extract(t.Context(), &scanInput)

			if diff := cmp.Diff(tt.WantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("%s.Extract(%q) error diff (-want +got):\n%s", e.Name(), tt.InputConfig.Path, diff)
				return
			}

			wantInv := inventory.Inventory{Packages: tt.WantPackages}
			if diff := cmp.Diff(wantInv, got, cmpopts.SortSlices(extracttest.PackageCmpLess)); diff != "" {
				t.Errorf("%s.Extract(%q) diff (-want +got):\n%s", e.Name(), tt.InputConfig.Path, diff)
			}
		})
	}
}

func TestExtract_WithIncludeStdlibConfig(t *testing.T) {
	tests := []struct {
		name         string
		inputPath    string
		wantPackages []*extractor.Package
	}{
		{
			name:      "no_sum_file_emits_only_stdlib",
			inputPath: "testdata/empty.work",
			wantPackages: []*extractor.Package{
				{
					Name:     "stdlib",
					Version:  "1.21",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/empty.work", 1),
				},
			},
		},
		{
			name:      "two_modules_with_sum_includes_stdlib",
			inputPath: "testdata/two-modules.work",
			wantPackages: []*extractor.Package{
				{
					Name:     "stdlib",
					Version:  "1.21",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-modules.work", 1),
				},
				{
					Name:     "github.com/davecgh/go-spew",
					Version:  "1.1.1",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-modules.work.sum", 1),
				},
				{
					Name:     "gopkg.in/yaml.v2",
					Version:  "2.4.0",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/two-modules.work.sum", 3),
				},
			},
		},
		{
			name:      "toolchain_version_takes_priority",
			inputPath: "testdata/toolchain.work",
			wantPackages: []*extractor.Package{
				{
					Name:     "stdlib",
					Version:  "1.23.6",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/toolchain.work", 3),
				},
			},
		},
		{
			// toolchain default / local are special non-versioned values; the go
			// directive version should be used instead.
			name:      "toolchain_default_falls_back_to_go_directive",
			inputPath: "testdata/toolchain-default.work",
			wantPackages: []*extractor.Package{
				{
					Name:     "stdlib",
					Version:  "1.22",
					PURLType: purl.TypeGolang,
					Location: extractor.LocationFromPathAndLine("testdata/toolchain-default.work", 1),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &cpb.PluginConfig{
				PluginSpecific: []*cpb.PluginSpecificConfig{
					{Config: &cpb.PluginSpecificConfig_GoWork{
						GoWork: &cpb.GoWorkConfig{
							IncludeStdlib: true,
						},
					}},
				},
			}
			e, err := gowork.New(cfg)
			if err != nil {
				t.Fatalf("gowork.New(%v) error: %v", cfg, err)
			}

			scanInput := extracttest.GenerateScanInputMock(t, extracttest.ScanInputMockConfig{
				Path: tt.inputPath,
			})
			defer extracttest.CloseTestScanInput(t, scanInput)

			got, err := e.Extract(t.Context(), &scanInput)
			if err != nil {
				t.Fatalf("%s.Extract(%q) error: %v", e.Name(), scanInput.Path, err)
			}

			wantInv := inventory.Inventory{Packages: tt.wantPackages}
			if diff := cmp.Diff(wantInv, got, cmpopts.SortSlices(extracttest.PackageCmpLess)); diff != "" {
				t.Errorf("%s.Extract(%q) diff (-want +got):\n%s", e.Name(), scanInput.Path, diff)
			}
		})
	}
}
