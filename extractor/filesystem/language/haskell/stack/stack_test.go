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

package stack_test

import (
	"errors"
	"io/fs"
	"path/filepath"
	"testing"
	"testing/iotest"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/units"
	"github.com/google/osv-scalibr/extractor/filesystem/language/haskell/stack"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"
	"github.com/google/osv-scalibr/testing/extracttest"
	"github.com/google/osv-scalibr/testing/fakefs"
	"github.com/google/osv-scalibr/testing/testcollector"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func TestNew_InvalidStackRoot(t *testing.T) {
	tests := []struct {
		name      string
		stackRoot string
	}{
		{name: "root_slash", stackRoot: "/"},
		{name: "multiple_slashes", stackRoot: "///"},
		{name: "tilde_slash", stackRoot: "~/"},
		{name: "dot", stackRoot: "."},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := stack.New(&cpb.PluginConfig{
				PluginSpecific: []*cpb.PluginSpecificConfig{{
					Config: &cpb.PluginSpecificConfig_HaskellStack{
						HaskellStack: &cpb.HaskellStackConfig{StackRoot: tt.stackRoot},
					},
				}},
			})
			if err == nil {
				t.Errorf("New(stack_root=%q): got nil error, want error", tt.stackRoot)
			}
		})
	}
}

func TestFileRequired(t *testing.T) {
	tests := []struct {
		name             string
		path             string
		stackRoot        string
		fileSizeBytes    int64
		maxFileSizeBytes int64
		wantRequired     bool
		wantResultMetric stats.FileRequiredResult
	}{
		{
			name:             "conf_file_1",
			path:             "home/yuvraj/.stack/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/pkgdb/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf",
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "conf_file_2",
			path:             "home/yuvraj/.stack/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/package.conf.d/colour-2.3.7-6jrGRZcUxApK69XoLH4IlN.conf",
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "conf_file_default_stack_dir",
			path:             "Users/yuvraj/AppData/Roaming/stack/snapshots/x86_64-windows/9.10.3/pkgdb/ansi-terminal-1.1.5.conf",
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "conf_file_size_above_size_limit",
			path:             "home/yuvraj/.stack/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/pkgdb/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf",
			fileSizeBytes:    1000 * units.KiB,
			maxFileSizeBytes: 100 * units.KiB,
			wantRequired:     false,
			wantResultMetric: stats.FileRequiredResultSizeLimitExceeded,
		},
		{
			name:             "conf_file_size_below_size_limit",
			path:             "home/yuvraj/.stack/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/pkgdb/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf",
			fileSizeBytes:    100 * units.KiB,
			maxFileSizeBytes: 1000 * units.KiB,
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "conf_file_size_equal_size_limit",
			path:             "home/yuvraj/.stack/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/pkgdb/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf",
			fileSizeBytes:    1000 * units.KiB,
			maxFileSizeBytes: 1000 * units.KiB,
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "conf_file_size_zero_size_limit",
			path:             "home/yuvraj/.stack/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/pkgdb/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf",
			fileSizeBytes:    100 * units.KiB,
			maxFileSizeBytes: 0,
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:         "conf_file_outside_pkgdb_and_package_conf_d",
			path:         "home/yuvraj/.stack/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf",
			wantRequired: false,
		},
		{
			name:         "conf_file_outside_stack_store",
			path:         "home/yuvraj/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/pkgdb/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf",
			wantRequired: false,
		},
		{
			name:         "stack_in_filename_only",
			path:         "usr/lib/ghc-9.6.6/lib/package.conf.d/call-stack-0.4.0.conf",
			wantRequired: false,
		},
		{
			name:         "stack_substring_in_parent_dir",
			path:         "home/yuvraj/fullstack/snapshots/9.10.3/pkgdb/ansi-terminal-1.1.5.conf",
			wantRequired: false,
		},
		{
			name:             "custom_stack_root_with_slashes",
			path:             "opt/custom/stack/snapshots/9.10.3/pkgdb/ansi-terminal-1.1.5.conf",
			stackRoot:        "///opt/custom/stack///",
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "custom_stack_root_tilde_prefix",
			path:             "home/yuvraj/custom/my-stack/snapshots/9.10.3/pkgdb/ansi-terminal-1.1.5.conf",
			stackRoot:        "~/custom/my-stack/",
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:         "custom_stack_root_overrides_default",
			path:         "home/yuvraj/.stack/snapshots/9.10.3/pkgdb/ansi-terminal-1.1.5.conf",
			stackRoot:    "/opt/custom/stack",
			wantRequired: false,
		},
		{
			name:         "custom_stack_root_segment_mismatch",
			path:         "opt/custom/stack2/snapshots/9.10.3/pkgdb/ansi-terminal-1.1.5.conf",
			stackRoot:    "/opt/custom/stack",
			wantRequired: false,
		},
		{
			name:         "non_conf_file",
			path:         "home/yuvraj/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.txt",
			wantRequired: false,
		},
		{
			name:         "directory_1",
			path:         "home/yuvraj/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/pkgdb",
			wantRequired: false,
		},
		{
			name:         "directory_2",
			path:         "home/yuvraj/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/package.conf.d",
			wantRequired: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			collector := testcollector.New()

			cfg := &cpb.PluginConfig{MaxFileSizeBytes: tt.maxFileSizeBytes}
			if tt.stackRoot != "" {
				cfg.PluginSpecific = []*cpb.PluginSpecificConfig{{
					Config: &cpb.PluginSpecificConfig_HaskellStack{
						HaskellStack: &cpb.HaskellStackConfig{StackRoot: tt.stackRoot},
					},
				}}
			}

			e, err := stack.New(cfg)
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}

			e.(*stack.Extractor).Stats = collector

			fileSizeBytes := tt.fileSizeBytes
			if fileSizeBytes == 0 {
				fileSizeBytes = 1000
			}

			isRequired := e.FileRequired(simplefileapi.New(
				tt.path,
				fakefs.FakeFileInfo{
					FileName: filepath.Base(tt.path),
					FileMode: fs.ModePerm,
					FileSize: fileSizeBytes,
				},
			))

			if isRequired != tt.wantRequired {
				t.Fatalf("FileRequired(%s): got %v, want %v", tt.path, isRequired, tt.wantRequired)
			}

			gotResultMetric := collector.FileRequiredResult(tt.path)
			if tt.wantResultMetric != "" && gotResultMetric != tt.wantResultMetric {
				t.Errorf("FileRequired(%s) recorded result metric %v, want result metric %v", tt.path, gotResultMetric, tt.wantResultMetric)
			}
		})
	}
}

func TestExtract(t *testing.T) {
	tests := []extracttest.TestTableEntry{
		{
			Name: "ansi_terminal_package",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "ansi-terminal",
					Version:  "1.1.5",
					PURLType: purl.TypeHackage,
					Location: extractor.LocationFromPath("testdata/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf"),
				},
			},
		},
		{
			Name: "colour_package",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/colour-2.3.7-6jrGRZcUxApK69XoLH4IlN.conf",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "colour",
					Version:  "2.3.7",
					PURLType: purl.TypeHackage,
					Location: extractor.LocationFromPath("testdata/colour-2.3.7-6jrGRZcUxApK69XoLH4IlN.conf"),
				},
			},
		},
		{
			Name: "abx2xml_go_package",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/abx2xml-go-1.0-6a24666dc582c5d8e5cc9a1949ec4a9b927455ffb058881d1398f193add47c00.conf",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "abx2xml-go",
					Version:  "1.0",
					PURLType: purl.TypeHackage,
					Location: extractor.LocationFromPath("testdata/abx2xml-go-1.0-6a24666dc582c5d8e5cc9a1949ec4a9b927455ffb058881d1398f193add47c00.conf"),
				},
			},
		},
		{
			Name: "sublibrary_package_name_before_name",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/sublibrary_package_name_first.conf",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "attoparsec",
					Version:  "0.14.4",
					PURLType: purl.TypeHackage,
					Location: extractor.LocationFromPath("testdata/sublibrary_package_name_first.conf"),
				},
			},
		},
		{
			Name: "sublibrary_name_before_package_name",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/sublibrary_name_first.conf",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "attoparsec",
					Version:  "0.14.4",
					PURLType: purl.TypeHackage,
					Location: extractor.LocationFromPath("testdata/sublibrary_name_first.conf"),
				},
			},
		},
		{
			Name: "invalid",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/invalid",
			},
			WantPackages: []*extractor.Package{},
			WantErr:      cmpopts.AnyError,
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			collector := testcollector.New()

			e, err := stack.New(&cpb.PluginConfig{
				MaxFileSizeBytes: 30 * units.MiB,
			})
			if err != nil {
				t.Fatalf("New() unexpected error: %v", err)
			}

			e.(*stack.Extractor).Stats = collector

			scanInput := extracttest.GenerateScanInputMock(t, tt.InputConfig)
			defer extracttest.CloseTestScanInput(t, scanInput)

			got, err := e.Extract(t.Context(), &scanInput)

			if diff := cmp.Diff(tt.WantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("%s.Extract(%q) error diff (-want +got):\n%s", e.Name(), tt.InputConfig.Path, diff)
				return
			}

			wantInv := inventory.Inventory{
				Packages: tt.WantPackages,
			}

			if diff := cmp.Diff(wantInv, got, cmpopts.SortSlices(extracttest.PackageCmpLess)); diff != "" {
				t.Errorf("%s.Extract(%q) diff (-want +got):\n%s", e.Name(), tt.InputConfig.Path, diff)
			}
		})
	}
}

func TestExtract_ScannerError(t *testing.T) {
	e, err := stack.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("stack.New: %v", err)
	}

	input := &filesystem.ScanInput{
		Path:   "home/yuvraj/.stack/snapshots/x86_64-linux-tinfo6/5d9c516138681e7612b8da0993c6b1cd6a130524681cc01c446e6d513c0eb003/9.10.3/pkgdb/ansi-terminal-1.1.5-9l6OdZnXoWK9mitTSq4yaK.conf",
		Reader: iotest.ErrReader(errors.New("mock read error")),
	}

	wantErr := extracttest.ContainsErrStr{Str: "error while scanning stack store conf file: mock read error"}
	_, err = e.Extract(t.Context(), input)
	if diff := cmp.Diff(wantErr, err, cmpopts.EquateErrors()); diff != "" {
		t.Errorf("e.Extract() error diff (-want +got):\n%s", diff)
	}
}
