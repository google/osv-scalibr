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

package sbt_test

import (
	"io/fs"
	"math"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/javalockfile"
	"github.com/google/osv-scalibr/extractor/filesystem/language/scala/sbt"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/testing/extracttest"
	"github.com/google/osv-scalibr/testing/fakefs"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func TestExtractor_FileRequired(t *testing.T) {
	tests := []struct {
		name                  string
		inputPath             string
		fileSize              int64
		nilFileInfo           bool
		maxFileSize           int64
		pluginSpecificMaxSize int64
		want                  bool
	}{
		{
			name:      "empty_path",
			inputPath: "",
			want:      false,
		},
		{
			name:      "build.sbt",
			inputPath: "build.sbt",
			want:      true,
		},
		{
			name:      "project/Dependencies.sbt",
			inputPath: "project/Dependencies.sbt",
			want:      true,
		},
		{
			name:      "path/to/my/build.sbt",
			inputPath: "path/to/my/build.sbt",
			want:      true,
		},
		{
			name:      "pom.xml",
			inputPath: "pom.xml",
			want:      false,
		},
		{
			name:      "build.sbt.bak",
			inputPath: "build.sbt.bak",
			want:      false,
		},
		{
			name:      "path/to/my/build.sbt/file",
			inputPath: "path/to/my/build.sbt/file",
			want:      false,
		},
		{
			name:        "nil_file_info",
			inputPath:   "build.sbt",
			nilFileInfo: true,
			want:        false,
		},
		{
			name:      "file_size_at_default_limit",
			inputPath: "build.sbt",
			fileSize:  10 * 1024 * 1024,
			want:      true,
		},
		{
			name:      "file_size_above_default_limit",
			inputPath: "build.sbt",
			fileSize:  10*1024*1024 + 1,
			want:      false,
		},
		{
			name:        "file_size_at_global_limit",
			inputPath:   "build.sbt",
			fileSize:    1000,
			maxFileSize: 1000,
			want:        true,
		},
		{
			name:        "file_size_above_global_limit",
			inputPath:   "build.sbt",
			fileSize:    1001,
			maxFileSize: 1000,
			want:        false,
		},
		{
			name:                  "override_global_size_below_limit",
			inputPath:             "build.sbt",
			fileSize:              1001,
			maxFileSize:           1000,
			pluginSpecificMaxSize: 1001,
			want:                  true,
		},
		{
			name:                  "override_global_size_above_limit",
			inputPath:             "build.sbt",
			fileSize:              1001,
			maxFileSize:           1001,
			pluginSpecificMaxSize: 1000,
			want:                  false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &cpb.PluginConfig{
				MaxFileSizeBytes: tt.maxFileSize,
			}
			if tt.pluginSpecificMaxSize > 0 {
				cfg.PluginSpecific = []*cpb.PluginSpecificConfig{
					{Config: &cpb.PluginSpecificConfig_Sbt{Sbt: &cpb.SBT{MaxFileSizeBytes: tt.pluginSpecificMaxSize}}},
				}
			}
			e, err := sbt.New(cfg)
			if err != nil {
				t.Fatalf("sbt.New: %v", err)
			}
			var info fs.FileInfo
			if !tt.nilFileInfo {
				info = fakefs.FakeFileInfo{FileSize: tt.fileSize}
			}
			got := e.FileRequired(simplefileapi.New(tt.inputPath, info))
			if got != tt.want {
				t.Errorf("FileRequired(%s, FileInfo) got = %v, want %v", tt.inputPath, got, tt.want)
			}
		})
	}
}

func TestExtractor_Extract(t *testing.T) {
	tests := []extracttest.TestTableEntry{
		{
			Name: "empty_sbt_file",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/empty.sbt",
			},
			WantPackages: nil,
		},
		{
			Name: "invalid_sbt_file",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/invalid.sbt",
			},
			WantPackages: nil,
		},
		{
			Name: "valid_sbt_with_inline_versions",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/valid.sbt",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "org.scala-native:scala-native-java-logging",
					Version:  "1.0.0",
					PURLType: purl.TypeMaven,
					Location: extractor.LocationFromPath("testdata/valid.sbt"),
					Metadata: &javalockfile.Metadata{
						ArtifactID:   "scala-native-java-logging",
						GroupID:      "org.scala-native",
						DepGroupVals: []string{},
					},
				},
				{
					Name:     "com.twitter:finagle-core",
					Version:  "24.2.0",
					PURLType: purl.TypeMaven,
					Location: extractor.LocationFromPath("testdata/valid.sbt"),
					Metadata: &javalockfile.Metadata{
						ArtifactID:   "finagle-core",
						GroupID:      "com.twitter",
						DepGroupVals: []string{},
					},
				},
				{
					Name:     "org.scala-lang:toolkit_3",
					Version:  "0.2.0",
					PURLType: purl.TypeMaven,
					Location: extractor.LocationFromPath("testdata/valid.sbt"),
					Metadata: &javalockfile.Metadata{
						ArtifactID:   "toolkit_3",
						GroupID:      "org.scala-lang",
						DepGroupVals: []string{},
					},
				},
				{
					Name:     "org.apache.pekko:pekko-testkit",
					Version:  "1.4.0",
					PURLType: purl.TypeMaven,
					Location: extractor.LocationFromPath("testdata/valid.sbt"),
					Metadata: &javalockfile.Metadata{
						ArtifactID:   "pekko-testkit",
						GroupID:      "org.apache.pekko",
						DepGroupVals: []string{},
					},
				},
				{
					Name:     "org.dep1:toolkit",
					Version:  "1.2.3",
					PURLType: purl.TypeMaven,
					Location: extractor.LocationFromPath("testdata/valid.sbt"),
					Metadata: &javalockfile.Metadata{
						ArtifactID:   "toolkit",
						GroupID:      "org.dep1",
						DepGroupVals: []string{},
					},
				},
				{
					Name:     "org.dep2:toolkit",
					Version:  "4.5.6",
					PURLType: purl.TypeMaven,
					Location: extractor.LocationFromPath("testdata/valid.sbt"),
					Metadata: &javalockfile.Metadata{
						ArtifactID:   "toolkit",
						GroupID:      "org.dep2",
						DepGroupVals: []string{},
					},
				},
			},
		},
		{
			Name: "valid_sbt_with_separate_version_variables",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/valid_separate_version.sbt",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "dev.zio:zio",
					Version:  "2.1.24",
					PURLType: purl.TypeMaven,
					Location: extractor.LocationFromPath("testdata/valid_separate_version.sbt"),
					Metadata: &javalockfile.Metadata{
						ArtifactID:   "zio",
						GroupID:      "dev.zio",
						DepGroupVals: []string{},
					},
				},
				{
					Name:     "org.typelevel:cats-effect",
					Version:  "3.6.3",
					PURLType: purl.TypeMaven,
					Location: extractor.LocationFromPath("testdata/valid_separate_version.sbt"),
					Metadata: &javalockfile.Metadata{
						ArtifactID:   "cats-effect",
						GroupID:      "org.typelevel",
						DepGroupVals: []string{},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			extr, err := sbt.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("sbt.New: %v", err)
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

func TestExtractor_Extract_MaxFileSize(t *testing.T) {
	const content = `libraryDependencies += "org.example" %% "lib" % "1.0.0"`
	wantPkg := &extractor.Package{
		Name:     "org.example:lib",
		Version:  "1.0.0",
		PURLType: purl.TypeMaven,
		Location: extractor.LocationFromPath("build.sbt"),
		Metadata: &javalockfile.Metadata{
			ArtifactID:   "lib",
			GroupID:      "org.example",
			DepGroupVals: []string{},
		},
	}

	tests := []struct {
		name         string
		cfg          *cpb.PluginConfig
		wantPackages []*extractor.Package
		wantErr      error
	}{
		{
			name:         "at_limit",
			cfg:          &cpb.PluginConfig{MaxFileSizeBytes: int64(len(content))},
			wantPackages: []*extractor.Package{wantPkg},
		},
		{
			name:    "above_limit",
			cfg:     &cpb.PluginConfig{MaxFileSizeBytes: int64(len(content)) - 1},
			wantErr: cmpopts.AnyError,
		},
		{
			name: "plugin_specific_override_above_limit",
			cfg: &cpb.PluginConfig{
				MaxFileSizeBytes: int64(len(content)) + 100,
				PluginSpecific: []*cpb.PluginSpecificConfig{
					{Config: &cpb.PluginSpecificConfig_Sbt{Sbt: &cpb.SBT{MaxFileSizeBytes: int64(len(content)) - 1}}},
				},
			},
			wantErr: cmpopts.AnyError,
		},
		{
			name:         "max_int64_limit_does_not_overflow",
			cfg:          &cpb.PluginConfig{MaxFileSizeBytes: math.MaxInt64},
			wantPackages: []*extractor.Package{wantPkg},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			extr, err := sbt.New(tt.cfg)
			if err != nil {
				t.Fatalf("sbt.New: %v", err)
			}
			got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
				Path:   "build.sbt",
				Reader: strings.NewReader(content),
			})
			if diff := cmp.Diff(tt.wantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Fatalf("Extract() error diff (-want +got):\n%s", diff)
			}
			wantInv := inventory.Inventory{Packages: tt.wantPackages}
			if diff := cmp.Diff(wantInv, got, cmpopts.SortSlices(extracttest.PackageCmpLess)); diff != "" {
				t.Errorf("Extract() diff (-want +got):\n%s", diff)
			}
		})
	}
}
