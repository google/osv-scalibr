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

package pipfile_test

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/pipfile"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/testing/extracttest"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func TestExtractor_FileRequired(t *testing.T) {
	tests := []struct {
		name      string
		inputPath string
		want      bool
	}{
		{
			name:      "empty_path",
			inputPath: "",
			want:      false,
		},
		{
			name:      "just_pipfile",
			inputPath: "Pipfile",
			want:      true,
		},
		{
			name:      "nested_pipfile",
			inputPath: "path/to/my/Pipfile",
			want:      true,
		},
		{
			name:      "pipfile_lock_ignored",
			inputPath: "path/to/my/Pipfile.lock",
			want:      false,
		},
		{
			name:      "not_a_pipfile",
			inputPath: "path/to/my/otherfile",
			want:      false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := pipfile.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("pipfile.New(): %v", err)
			}
			if got := e.FileRequired(simplefileapi.New(tt.inputPath, nil)); got != tt.want {
				t.Errorf("FileRequired(%q) = %v, want %v", tt.inputPath, got, tt.want)
			}
		})
	}
}

func TestExtractor_Extract(t *testing.T) {
	tests := []struct {
		extracttest.TestTableEntry

		cancelCtx bool
	}{
		{
			TestTableEntry: extracttest.TestTableEntry{
				Name: "valid_pipfile",
				InputConfig: extracttest.ScanInputMockConfig{
					Path: "testdata/valid.toml",
				},
				WantPackages: []*extractor.Package{
					{
						Name:     "anyio",
						Version:  "4.0.0",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "anyio==4.0.0",
							VersionComparator: "==", // bare version — equality inferred
						},
					},
					{
						Name:     "black",
						Version:  "",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{"dev"},
							Requirement:       "black",
							VersionComparator: "",
						},
					},
					{
						Name:     "compound-pkg",
						Version:  "",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "compound-pkg>=1.0,<2.0",
							VersionComparator: "",
						},
					},
					{
						Name:     "django",
						Version:  "4.2.0",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "django~=4.2.0",
							VersionComparator: "~=",
						},
					},
					{
						Name:     "editable-pypi",
						Version:  "1.5.0",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "editable-pypi==1.5.0",
							VersionComparator: "==",
						},
					},
					{
						Name:     "epoch-pkg",
						Version:  "1!2.0.0",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "epoch-pkg==1!2.0.0",
							VersionComparator: "==",
						},
					},
					{
						Name:     "flask",
						Version:  "",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "flask",
							VersionComparator: "",
						},
					},
					{
						Name:     "gt-pkg",
						Version:  "",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "gt-pkg>2.0.0",
							VersionComparator: "",
						},
					},
					{
						Name:     "multi-extras",
						Version:  "2.0.7",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "multi-extras[socks,brotli]==2.0.7",
							VersionComparator: "==",
						},
					},
					{
						Name:     "ne-pkg",
						Version:  "",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "ne-pkg!=1.5.0",
							VersionComparator: "",
						},
					},
					{
						Name:     "pytest",
						Version:  "7.4.3",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{"dev"},
							Requirement:       "pytest==7.4.3",
							VersionComparator: "==",
						},
					},
					{
						Name:     "pywin32",
						Version:  "306",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "pywin32==306; sys_platform == 'win32'",
							VersionComparator: "==",
						},
					},
					// Single-char package name — must not be silently dropped.
					{
						Name:     "r",
						Version:  "1.0",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "r==1.0",
							VersionComparator: "==",
						},
					},
					{
						Name:     "requests",
						Version:  "2.31.0",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "requests==2.31.0",
							VersionComparator: "==",
						},
					},
					{
						Name:     "some-pkg-name",
						Version:  "1.2.3",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "some-pkg-name==1.2.3",
							VersionComparator: "==",
						},
					},
					{
						Name:     "table-marker",
						Version:  "1.2.3",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "table-marker==1.2.3; os_name == 'nt'",
							VersionComparator: "==",
						},
					},
					{
						Name:     "unversioned-extras",
						Version:  "",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "unversioned-extras[socks]",
							VersionComparator: "",
						},
					},
					{
						Name:     "urllib3",
						Version:  "2.0.7",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "urllib3[socks]==2.0.7",
							VersionComparator: "==",
						},
					},
					{
						Name:     "wildcard-marker",
						Version:  "",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "wildcard-marker; sys_platform == 'win32'",
							VersionComparator: "",
						},
					},
					{
						Name:     "yolo",
						Version:  "1.0",
						PURLType: purl.TypePyPi,
						Location: extractor.LocationFromPath("testdata/valid.toml"),
						Metadata: &requirements.Metadata{
							DepGroupVals:      []string{},
							Requirement:       "yolo===1.0",
							VersionComparator: "===",
						},
					},
					// -bad-name, mypkg, git-upper, locallib, urilib, devtool, editable-only,
					// bad-table-ver, bad-table-url, table-marker-secret, vcs-plain, url-plain,
					// path-plain, env-var-plain, env-var-marker, url-marker, newline-spec,
					// bad-int, bad-bool must NOT appear.
				},
			},
		},
		{
			TestTableEntry: extracttest.TestTableEntry{
				Name: "empty_pipfile",
				InputConfig: extracttest.ScanInputMockConfig{
					Path: "testdata/empty.toml",
				},
				WantPackages: nil,
			},
		},
		{
			TestTableEntry: extracttest.TestTableEntry{
				Name: "invalid_pipfile",
				InputConfig: extracttest.ScanInputMockConfig{
					Path: "testdata/invalid.toml",
				},
				WantErr: extracttest.ContainsErrStr{Str: "could not extract"},
			},
		},
		{
			TestTableEntry: extracttest.TestTableEntry{
				Name: "cancelled_context",
				InputConfig: extracttest.ScanInputMockConfig{
					Path: "testdata/valid.toml",
				},
				WantErr: context.Canceled,
			},
			cancelCtx: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			extr, err := pipfile.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("pipfile.New(): %v", err)
			}

			scanInput := extracttest.GenerateScanInputMock(t, tt.InputConfig)
			defer extracttest.CloseTestScanInput(t, scanInput)

			ctx := t.Context()
			if tt.cancelCtx {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				cancel()
			}

			got, err := extr.Extract(ctx, &scanInput)

			if diff := cmp.Diff(tt.WantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("%s.Extract(%q) error diff (-want +got):\n%s", extr.Name(), tt.InputConfig.Path, diff)
				return
			}

			wantInv := inventory.Inventory{Packages: tt.WantPackages}
			if diff := cmp.Diff(wantInv, got); diff != "" {
				t.Errorf("%s.Extract(%q) diff (-want +got):\n%s", extr.Name(), tt.InputConfig.Path, diff)
			}
		})
	}
}
