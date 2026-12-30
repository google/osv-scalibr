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

package requirements_test

import (
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/units"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/location"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"
	"github.com/google/osv-scalibr/testing/fakefs"
	"github.com/google/osv-scalibr/testing/testcollector"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func TestFileRequired(t *testing.T) {
	tests := []struct {
		name             string
		path             string
		fileSizeBytes    int64
		maxFileSizeBytes int64
		wantRequired     bool
		wantResultMetric stats.FileRequiredResult
	}{
		{
			name:             "requirements.txt",
			path:             "RsaCtfTool/requirements.txt",
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "optional-requirements.txt",
			path:             "RsaCtfTool/optional-requirements.txt",
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "requirements.lock",
			path:             "RsaCtfTool/requirements.lock",
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:         "non requirements.txt txt file",
			path:         "requirements-asdf/test.txt",
			wantRequired: false,
		},
		{
			name:         "wrong extension",
			path:         "yolo-txt/requirements.md",
			wantRequired: false,
		},
		{
			name:             "requirements.txt required if file size < max file size",
			path:             "RsaCtfTool/requirements.txt",
			fileSizeBytes:    100 * units.KiB,
			maxFileSizeBytes: 1000 * units.KiB,
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "requirements.txt required if file size == max file size",
			path:             "RsaCtfTool/requirements.txt",
			fileSizeBytes:    1000 * units.KiB,
			maxFileSizeBytes: 1000 * units.KiB,
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "requirements.txt not required if file size > max file size",
			path:             "RsaCtfTool/requirements.txt",
			fileSizeBytes:    1000 * units.KiB,
			maxFileSizeBytes: 100 * units.KiB,
			wantRequired:     false,
			wantResultMetric: stats.FileRequiredResultSizeLimitExceeded,
		},
		{
			name:             "requirements.txt required if max file size is 0",
			path:             "RsaCtfTool/requirements.txt",
			fileSizeBytes:    1000 * units.KiB,
			maxFileSizeBytes: 0,
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			collector := testcollector.New()
			e, err := requirements.New(&cpb.PluginConfig{MaxFileSizeBytes: tt.maxFileSizeBytes})
			if err != nil {
				t.Fatalf("requirements.New(%v) error: %v", tt.maxFileSizeBytes, err)
			}
			e.(*requirements.Extractor).Stats = collector

			// Set default size if not provided.
			fileSizeBytes := tt.fileSizeBytes
			if fileSizeBytes == 0 {
				fileSizeBytes = 100 * units.KiB
			}

			if got := e.FileRequired(simplefileapi.New(tt.path, fakefs.FakeFileInfo{
				FileName: filepath.Base(tt.path),
				FileMode: fs.ModePerm,
				FileSize: fileSizeBytes,
			})); got != tt.wantRequired {
				t.Fatalf("FileRequired(%s): got %v, want %v", tt.path, got, tt.wantRequired)
			}

			gotResultMetric := collector.FileRequiredResult(tt.path)
			if gotResultMetric != tt.wantResultMetric {
				t.Errorf("FileRequired(%s) recorded result metric %v, want result metric %v", tt.path, gotResultMetric, tt.wantResultMetric)
			}
		})
	}
}

func TestExtract(t *testing.T) {
	tests := []struct {
		name             string
		path             string
		wantPackages     []*extractor.Package
		wantResultMetric stats.FileExtractedResult
	}{
		{
			name: "requirements_lock",
			path: "testdata/requirements.lock",
			wantPackages: []*extractor.Package{
				{
					Name:     "aiohttp",
					Version:  "3.13.2",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/requirements.lock", 1),
					Metadata: &requirements.Metadata{Requirement: "aiohttp==3.13.2"},
				},
				{
					Name:     "Jinja2",
					Version:  "3.1.6",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/requirements.lock", 2),
					Metadata: &requirements.Metadata{Requirement: "Jinja2==3.1.6"},
				},
				{
					Name:     "pydantic_core",
					Version:  "2.41.5",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/requirements.lock", 3),
					Metadata: &requirements.Metadata{Requirement: "pydantic_core==2.41.5"},
				},
				{
					Name:     "xformers",
					Version:  "0.0.32.post1",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/requirements.lock", 4),
					Metadata: &requirements.Metadata{Requirement: "xformers==0.0.32.post1"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "multiline_and_comments",
			path: "testdata/multiline_and_comments.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "pkgA",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/multiline_and_comments.txt", 3),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:123"}, Requirement: "pkgA==1.0"},
				},
				{
					Name:     "pkgB",
					Version:  "2.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/multiline_and_comments.txt", 7),
					Metadata: &requirements.Metadata{Requirement: "pkgB==2.0"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "no_version",
			path: "testdata/no_version.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "PyCrypto",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/no_version.txt", 1),
					Metadata: &requirements.Metadata{Requirement: "PyCrypto"},
				},
				{
					Name:     "GMPY2",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/no_version.txt", 2),
					Metadata: &requirements.Metadata{Requirement: "GMPY2"},
				},
				{
					Name:     "SymPy",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/no_version.txt", 3),
					Metadata: &requirements.Metadata{Requirement: "SymPy"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "infinite_loop",
			path: "testdata/loop.txt",
			// Makes sure we don't get stuck in an infinite loop.
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "with_version",
			path: "testdata/with_versions.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "nltk",
					Version:  "3.2.2",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 1),
					Metadata: &requirements.Metadata{Requirement: "nltk==3.2.2"},
				},
				{
					Name:     "tabulate",
					Version:  "0.7.7",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 2),
					Metadata: &requirements.Metadata{Requirement: "tabulate==0.7.7"},
				},
				{
					Name:     "newspaper3k",
					Version:  "0.2.2",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 3),
					Metadata: &requirements.Metadata{VersionComparator: ">=", Requirement: "newspaper3k>=0.2.2"},
				},
				{
					Name:     "asdf",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 4),
					Metadata: &requirements.Metadata{Requirement: "asdf==0.7.*"},
				},
				{
					Name:     "qwerty",
					Version:  "0.1",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 5),
					Metadata: &requirements.Metadata{Requirement: "qwerty   == 0.1"},
				},
				{
					Name:     "hy-phen",
					Version:  "1.2",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 7),
					Metadata: &requirements.Metadata{Requirement: "hy-phen==1.2"},
				},
				{
					Name:     "under_score",
					Version:  "1.3",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 8),
					Metadata: &requirements.Metadata{Requirement: "under_score==1.3"},
				},
				{
					Name:     "pkg.dot.name",
					Version:  "5.0.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 9),
					Metadata: &requirements.Metadata{Requirement: "pkg.dot.name==5.0.0"},
				},
				{
					Name:     "combination-._-.also_-._valid",
					Version:  "3.5",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 10),
					Metadata: &requirements.Metadata{VersionComparator: ">=", Requirement: "combination-._-.also_-._valid>=3.5"},
				},
				{
					Name:     "yolo",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 11),
					Metadata: &requirements.Metadata{VersionComparator: "===", Requirement: "yolo===1.0"},
				},
				{
					Name:     "pkg",
					Version:  "1.2.3",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/with_versions.txt", 12),
					Metadata: &requirements.Metadata{VersionComparator: "<=", Requirement: "pkg<=1.2.3"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "comments",
			path: "testdata/comments.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "PyCrypto",
					Version:  "1.2-alpha",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/comments.txt", 2),
					Metadata: &requirements.Metadata{Requirement: "PyCrypto==1.2-alpha"},
				},
				{
					Name:     "GMPY2",
					Version:  "1",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/comments.txt", 3),
					Metadata: &requirements.Metadata{Requirement: "GMPY2==1"},
				},
				{
					Name:     "SymPy",
					Version:  "1.2",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/comments.txt", 6),
					Metadata: &requirements.Metadata{Requirement: "SymPy==1.2"},
				},
				{
					Name:     "requests",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/comments.txt", 7),
					Metadata: &requirements.Metadata{Requirement: "requests ==1.0"},
				},
				{
					Name:     "six",
					Version:  "1.2",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/comments.txt", 8),
					Metadata: &requirements.Metadata{Requirement: "six==1.2"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "pip_example",
			path: "testdata/example.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "pytest",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/example.txt", 3),
					Metadata: &requirements.Metadata{Requirement: "pytest"},
				},
				{
					Name:     "pytest-cov",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/example.txt", 4),
					Metadata: &requirements.Metadata{Requirement: "pytest-cov"},
				},
				{
					Name:     "beautifulsoup4",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/example.txt", 5),
					Metadata: &requirements.Metadata{Requirement: "beautifulsoup4"},
				},
				{
					Name:     "docopt",
					Version:  "0.6.1",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/example.txt", 8),
					Metadata: &requirements.Metadata{Requirement: "docopt == 0.6.1"},
				},
				{
					Name:     "requests",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/example.txt", 9),
					Metadata: &requirements.Metadata{Requirement: "requests [security] >= 2.8.1, == 2.8.* ; python_version < \"2.7\""},
				},
				// not urllib3, because it's pinned to a zip file
				{
					Name:     "keyring",
					Version:  "4.1.1",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/example.txt", 13),
					Metadata: &requirements.Metadata{VersionComparator: ">=", Requirement: "keyring >= 4.1.1"},
				},
				{
					Name:     "coverage",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/example.txt", 15),
					Metadata: &requirements.Metadata{Requirement: "coverage != 3.5"},
				},
				{
					Name:     "Mopidy-Dirble",
					Version:  "1.1",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/example.txt", 17),
					Metadata: &requirements.Metadata{VersionComparator: "~=", Requirement: "Mopidy-Dirble ~= 1.1"},
				},
				{
					Name:     "pandas",
					Version:  "2.2.3",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/example.txt", LineNumber: 21}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/other-requirements.txt", LineNumber: 1}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "pandas==2.2.3"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "quoted-r",
			path: "testdata/quoted-r.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "pandas",
					Version:  "2.2.3",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/quoted-r.txt", LineNumber: 2}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/other-requirements.txt", LineNumber: 1}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "pandas==2.2.3"},
				},
				{
					Name:     "PyCrypto",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/quoted-r.txt", LineNumber: 3}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/no_version.txt", LineNumber: 1}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "PyCrypto"},
				},
				{
					Name:     "GMPY2",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/quoted-r.txt", LineNumber: 3}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/no_version.txt", LineNumber: 2}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "GMPY2"},
				},
				{
					Name:     "SymPy",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/quoted-r.txt", LineNumber: 3}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/no_version.txt", LineNumber: 3}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "SymPy"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "long-r",
			path: "testdata/long-r.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "pandas",
					Version:  "2.2.3",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/long-r.txt", LineNumber: 1}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/other-requirements.txt", LineNumber: 1}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "pandas==2.2.3"},
				},
				{
					Name:     "PyCrypto",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/long-r.txt", LineNumber: 2}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/no_version.txt", LineNumber: 1}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "PyCrypto"},
				},
				{
					Name:     "GMPY2",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/long-r.txt", LineNumber: 2}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/no_version.txt", LineNumber: 2}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "GMPY2"},
				},
				{
					Name:     "SymPy",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/long-r.txt", LineNumber: 2}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/no_version.txt", LineNumber: 3}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "SymPy"},
				},
				{
					Name:     "pkg1",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/long-r.txt", LineNumber: 3}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/trailing_backslash.txt", LineNumber: 1}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "pkg1==1.0"},
				},
				{
					Name:     "pyjwt",
					Version:  "2.1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/long-r.txt", LineNumber: 4}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/extras.txt", LineNumber: 1}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "pyjwt [crypto] == 2.1.0"},
				},
				{
					Name:     "celery",
					Version:  "4.4.7",
					PURLType: purl.TypePyPi,
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{Path: "testdata/long-r.txt", LineNumber: 4}},
						Related: []location.Location{
							{File: &location.File{Path: "testdata/extras.txt", LineNumber: 2}},
						},
					},
					Metadata: &requirements.Metadata{Requirement: "celery [redis, pytest] == 4.4.7"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "extras",
			path: "testdata/extras.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "pyjwt",
					Version:  "2.1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/extras.txt", 1),
					Metadata: &requirements.Metadata{Requirement: "pyjwt [crypto] == 2.1.0"},
				},
				{
					Name:     "celery",
					Version:  "4.4.7",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/extras.txt", 2),
					Metadata: &requirements.Metadata{Requirement: "celery [redis, pytest] == 4.4.7"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "env_variable",
			path: "testdata/env_var.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "asdf",
					Version:  "1.2",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/env_var.txt", 1),
					Metadata: &requirements.Metadata{Requirement: "asdf==1.2"},
				},
				{
					Name:     "another",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/env_var.txt", 3),
					Metadata: &requirements.Metadata{Requirement: "another==1.0"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name:             "invalid",
			path:             "testdata/invalid.txt",
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "per_requirement_options",
			path: "testdata/per_req_options.txt",
			wantPackages: []*extractor.Package{
				{
					// foo1==1.0 --hash=sha256:
					Name:     "foo1",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 1),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:123"}, Requirement: "foo1==1.0"},
				},
				{
					// foo2==1.0 --hash=sha256:123 --global-option=foo --config-settings=bar
					Name:     "foo2",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 3),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:123"}, Requirement: "foo2==1.0"},
				},
				{
					// foo3==1.0 --config-settings=bar --global-option=foo --hash=sha256:123
					Name:     "foo3",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 5),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:123"}, Requirement: "foo3==1.0"},
				},
				{
					// foo4==1.0 --hash=wrongformatbutok
					Name:     "foo4",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 7),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"wrongformatbutok"}, Requirement: "foo4==1.0"},
				},
				{
					// foo5==1.0; python_version < "2.7" --hash=sha256:123
					Name:     "foo5",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 9),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:123"}, Requirement: "foo5==1.0; python_version < \"2.7\""},
				},
				{
					// foo6==1.0 --hash=sha256:123 unexpected_text_after_first_option_does_not_stay_around --global-option=foo
					Name:     "foo6",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 11),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:123"}, Requirement: "foo6==1.0"},
				},
				{
					// foo7==1.0 unexpected_text_before_options_stays_around --hash=sha256:123
					Name:     "foo7",
					Version:  "1.0 unexpected_text_before_options_stays_around",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 13),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:123"}, Requirement: "foo7==1.0 unexpected_text_before_options_stays_around"},
				},
				{
					// foo8==1.0 --hash=sha256:123 --hash=sha256:456
					Name:     "foo8",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 15),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:123", "sha256:456"}, Requirement: "foo8==1.0"},
				},
				{
					// foo9==1.0 --hash=sha256:123 \
					// 	--hash=sha256:456
					Name:     "foo9",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 17),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:123", "sha256:456"}, Requirement: "foo9==1.0"},
				},

				// missing a version
				// foo10== --hash=sha256:123 --hash=sha256:123

				{
					// foo11==1.0 --hash=sha256:not_base16_encoded_is_ok_;#
					Name:     "foo11",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 22),
					Metadata: &requirements.Metadata{HashCheckingModeValues: []string{"sha256:not_base16_encoded_is_ok_;#"}, Requirement: "foo11==1.0"},
				},
				{
					// foo12==1.0 --hash=
					Name:     "foo12",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 24),
					Metadata: &requirements.Metadata{Requirement: "foo12==1.0"},
				},
				{
					// foo13==1.0 --hash sha256:123
					// The hash in this case is not recognized because it does not use an "=" separator
					// as specified by https://pip.pypa.io/en/stable/topics/secure-installs/#hash-checking-mode,
					// but it is dropped from the version.
					Name:     "foo13",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 26),
					Metadata: &requirements.Metadata{Requirement: "foo13==1.0"},
				},
				{
					// foo14=1.0 -C bar
					// short form for --config-settings flag, see https://pip.pypa.io/en/stable/cli/pip_install/#install-config-settings
					Name:     "foo14",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 28),
					Metadata: &requirements.Metadata{Requirement: "foo14==1.0"},
				},

				// Per the grammar in https://peps.python.org/pep-0508/#grammar, "--config-settings" may be
				// a valid version component, but such a string is not allowed as a version by
				// https://packaging.python.org/en/latest/specifications/version-specifiers/#version-specifiers.
				//
				// foo15== --config-settings --hash=sha256:123

				{
					// foo16-Client==1.0
					// valid package name contains "-C" (e.g. "-Client")
					// the "-C" should not be misparsed as the short-form of --config-settings.
					Name:     "foo16-Client",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 32),
					Metadata: &requirements.Metadata{Requirement: "foo16-Client==1.0"},
				},
				{
					// foo17--hash==1.0
					// package name contains "--hash"
					// "--hash" without leading whitespace should not be misparsed as the --hash option flag.
					Name:     "foo17--hash",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 34),
					Metadata: &requirements.Metadata{Requirement: "foo17--hash==1.0"},
				},
				{
					// foo18-Client==1.0 -C bar
					// valid package name contains "-C" while the line also includes a "-C" option flag.
					Name:     "foo18-Client",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/per_req_options.txt", 36),
					Metadata: &requirements.Metadata{Requirement: "foo18-Client==1.0"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
		{
			name: "trailing_backslash",
			path: "testdata/trailing_backslash.txt",
			wantPackages: []*extractor.Package{
				{
					Name:     "pkg1",
					Version:  "1.0",
					PURLType: purl.TypePyPi,
					Location: extractor.LocationFromPathAndLine("testdata/trailing_backslash.txt", 1),
					Metadata: &requirements.Metadata{Requirement: "pkg1==1.0"},
				},
			},
			wantResultMetric: stats.FileExtractedResultSuccess,
		},
	}

	// fill Location and Extractor
	for _, t := range tests {
		for _, p := range t.wantPackages {
			if p.Location.Descriptor == nil {
				p.Location = extractor.LocationFromPath(t.path)
			}
			if p.Metadata == nil {
				p.Metadata = &requirements.Metadata{}
			}
			if p.Metadata.(*requirements.Metadata).HashCheckingModeValues == nil {
				p.Metadata.(*requirements.Metadata).HashCheckingModeValues = []string{}
			}
			if p.Version != "" && p.Metadata.(*requirements.Metadata).VersionComparator == "" {
				p.Metadata.(*requirements.Metadata).VersionComparator = "=="
			}
		}
	}

	for _, tt := range tests {
		// Note the subtest here
		t.Run(tt.name, func(t *testing.T) {
			collector := testcollector.New()
			e, err := requirements.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("requirements.New() error: %v", err)
			}
			e.(*requirements.Extractor).Stats = collector

			fsys := fakefs.DirFS(t, fakefs.CopyTestData(t, "."))

			r, err := fsys.Open(tt.path)
			defer func() {
				if err = r.Close(); err != nil {
					t.Errorf("Close(): %v", err)
				}
			}()
			if err != nil {
				t.Fatal(err)
			}

			info, err := r.Stat()
			if err != nil {
				t.Fatalf("Stat(): %v", err)
			}

			input := &filesystem.ScanInput{FS: fsys, Path: tt.path, Info: info, Reader: r}
			got, err := e.Extract(t.Context(), input)
			if err != nil {
				t.Fatalf("Extract(%s): %v", tt.path, err)
			}

			want := inventory.Inventory{Packages: tt.wantPackages}
			if diff := cmp.Diff(want, got); diff != "" {
				t.Errorf("Extract(%s) (-want +got):\n%s", tt.path, diff)
			}

			gotResultMetric := collector.FileExtractedResult(tt.path)
			if gotResultMetric != tt.wantResultMetric {
				t.Errorf("Extract(%s) recorded result metric %v, want result metric %v", tt.path, gotResultMetric, tt.wantResultMetric)
			}

			gotFileSizeMetric := collector.FileExtractedFileSize(tt.path)
			if gotFileSizeMetric != info.Size() {
				t.Errorf("Extract(%s) recorded file size %v, want file size %v", tt.path, gotFileSizeMetric, info.Size())
			}
		})
	}
}

type openRecordingFS struct {
	fstest.MapFS

	opened []string
}

func (f *openRecordingFS) Open(name string) (fs.File, error) {
	f.opened = append(f.opened, name)
	return f.MapFS.Open(name)
}

func TestExtractEmptyRequirementReference(t *testing.T) {
	e, err := requirements.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("requirements.New() error: %v", err)
	}
	fsys := &openRecordingFS{MapFS: fstest.MapFS{}}
	input := &filesystem.ScanInput{
		FS:     fsys,
		Path:   "dir/requirements.txt",
		Reader: strings.NewReader("--requirement\n--requirement=\n--requirement=\"\"\n--requirement ''\n-r\n-r \"\"\n"),
	}
	if got, err := e.Extract(t.Context(), input); err != nil {
		t.Fatalf("Extract() error: %v", err)
	} else if len(got.Packages) > 0 {
		t.Errorf("Extract() got %d packages, want 0", len(got.Packages))
	}
	if len(fsys.opened) > 0 {
		t.Errorf("Extract() opened unexpected paths %v, want none", fsys.opened)
	}
}
