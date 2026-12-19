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

package archive_test

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"deps.dev/util/maven"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/java/archive"
	archivemeta "github.com/google/osv-scalibr/extractor/filesystem/language/java/archive/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/location"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"
	"github.com/google/osv-scalibr/testing/fakefs"
	"github.com/google/osv-scalibr/testing/testcollector"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

var (
	errAny = errors.New("any error")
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
			name:         ".jar",
			path:         filepath.FromSlash("some/path/a.jar"),
			wantRequired: true,
		},
		{
			name:         ".JAR",
			path:         filepath.FromSlash("some/path/a.JAR"),
			wantRequired: true,
		},
		{
			name:         ".war",
			path:         filepath.FromSlash("some/path/a.war"),
			wantRequired: true,
		},
		{
			name:         ".ear",
			path:         filepath.FromSlash("some/path/a.ear"),
			wantRequired: true,
		},
		{
			name:         ".jmod",
			path:         filepath.FromSlash("some/path/a.jmod"),
			wantRequired: true,
		},
		{
			name:         ".par",
			path:         filepath.FromSlash("some/path/a.par"),
			wantRequired: true,
		},
		{
			name:         ".sar",
			path:         filepath.FromSlash("some/path/a.sar"),
			wantRequired: true,
		},
		{
			name:         ".jpi",
			path:         filepath.FromSlash("some/path/a.jpi"),
			wantRequired: true,
		},
		{
			name:         ".hpi",
			path:         filepath.FromSlash("some/path/a.hpi"),
			wantRequired: true,
		},
		{
			name:         ".lpkg",
			path:         filepath.FromSlash("some/path/a.lpkg"),
			wantRequired: true,
		},
		{
			name:         ".nar",
			path:         filepath.FromSlash("some/path/a.nar"),
			wantRequired: true,
		},
		{
			name:         "not archive file",
			path:         filepath.FromSlash("some/path/a.txt"),
			wantRequired: false,
		},
		{
			name:         "no extension should be ignored",
			path:         filepath.FromSlash("some/path/a"),
			wantRequired: false,
		},
		{
			name:             ".jar required if size less than maxFileSizeBytes",
			path:             filepath.FromSlash("some/path/a.jar"),
			maxFileSizeBytes: 1000,
			fileSizeBytes:    100,
			wantRequired:     true,
		},
		{
			name:             ".war required if size equal to maxFileSizeBytes",
			path:             filepath.FromSlash("some/path/a.jar"),
			maxFileSizeBytes: 1000,
			fileSizeBytes:    1000,
			wantRequired:     true,
		},
		{
			name:             ".jar not required if size greater than maxFileSizeBytes",
			path:             filepath.FromSlash("some/path/a.jar"),
			maxFileSizeBytes: 100,
			fileSizeBytes:    1000,
			wantRequired:     false,
			wantResultMetric: stats.FileRequiredResultSizeLimitExceeded,
		},
		{
			name:             ".jar required if maxFileSizeBytes explicitly set to 0",
			path:             filepath.FromSlash("some/path/a.jar"),
			maxFileSizeBytes: 0,
			fileSizeBytes:    1000,
			wantRequired:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			collector := testcollector.New()
			e, err := archive.New(&cpb.PluginConfig{MaxFileSizeBytes: tt.maxFileSizeBytes})
			if err != nil {
				t.Fatalf("archive.New: %v", err)
			}
			e.(*archive.Extractor).Stats = collector

			if got := e.FileRequired(simplefileapi.New(tt.path, fakefs.FakeFileInfo{
				FileName: filepath.Base(tt.path),
				FileMode: fs.ModePerm,
				FileSize: tt.fileSizeBytes,
			})); got != tt.wantRequired {
				t.Fatalf("FileRequired(%s): got %v, want %v", tt.path, got, tt.wantRequired)
			}

			gotResultMetric := collector.FileRequiredResult(tt.path)
			if tt.wantResultMetric != "" && tt.wantResultMetric != gotResultMetric {
				t.Fatalf("FileRequired(%s): recorded result metric %v, want result metric %v", tt.path, gotResultMetric, tt.wantResultMetric)
			}
		})
	}
}

func TestExtract(t *testing.T) {
	tests := []struct {
		name              string
		description       string
		maxOpenedBytes    int64
		extractFilename   bool
		extractFromPomXML bool
		hashJars          bool
		path              string
		contentPath       string
		manifestContent   string
		want              []*extractor.Package
		wantErr           error
		wantResultMetric  stats.FileExtractedResult
	}{
		{
			name: "Empty_jar_file_should_not_return_anything",
			path: filepath.FromSlash("testdata/empty.jar"),
		},
		{
			name:    "Not a valid jar file",
			path:    filepath.FromSlash("testdata/not_jar"),
			wantErr: errAny,
		},
		{
			name:    "Invalid jar file",
			path:    filepath.FromSlash("testdata/invalid_jar.jar"),
			wantErr: zip.ErrFormat,
		},
		{
			name: "Non-zip lowercase .par file is ignored",
			path: filepath.FromSlash("testdata/non_zip.par"),
		},
		{
			name: "Non-zip uppercase .PAR file is ignored",
			path: filepath.FromSlash("testdata/non_zip_upper.PAR"),
		},
		{
			name:        "Jar file with no pom.properties",
			description: "Contains other files but no pom.properties.",
			path:        filepath.FromSlash("testdata/no_pom_properties.jar"),
			want:        []*extractor.Package{},
		},
		{
			name:        "Jar file with invalid pom.properties",
			description: "Contains a pom.properties which is missing the `groupId` field and so it is ignored.",
			path:        filepath.FromSlash("testdata/pom_missing_group_id.jar"),
			want:        []*extractor.Package{},
		},
		{
			name: "Jar_file_with_pom.properties",
			path: filepath.FromSlash("testdata/simple.jar"),
			want: []*extractor.Package{{
				Name:     "com.some.package:package-name",
				Version:  "1.2.3",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "package-name", GroupID: "com.some.package"},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{
						File: &location.File{Path: filepath.FromSlash("testdata/simple.jar")},
					},
					Related: []location.Location{
						location.FromPath(filepath.FromSlash("testdata/simple.jar/pom.properties")),
					},
				},
			}},
		},
		{
			name:            "Jar file with no pom.properties, and IdentifyByFilename enabled",
			description:     "Contains other files but no pom.properties. Has invalid filename.",
			path:            filepath.FromSlash("testdata/no_pom_properties.jar"),
			extractFilename: true,
			want:            []*extractor.Package{},
		},
		{
			name:            "Jar file with pom.properties, IdentifyByFilename enabled",
			description:     "Contains valid pom.properties, won't be identified by filename.",
			path:            filepath.FromSlash("testdata/simple.jar"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "com.some.package:package-name",
				Version:  "1.2.3",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "package-name", GroupID: "com.some.package"},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{
						Path: filepath.FromSlash("testdata/simple.jar"),
					}},
					Related: []location.Location{
						location.FromPath(filepath.FromSlash("testdata/simple.jar/pom.properties")),
					},
				},
			}},
		},
		{
			name:            "Jar file with no pom.properties and manifest, and IdentifyByFilename enabled",
			description:     "Contains other files but no pom.properties and manifest. Has valid filename.",
			path:            filepath.FromSlash("testdata/no_pom_properties-2.4.0.jar"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "no_pom_properties:no_pom_properties",
				Version:  "2.4.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "no_pom_properties", GroupID: "no_pom_properties"},
				Location: extractor.LocationFromPath(filepath.FromSlash("testdata/no_pom_properties-2.4.0.jar")),
			}},
		},
		{
			name:            "Jar file with no pom.properties but has manifest, and IdentifyByFilename enabled",
			description:     "Contains other files but no pom.properties. Has valid manifest with Group ID. Has valid filename.",
			path:            filepath.FromSlash("testdata/no_pom_properties-2.4.0.jar"),
			contentPath:     filepath.FromSlash("testdata/combine-manifest-filename/MANIFEST.MF"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "org.apache.ivy:no_pom_properties",
				Version:  "2.4.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "no_pom_properties",
					GroupID:    "org.apache.ivy", // Group ID overridden by manifest.
				},
				Location: extractor.LocationFromPath(filepath.FromSlash("testdata/no_pom_properties-2.4.0.jar")),
			}},
		},
		{
			name:            "Jar file with no pom.properties but has manifest, and IdentifyByFilename enabled",
			description:     "Contains other files but no pom.properties. Has valid manifest without Group ID. Has valid filename.",
			path:            filepath.FromSlash("testdata/no_pom_properties-2.4.0.jar"),
			contentPath:     filepath.FromSlash("testdata/manifest-no-group-id/MANIFEST.MF"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "no_pom_properties:no_pom_properties",
				Version:  "2.4.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "no_pom_properties",
					// Group ID defaults to Artifact ID since there was no Group ID in the
					// manifest.
					GroupID: "no_pom_properties",
				},
				Location: extractor.LocationFromPath(filepath.FromSlash("testdata/no_pom_properties-2.4.0.jar")),
			}},
		},
		{
			name:            "Jar file with invalid pom.properties and manifest, IdentifyByFilename enabled",
			description:     "Contains a pom.properties which is missing the `groupId` field and so it is ignored. Has no manifest. Has valid filename.",
			path:            filepath.FromSlash("testdata/pom_missing_group_id-2.4.0.jar"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "pom_missing_group_id:pom_missing_group_id",
				Version:  "2.4.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "pom_missing_group_id", GroupID: "pom_missing_group_id"},
				Location: extractor.LocationFromPath(filepath.FromSlash("testdata/pom_missing_group_id-2.4.0.jar")),
			}},
		},
		{
			name:            "Jar file with no pom.properties and manifest, and IdentifyByFilename enabled",
			description:     "Contains other files but no pom.properties and manifest. Has valid filename with groupID.",
			path:            filepath.FromSlash("testdata/org.eclipse.sisu.inject-0.3.5.jar"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "org.eclipse.sisu:org.eclipse.sisu.inject",
				Version:  "0.3.5",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "org.eclipse.sisu.inject", GroupID: "org.eclipse.sisu"},
				Location: extractor.LocationFromPath(filepath.FromSlash("testdata/org.eclipse.sisu.inject-0.3.5.jar")),
			}},
		},
		{
			name:     "Nested_jars_with_pom.properties_at_depth_10",
			path:     filepath.FromSlash("testdata/nested_at_10.jar"),
			hashJars: true,
			want: []*extractor.Package{{
				Name:     "com.some.package:package-name",
				Version:  "1.2.3",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "package-name",
					GroupID:    "com.some.package",
					SHA1:       "PO6pevcX8f2Rkpv4xB6NYviFokQ=", // inner most nested.jar
				},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{
						Path: filepath.FromSlash("testdata/nested_at_10.jar"),
					}},
					Related: []location.Location{
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar")),
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar/nested.jar")),
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar/nested.jar/nested.jar")),
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar/nested.jar/nested.jar/nested.jar")),
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar")),
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar")),
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar")),
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar")),
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar")),
						location.FromPath(filepath.FromSlash("testdata/nested_at_10.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/nested.jar/pom.properties")),
					},
				},
			}},
		},
		{
			name:        "Nested jars with pom.properties at depth 100",
			description: "Returns error with no results because max depth is reached before getting to pom.properties",
			path:        filepath.FromSlash("testdata/nested_at_100.jar"),
			want:        []*extractor.Package{},
			wantErr:     errAny,
		},
		{
			name:        "Jar file with pom.properties at multiple depths",
			description: "A jar file with pom.properties at complex.jar/pom.properties and another at complex.jar/BOOT-INF/lib/inner.jar/pom.properties",
			path:        filepath.FromSlash("testdata/complex.jar"),
			want: []*extractor.Package{
				{
					Name:     "com.some.package:package-name",
					Version:  "1.2.3",
					PURLType: purl.TypeMaven,
					Metadata: &archivemeta.Metadata{ArtifactID: "package-name", GroupID: "com.some.package"},
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{
							Path: filepath.FromSlash("testdata/complex.jar"),
						}},
						Related: []location.Location{
							location.FromPath(filepath.FromSlash("testdata/complex.jar/pom.properties")),
						},
					},
				},
				{
					Name:     "com.some.anotherpackage:another-package-name",
					Version:  "3.2.1",
					PURLType: purl.TypeMaven,
					Metadata: &archivemeta.Metadata{ArtifactID: "another-package-name", GroupID: "com.some.anotherpackage"},
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{
							Path: filepath.FromSlash("testdata/complex.jar"),
						}},
						Related: []location.Location{
							location.FromPath(filepath.FromSlash("testdata/complex.jar/BOOT-INF/lib/inner.jar")),
							location.FromPath(filepath.FromSlash("testdata/complex.jar/BOOT-INF/lib/inner.jar/pom.properties")),
						},
					},
				},
			},
		},
		{
			name:           "Ignore inner pom.properties because max opened bytes reached",
			description:    "A jar file with pom.properties at complex.jar/pom.properties and another at complex.jar/BOOT-INF/lib/inner.jar/pom.properties. The inner pom.properties is never extracted because MaxOpenedBytes is reached.",
			maxOpenedBytes: 700,
			path:           filepath.FromSlash("testdata/complex.jar"),
			want: []*extractor.Package{{
				Name:     "com.some.package:package-name",
				Version:  "1.2.3",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "package-name", GroupID: "com.some.package"},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{
						Path: filepath.FromSlash("testdata/complex.jar"),
					}},
					Related: []location.Location{
						location.FromPath(filepath.FromSlash("testdata/complex.jar/pom.properties")),
					},
				},
			}},
			wantErr:          filesystem.ErrExtractorMemoryLimitExceeded,
			wantResultMetric: stats.FileExtractedResultErrorMemoryLimitExceeded,
		},
		{
			name:              "Realistic_jar_file_with_pom.properties",
			path:              filepath.FromSlash("testdata/guava-31.1-jre.jar"),
			extractFromPomXML: true,
			hashJars:          true,
			want: []*extractor.Package{
				{
					Name:     "com.google.guava:guava",
					Version:  "31.1-jre",
					PURLType: purl.TypeMaven,
					Metadata: &archivemeta.Metadata{
						ArtifactID: "guava",
						GroupID:    "com.google.guava",
						// openssl sha1 -binary third_party/scalibr/extractor/filesystem/language/java/archive/testdata/guava-31.1-jre.jar | base64
						SHA1: "YEWPh30FXQyRFNnhou+3N7S8KCw=",
						Dependencies: []maven.Dependency{
							{
								GroupID:    "com.google.guava",
								ArtifactID: "failureaccess",
								Version:    "1.0.1",
								Type:       "jar",
							},
							{
								GroupID:    "com.google.guava",
								ArtifactID: "listenablefuture",
								Version:    "9999.0-empty-to-avoid-conflict-with-guava",
								Type:       "jar",
							},
							{
								GroupID:    "com.google.code.findbugs",
								ArtifactID: "jsr305",
								Type:       "jar",
							},
							{
								GroupID:    "org.checkerframework",
								ArtifactID: "checker-qual",
								Type:       "jar",
							},
							{
								GroupID:    "com.google.errorprone",
								ArtifactID: "error_prone_annotations",
								Type:       "jar",
							},
							{
								GroupID:    "com.google.j2objc",
								ArtifactID: "j2objc-annotations",
								Type:       "jar",
							},
						},
						Parent: &maven.ProjectKey{
							GroupID:    "com.google.guava",
							ArtifactID: "guava-parent",
							Version:    "31.1-jre",
						},
					},
					Location: extractor.PackageLocation{
						Descriptor: &location.Location{File: &location.File{
							Path: filepath.FromSlash("testdata/guava-31.1-jre.jar"),
						}},
						Related: []location.Location{
							location.FromPath(filepath.FromSlash("testdata/guava-31.1-jre.jar/META-INF/maven/com.google.guava/guava/pom.xml")),
						},
					},
				},
			},
		},
		{
			name: "Test_MANIFEST.MF_with_no_valid_ArtifactID",
			path: filepath.FromSlash("testdata/com.google.src.yolo-0.1.2.jar"),
			want: []*extractor.Package{},
		},
		{
			name:        "Test MANIFEST.MF with symbolic name",
			path:        filepath.FromSlash("testdata/manifest-symbolicname"),
			contentPath: filepath.FromSlash("testdata/manifest-symbolicname/MANIFEST.MF"),
			want: []*extractor.Package{{
				Name:     "com.google.guava.failureaccess:failureaccess",
				Version:  "1.0.1",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "failureaccess",
					GroupID:    "com.google.guava.failureaccess",
				},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{
						Path: filepath.FromSlash("testdata/manifest-symbolicname"),
					}},
					Related: []location.Location{
						location.FromPath(filepath.FromSlash("testdata/manifest-symbolicname/MANIFEST.MF")),
					},
				},
			}},
		},
		{
			name:        "Test invalid group or artifact id in manifest.mf",
			path:        filepath.FromSlash("testdata/invalid-ids"),
			contentPath: filepath.FromSlash("testdata/invalid-ids/MANIFEST.MF"),
			want: []*extractor.Package{{
				Name:     "test.group:correct.name",
				Version:  "1.2.3",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "correct.name",
					GroupID:    "test.group",
				},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{
						Path: filepath.FromSlash("testdata/invalid-ids"),
					}},
					Related: []location.Location{
						location.FromPath(filepath.FromSlash("testdata/invalid-ids/MANIFEST.MF")),
					},
				},
			}},
		},
		{
			name:        "Test artifact ID that is mapped to a known group ID",
			path:        filepath.FromSlash("testdata/known-group-id"),
			contentPath: filepath.FromSlash("testdata/known-group-id/MANIFEST.MF"),
			want: []*extractor.Package{{
				Name:     "org.springframework:spring-web",
				Version:  "5.3.26",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "spring-web",
					GroupID:    "org.springframework",
				},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{
						Path: filepath.FromSlash("testdata/known-group-id"),
					}},
					Related: []location.Location{
						location.FromPath(filepath.FromSlash("testdata/known-group-id/MANIFEST.MF")),
					},
				},
			}},
		},
		{
			name:            "Test combination of manifest and filename",
			path:            filepath.FromSlash("testdata/ivy-2.4.0.jar"),
			contentPath:     filepath.FromSlash("testdata/combine-manifest-filename/MANIFEST.MF"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "org.apache.ivy:ivy",
				Version:  "2.4.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "ivy",
					GroupID:    "org.apache.ivy",
				},
				Location: extractor.LocationFromPath(filepath.FromSlash("testdata/ivy-2.4.0.jar")),
			}},
		},
		{
			name:            "Test combination of filename and manifest with group ID transform",
			description:     "The manifest has a Implementation-Title field with more data than just the group ID and we want to extract just the group ID.",
			path:            filepath.FromSlash("testdata/no_pom_properties-2.4.0.jar"),
			contentPath:     filepath.FromSlash("testdata/manifest-implementation-title/MANIFEST.MF"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "org.elasticsearch:no_pom_properties",
				Version:  "2.4.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "no_pom_properties",
					GroupID:    "org.elasticsearch",
				},
				Location: extractor.LocationFromPath(filepath.FromSlash("testdata/no_pom_properties-2.4.0.jar")),
			}},
		},
		{
			name:            "Apache Axis package with incorrect artifact and group ID and space in version",
			description:     "The MANIFEST.MF file has 4 main issues: 1) The Name field is `org/apache/axis` which is incorrect. 2) The Implementation-Title field is `Apache Axis` which is incorrect. 3) The Implementation-Version field is has spaces `1.4 1855 April 22 2006`. 4) There is a blank new line in the file.",
			path:            filepath.FromSlash("testdata/axis"),
			contentPath:     filepath.FromSlash("testdata/axis/MANIFEST.MF"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "org.apache.axis:axis",
				Version:  "1.4",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "axis", GroupID: "org.apache.axis"},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{
						Path: filepath.FromSlash("testdata/axis"),
					}},
					Related: []location.Location{
						location.FromPath(filepath.FromSlash("testdata/axis/MANIFEST.MF")),
					},
				},
			}},
		},
		{
			name:            "Known_group_ID_from_filename_when_manifest_has_no_group_ID",
			description:     "Applies known artifactID-to-groupID mapping when MANIFEST.MF lacks a valid group ID or single-token artifact ID.",
			path:            filepath.FromSlash("testdata/libthrift-0.12.0.jar"),
			contentPath:     filepath.FromSlash("testdata/manifest-no-group-id/MANIFEST.MF"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "org.apache.thrift:libthrift",
				Version:  "0.12.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "libthrift",
					GroupID:    "org.apache.thrift",
				},
				Location: extractor.LocationFromPath(filepath.FromSlash("testdata/libthrift-0.12.0.jar")),
			}},
		},
		{
			name:            "Known_group_ID_from_filename_overrides_manifest_group_ID",
			description:     "Applies known artifactID-to-groupID mapping from filename when MANIFEST.MF sets a mangled group ID and non-matching artifact ID.",
			path:            filepath.FromSlash("testdata/derby-10.14.2.0.jar"),
			contentPath:     filepath.FromSlash("testdata/manifest-symbolicname/MANIFEST.MF"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "org.apache.derby:derby",
				Version:  "10.14.2.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID: "derby",
					GroupID:    "org.apache.derby",
				},
				Location: extractor.LocationFromPath(filepath.FromSlash("testdata/derby-10.14.2.0.jar")),
			}},
		},
		{
			name:            "pom_properties_with_placeholder_artifact_falls_back_to_filename",
			path:            "example-1.2.3.jar",
			contentPath:     filepath.FromSlash("testdata/pom-placeholder-artifact/pom.properties"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "example:example",
				Version:  "1.2.3",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "example", GroupID: "example"},
				Location: extractor.LocationFromPath("example-1.2.3.jar"),
			}},
		},
		{
			name:            "pom_properties_with_placeholder_version_falls_back_to_filename",
			path:            "example-lib-2.0.0.jar",
			contentPath:     filepath.FromSlash("testdata/pom-placeholder-version/pom.properties"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "com.example:example-lib",
				Version:  "2.0.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "example-lib", GroupID: "com.example"},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{Path: "example-lib-2.0.0.jar"}},
					Related:    []location.Location{location.FromPath(filepath.FromSlash("example-lib-2.0.0.jar/pom.properties"))},
				},
			}},
		},
		{
			name:              "pom_xml_with_placeholder_version_emits_versionless_when_filename_disabled",
			path:              "example-lib-2.0.0.jar",
			contentPath:       filepath.FromSlash("testdata/pom-xml-placeholder-version/pom.xml"),
			extractFromPomXML: true,
			want: []*extractor.Package{{
				Name:     "com.example:example-lib",
				Version:  "",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID:   "example-lib",
					GroupID:      "com.example",
					Dependencies: []maven.Dependency{},
					Parent:       &maven.ProjectKey{},
				},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{Path: "example-lib-2.0.0.jar"}},
					Related:    []location.Location{location.FromPath(filepath.FromSlash("example-lib-2.0.0.jar/pom.xml"))},
				},
			}},
		},
		{
			name:              "pom_xml_with_placeholder_version_falls_back_to_filename",
			path:              "example-lib-2.0.0.jar",
			contentPath:       filepath.FromSlash("testdata/pom-xml-placeholder-version/pom.xml"),
			extractFromPomXML: true,
			extractFilename:   true,
			want: []*extractor.Package{{
				Name:     "com.example:example-lib",
				Version:  "2.0.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{
					ArtifactID:   "example-lib",
					GroupID:      "com.example",
					Dependencies: []maven.Dependency{},
					Parent:       &maven.ProjectKey{},
				},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{Path: "example-lib-2.0.0.jar"}},
					Related:    []location.Location{location.FromPath(filepath.FromSlash("example-lib-2.0.0.jar/pom.xml"))},
				},
			}},
		},
		{
			name:              "pom_xml_with_placeholder_artifact_ignored_when_filename_disabled",
			path:              "example-1.2.3.jar",
			contentPath:       filepath.FromSlash("testdata/pom-xml-placeholder-artifact/pom.xml"),
			extractFromPomXML: true,
			want:              []*extractor.Package{},
		},
		{
			name:              "pom_xml_with_placeholder_artifact_falls_back_to_filename",
			path:              "example-1.2.3.jar",
			contentPath:       filepath.FromSlash("testdata/pom-xml-placeholder-artifact/pom.xml"),
			extractFromPomXML: true,
			extractFilename:   true,
			want: []*extractor.Package{{
				Name:     "example:example",
				Version:  "1.2.3",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "example", GroupID: "example"},
				Location: extractor.LocationFromPath("example-1.2.3.jar"),
			}},
		},
		{
			name:        "manifest_with_placeholder_version_emits_versionless_when_filename_disabled",
			path:        "placeholder.jar",
			contentPath: filepath.FromSlash("testdata/manifest-placeholder/MANIFEST.MF"),
			want: []*extractor.Package{{
				Name:     "com.example.foo:foo",
				Version:  "",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "foo", GroupID: "com.example.foo"},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{Path: "placeholder.jar"}},
					Related:    []location.Location{location.FromPath(filepath.FromSlash("placeholder.jar/MANIFEST.MF"))},
				},
			}},
		},
		{
			name:            "manifest_with_placeholder_version_combines_with_filename",
			path:            "foo-2.0.0.jar",
			contentPath:     filepath.FromSlash("testdata/manifest-placeholder/MANIFEST.MF"),
			extractFilename: true,
			want: []*extractor.Package{{
				Name:     "com.example.foo:foo",
				Version:  "2.0.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "foo", GroupID: "com.example.foo"},
				Location: extractor.LocationFromPath("foo-2.0.0.jar"),
			}},
		},
		{
			name:        "manifest_with_placeholder_headers_falls_back_to_next_valid_headers",
			path:        "placeholder-fallback.jar",
			contentPath: filepath.FromSlash("testdata/manifest-placeholder-fallback/MANIFEST.MF"),
			want: []*extractor.Package{{
				Name:     "com.example:example-lib",
				Version:  "1.2.3",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "example-lib", GroupID: "com.example"},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{Path: "placeholder-fallback.jar"}},
					Related:    []location.Location{location.FromPath(filepath.FromSlash("placeholder-fallback.jar/MANIFEST.MF"))},
				},
			}},
		},
		{
			name: "pom_properties_outside_meta_inf_maven_ignored",
			path: filepath.FromSlash("testdata/pom_outside_meta_inf.jar"),
			want: []*extractor.Package{},
		},
		{
			name:              "pom_xml_outside_meta_inf_maven_ignored",
			path:              filepath.FromSlash("testdata/pom_outside_meta_inf.jar"),
			extractFromPomXML: true,
			want:              []*extractor.Package{},
		},
		{
			name: "manifest_rejects_slash_in_group_id",
			path: "bsh.jar",
			manifestContent: "Manifest-Version: 1.0\n" +
				"Bundle-SymbolicName: n/a\n" +
				"Implementation-Vendor-Id: http://www.beanshell.org/\n" +
				"Automatic-Module-Name: org.beanshell\n" +
				"Bundle-Name: bsh\n" +
				"Implementation-Version: 2.0.0\n",
			want: []*extractor.Package{{
				Name:     "org.beanshell:bsh",
				Version:  "2.0.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "bsh", GroupID: "org.beanshell"},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{Path: "bsh.jar"}},
					Related:    []location.Location{location.FromPath(filepath.FromSlash("bsh.jar/MANIFEST.MF"))},
				},
			}},
		},
		{
			name: "manifest_rejects_slash_in_artifact_id",
			path: "class-entry.jar",
			manifestContent: "Manifest-Version: 1.0\n" +
				"Implementation-Vendor-Id: com.example\n" +
				"Name: javax/swing/JRadioButton.class\n" +
				"Implementation-Version: 1.0.0\n",
			want: []*extractor.Package{},
		},
		{
			name: "manifest_preserves_mixed_case_group_id",
			path: "bnd.jar",
			manifestContent: "Manifest-Version: 1.0\n" +
				"Bundle-SymbolicName: biz.aQute.bnd\n" +
				"Implementation-Title: bnd\n" +
				"Bundle-Version: 6.4.0\n",
			want: []*extractor.Package{{
				Name:     "biz.aQute.bnd:bnd",
				Version:  "6.4.0",
				PURLType: purl.TypeMaven,
				Metadata: &archivemeta.Metadata{ArtifactID: "bnd", GroupID: "biz.aQute.bnd"},
				Location: extractor.PackageLocation{
					Descriptor: &location.Location{File: &location.File{Path: "bnd.jar"}},
					Related:    []location.Location{location.FromPath(filepath.FromSlash("bnd.jar/MANIFEST.MF"))},
				},
			}},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var f *os.File
			var err error
			switch {
			case tt.manifestContent != "":
				f = mustJarFromBytes(t, "MANIFEST.MF", []byte(tt.manifestContent))
			case tt.contentPath != "":
				f = mustJar(t, tt.contentPath)
			default:
				f, err = os.Open(tt.path)
				if err != nil {
					t.Fatalf("os.Open(%s) unexpected error: %v", tt.path, err)
				}
			}
			defer f.Close()

			info, err := f.Stat()
			if err != nil {
				t.Fatalf("f.Stat() for %q unexpected error: %v", tt.path, err)
			}

			// os.Open returns a ReaderAt per default. In case MaxOpenedBytes is set, we want to have no
			// ReaderAt, such that we can test the MaxOpenedBytes limit.
			var r io.Reader = f
			if tt.maxOpenedBytes > 0 {
				r = noReaderAt{r: r}
			}

			collector := testcollector.New()

			input := &filesystem.ScanInput{FS: scalibrfs.DirFS("."), Path: tt.path, Info: info, Reader: r}

			log.SetLogger(&log.DefaultLogger{Verbose: true})

			cfg := &cpb.PluginConfig{
				PluginSpecific: []*cpb.PluginSpecificConfig{
					{Config: &cpb.PluginSpecificConfig_JavaArchive{
						JavaArchive: &cpb.JavaArchiveConfig{
							MaxOpenedBytes:      tt.maxOpenedBytes,
							ExtractFromFilename: &tt.extractFilename,
							ExtractFromPomXml:   &tt.extractFromPomXML,
							HashJars:            &tt.hashJars,
						},
					}},
				},
			}
			e, err := archive.New(cfg)
			if err != nil {
				t.Fatalf("archive.New: %v", err)
			}
			e.(*archive.Extractor).Stats = collector
			got, err := e.Extract(t.Context(), input)
			if err != nil && errors.Is(tt.wantErr, errAny) {
				err = errAny
			}
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Extract(%s) got error: %v, want error: %v", tt.path, err, tt.wantErr)
			}
			sort := func(a, b *extractor.Package) bool { return a.Name < b.Name }
			if diff := cmp.Diff(inventory.Inventory{Packages: tt.want}, got, cmpopts.SortSlices(sort)); diff != "" {
				t.Fatalf("Extract(%s) (-want +got):\n%s", tt.path, diff)
			}

			gotResultMetric := collector.FileExtractedResult(tt.path)
			if tt.wantResultMetric != "" && tt.wantResultMetric != gotResultMetric {
				t.Fatalf("Extract(%s): recorded result metric %v, want result metric %v", tt.path, gotResultMetric, tt.wantResultMetric)
			}

			gotFileSizeMetric := collector.FileExtractedFileSize(tt.path)
			if gotFileSizeMetric != info.Size() {
				t.Errorf("Extract(%s) recorded file size %v, want file size %v", tt.path, gotFileSizeMetric, info.Size())
			}
		})
	}
}

type noReaderAt struct {
	r io.Reader
}

func (r noReaderAt) Read(p []byte) (n int, err error) {
	return r.r.Read(p)
}

// mustJar creates a temporary jar file that contains the file from path and returns it opened.
func mustJar(t *testing.T, path string) *os.File {
	t.Helper()

	dir := filepath.Dir(path)
	dirEntry, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("os.ReadDir(%s) unexpected error: %v", path, err)
	}
	fmt.Printf("%+v", dirEntry)
	dir = filepath.Dir(path)
	dirEntry, err = os.ReadDir(dir)
	if err != nil {
		t.Fatalf("os.ReadDir(%s) unexpected error: %v", path, err)
	}
	fmt.Printf("%+v", dirEntry)

	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("os.Open(%s) unexpected error: %v", path, err)
	}
	defer f.Close()

	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("os.ReadFile(%s) unexpected error: %v", path, err)
	}

	return mustJarFromBytes(t, filepath.Base(path), content)
}

func mustJarFromBytes(t *testing.T, name string, content []byte) *os.File {
	t.Helper()

	jarFile, err := os.CreateTemp(t.TempDir(), "temp-*.jar")
	if err != nil {
		t.Fatalf("os.CreateTemp(\"temp-*.jar\") unexpected error: %v", err)
	}
	//nolint:errcheck
	defer jarFile.Sync()

	zipWriter := zip.NewWriter(jarFile)

	fileWriter, err := zipWriter.Create(name)
	if err != nil {
		t.Fatalf("zipWriter.Create(%s) unexpected error: %v", name, err)
	}
	_, err = fileWriter.Write(content)
	if err != nil {
		t.Fatalf("fileWriter.Write(%s) unexpected error: %v", name, err)
	}

	err = zipWriter.Close()
	if err != nil {
		t.Fatalf("zipWriter.Close() unexpected error: %v", err)
	}

	return jarFile
}
