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

package osvutil_test

import (
	"testing"

	"github.com/google/osv-scalibr/enricher/vulnmatch/osvutil"
	"github.com/google/osv-scalibr/extractor"
	archivemetadata "github.com/google/osv-scalibr/extractor/filesystem/language/java/archive/metadata"
	javascriptmeta "github.com/google/osv-scalibr/extractor/filesystem/language/javascript/metadata"
	apkmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	dpkgmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	rpmmetadata "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	cdxmeta "github.com/google/osv-scalibr/extractor/filesystem/sbom/cdx/metadata"
	"github.com/google/osv-scalibr/inventory/osvecosystem"
	"github.com/google/osv-scalibr/purl"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

func TestParsePackage(t *testing.T) {
	tests := []struct {
		name string
		pkg  *extractor.Package
		want osvutil.NormalizedPackage
	}{
		{
			name: "Standard PyPI Ecosystem",
			pkg: &extractor.Package{
				PURLType: purl.TypePyPi,
				Name:     "django",
				Version:  "1.20",
			},
			want: osvutil.NormalizedPackage{
				Name:      "django",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemPyPI),
				Version:   "1.20",
			},
		},
		{
			name: "Fallback to GIT if empty and SourceCode Repo set",
			pkg: &extractor.Package{
				Name:       "my-pkg",
				Version:    "1.0",
				SourceCode: &extractor.SourceCodeIdentifier{Repo: "https://github.com/foo/bar", Commit: "abcdef"},
			},
			want: osvutil.NormalizedPackage{
				Name:      "https://github.com/foo/bar",
				Ecosystem: osvecosystem.MustParse("GIT"),
				Version:   "1.0",
				Commit:    "abcdef",
			},
		},
		{
			name: "PyPI Name Normalization",
			pkg: &extractor.Package{
				PURLType: purl.TypePyPi,
				Name:     "Django_Dev.pkg",
				Version:  "1.20",
			},
			want: osvutil.NormalizedPackage{
				Name:      "django-dev-pkg",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemPyPI),
				Version:   "1.20",
			},
		},
		{
			name: "Go stdlib patch (2-component version)",
			pkg: &extractor.Package{
				PURLType: purl.TypeGolang,
				Name:     "go",
				Version:  "1.20",
			},
			want: osvutil.NormalizedPackage{
				Name:      "stdlib",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemGo),
				Version:   "1.20.99",
			},
		},
		{
			name: "Go stdlib patch (3-component version)",
			pkg: &extractor.Package{
				PURLType: purl.TypeGolang,
				Name:     "go",
				Version:  "1.20.1",
			},
			want: osvutil.NormalizedPackage{
				Name:      "stdlib",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemGo),
				Version:   "1.20.1",
			},
		},
		{
			name: "Go module with uppercase path",
			pkg: &extractor.Package{
				PURLType: purl.TypeGolang,
				Name:     "github.com/Azure/azure-sdk-for-go/sdk/azidentity",
				Version:  "1.2.0",
			},
			want: osvutil.NormalizedPackage{
				Name:      "github.com/Azure/azure-sdk-for-go/sdk/azidentity",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemGo),
				Version:   "1.2.0",
			},
		},
		{
			name: "Maven archive group:artifact",
			pkg: &extractor.Package{
				PURLType: purl.TypeMaven,
				Name:     "some-name",
				Version:  "1.0",
				Metadata: &archivemetadata.Metadata{
					GroupID:    "com.google",
					ArtifactID: "guava",
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "com.google:guava",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemMaven),
				Version:   "1.0",
			},
		},
		{
			name: "Debian source name fallback",
			pkg: &extractor.Package{
				PURLType: purl.TypeDebian,
				Name:     "binary-name",
				Version:  "1.0",
				Metadata: &dpkgmetadata.Metadata{
					SourceName: "source-name",
					OSID:       "debian",
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "source-name",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemDebian),
				Version:   "1.0",
			},
		},
		{
			name: "debian_source_version_used_with_source_name",
			pkg: &extractor.Package{
				PURLType: purl.TypeDebian,
				Name:     "libfoo1",
				Version:  "1.2-3+b1",
				Metadata: &dpkgmetadata.Metadata{
					SourceName:    "foo",
					SourceVersion: "1.2-3",
					OSID:          "debian",
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "foo",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemDebian),
				Version:   "1.2-3",
			},
		},
		{
			name: "ubuntu_source_version_without_binary_epoch",
			pkg: &extractor.Package{
				PURLType: purl.TypeDebian,
				Name:     "bsdutils",
				Version:  "1:2.39.3-9ubuntu6.5",
				Metadata: &dpkgmetadata.Metadata{
					SourceName:    "util-linux",
					SourceVersion: "2.39.3-9ubuntu6.5",
					OSID:          "ubuntu",
					OSVersionID:   "24.04",
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "util-linux",
				Ecosystem: osvecosystem.Parsed{Ecosystem: osvconstants.EcosystemUbuntu, Suffix: "24.04"},
				Version:   "2.39.3-9ubuntu6.5",
			},
		},
		{
			name: "ubuntu_source_version_keeps_source_epoch",
			pkg: &extractor.Package{
				PURLType: purl.TypeDebian,
				Name:     "telnet",
				Version:  "0.17+2.5-3ubuntu4.2",
				Metadata: &dpkgmetadata.Metadata{
					SourceName:    "inetutils",
					SourceVersion: "2:2.5-3ubuntu4.2",
					OSID:          "ubuntu",
					OSVersionID:   "24.04",
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "inetutils",
				Ecosystem: osvecosystem.Parsed{Ecosystem: osvconstants.EcosystemUbuntu, Suffix: "24.04"},
				Version:   "2:2.5-3ubuntu4.2",
			},
		},
		{
			name: "ubuntu_no_source_version_keeps_binary_version",
			pkg: &extractor.Package{
				PURLType: purl.TypeDebian,
				Name:     "inetutils-telnet",
				Version:  "2:2.5-3ubuntu4.2",
				Metadata: &dpkgmetadata.Metadata{
					SourceName:  "inetutils",
					OSID:        "ubuntu",
					OSVersionID: "24.04",
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "inetutils",
				Ecosystem: osvecosystem.Parsed{Ecosystem: osvconstants.EcosystemUbuntu, Suffix: "24.04"},
				Version:   "2:2.5-3ubuntu4.2",
			},
		},
		{
			name: "debian_source_version_ignored_without_source_name",
			pkg: &extractor.Package{
				PURLType: purl.TypeDebian,
				Name:     "binary-name",
				Version:  "1.0",
				Metadata: &dpkgmetadata.Metadata{
					SourceVersion: "2.0",
					OSID:          "debian",
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "binary-name",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemDebian),
				Version:   "1.0",
			},
		},
		{
			name: "Apk origin name fallback",
			pkg: &extractor.Package{
				PURLType: purl.TypeApk,
				Name:     "binary-name",
				Version:  "1.0",
				Metadata: &apkmetadata.Metadata{
					OriginName: "origin-name",
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "origin-name",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemAlpine),
				Version:   "1.0",
			},
		},
		{
			name: "Go major version suffix patch",
			pkg: &extractor.Package{
				PURLType: purl.TypeGolang,
				Name:     "github.com/go-jose/go-jose",
				Version:  "4.1.3",
			},
			want: osvutil.NormalizedPackage{
				Name:      "github.com/go-jose/go-jose/v4",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemGo),
				Version:   "4.1.3",
			},
		},
		{
			name: "Homebrew repo fallback (always lowercase)",
			pkg: &extractor.Package{
				PURLType:   purl.TypeBrew,
				Name:       "homebrew-pkg",
				Version:    "1.0",
				SourceCode: &extractor.SourceCodeIdentifier{Repo: "Foo/Bar"},
			},
			want: osvutil.NormalizedPackage{
				Name:      "foo/bar",
				Ecosystem: osvecosystem.MustParse("GIT"),
				Version:   "1.0",
			},
		},
		{
			name: "GIT repo (normalize only github/gitlab)",
			pkg: &extractor.Package{
				PURLType:   "git",
				Name:       "git-pkg",
				Version:    "1.0",
				SourceCode: &extractor.SourceCodeIdentifier{Repo: "github.com/Foo/Bar"},
			},
			want: osvutil.NormalizedPackage{
				Name:      "github.com/foo/bar",
				Ecosystem: osvecosystem.MustParse("GIT"),
				Version:   "1.0",
			},
		},
		{
			name: "GIT repo (do not normalize other hosts)",
			pkg: &extractor.Package{
				PURLType:   "git",
				Name:       "git-pkg",
				Version:    "1.0",
				SourceCode: &extractor.SourceCodeIdentifier{Repo: "example.com/Foo/Bar"},
			},
			want: osvutil.NormalizedPackage{
				Name:      "example.com/Foo/Bar",
				Ecosystem: osvecosystem.MustParse("GIT"),
				Version:   "1.0",
			},
		},
		{
			name: "GIT ecosystem without repo",
			pkg: &extractor.Package{
				PURLType:   "git",
				Name:       "openssl@3.5",
				SourceCode: &extractor.SourceCodeIdentifier{Repo: ""},
			},
			want: osvutil.NormalizedPackage{
				Name:      "openssl@3.5",
				Ecosystem: osvecosystem.MustParse("GIT"),
			},
		},
		{
			name: "RPM with epoch (Red Hat)",
			pkg: &extractor.Package{
				PURLType: purl.TypeRPM,
				Name:     "bash",
				Version:  "5.1-6",
				Metadata: &rpmmetadata.Metadata{
					OSID:      "rhel",
					OSCPEName: "cpe:/o:redhat:enterprise_linux:9::baseos",
					Epoch:     1,
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "bash",
				Ecosystem: osvecosystem.Parsed{Ecosystem: "Red Hat", Suffix: "enterprise_linux:9::baseos"},
				Version:   "1:5.1-6",
			},
		},
		{
			name: "RPM with epoch (AlmaLinux)",
			pkg: &extractor.Package{
				PURLType: purl.TypeRPM,
				Name:     "openssl",
				Version:  "3.2.2-7.el9_6",
				Metadata: &rpmmetadata.Metadata{
					OSID:        "almalinux",
					OSVersionID: "9.6",
					Epoch:       1,
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "openssl",
				Ecosystem: osvecosystem.Parsed{Ecosystem: "AlmaLinux", Suffix: "9"},
				Version:   "1:3.2.2-7.el9_6",
			},
		},
		{
			name: "RPM with epoch (Rocky Linux)",
			pkg: &extractor.Package{
				PURLType: purl.TypeRPM,
				Name:     "openssl",
				Version:  "1.1.1k-4.el8",
				Metadata: &rpmmetadata.Metadata{
					OSID:  "rocky",
					Epoch: 1,
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "openssl",
				Ecosystem: osvecosystem.Parsed{Ecosystem: "Rocky Linux"},
				Version:   "1:1.1.1k-4.el8",
			},
		},
		{
			name: "RPM without epoch (Red Hat)",
			pkg: &extractor.Package{
				PURLType: purl.TypeRPM,
				Name:     "bash",
				Version:  "5.1-6",
				Metadata: &rpmmetadata.Metadata{
					OSID:      "rhel",
					OSCPEName: "cpe:/o:redhat:enterprise_linux:9::baseos",
					Epoch:     0,
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "bash",
				Ecosystem: osvecosystem.Parsed{Ecosystem: "Red Hat", Suffix: "enterprise_linux:9::baseos"},
				Version:   "5.1-6",
			},
		},
		{
			name: "RPM with epoch (openEuler - non-epoch ecosystem)",
			pkg: &extractor.Package{
				PURLType: purl.TypeRPM,
				Name:     "bash",
				Version:  "5.1-6",
				Metadata: &rpmmetadata.Metadata{
					OSID:  "openEuler",
					Epoch: 1,
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "bash",
				Ecosystem: osvecosystem.Parsed{Ecosystem: "openEuler", Suffix: ""},
				Version:   "5.1-6",
			},
		},
		{
			name: "npm scoped package PURL namespace",
			pkg: &extractor.Package{
				PURLType: purl.TypeNPM,
				Name:     "client-lambda",
				Version:  "3.1037.0",
				Metadata: &cdxmeta.Metadata{
					PURL: purlFromString(t, "pkg:npm/%40aws-sdk/client-lambda@3.1037.0"),
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "@aws-sdk/client-lambda",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemNPM),
				Version:   "3.1037.0",
			},
		},
		{
			name: "Maven group:artifact PURL namespace",
			pkg: &extractor.Package{
				PURLType: purl.TypeMaven,
				Name:     "commons-lang3",
				Version:  "3.12.0",
				Metadata: &cdxmeta.Metadata{
					PURL: purlFromString(t, "pkg:maven/org.apache.commons/commons-lang3@3.12.0"),
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "org.apache.commons:commons-lang3",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemMaven),
				Version:   "3.12.0",
			},
		},
		{
			name: "Golang import path PURL namespace",
			pkg: &extractor.Package{
				PURLType: purl.TypeGolang,
				Name:     "gin",
				Version:  "1.9.1",
				Metadata: &cdxmeta.Metadata{
					PURL: purlFromString(t, "pkg:golang/github.com/gin-gonic/gin@v1.9.1"),
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "github.com/gin-gonic/gin",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemGo),
				Version:   "1.9.1",
			},
		},
		{
			name: "Golang package name ending in '/go' with PURL namespace should not be patched to stdlib",
			pkg: &extractor.Package{
				PURLType: purl.TypeGolang,
				Name:     "go",
				Version:  "1.1.12",
				Metadata: &cdxmeta.Metadata{
					PURL: purlFromString(t, "pkg:golang/github.com/json-iterator/go@v1.1.12"),
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "github.com/json-iterator/go",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemGo),
				Version:   "1.1.12",
			},
		},
		{
			name: "Debian distro PURL namespace ignored for name",
			pkg: &extractor.Package{
				PURLType: purl.TypeDebian,
				Name:     "bash",
				Version:  "5.1-2",
				Metadata: &cdxmeta.Metadata{
					PURL: purlFromString(t, "pkg:deb/debian/bash@5.1-2?distro=debian-11"),
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "bash",
				Ecosystem: osvecosystem.Parsed{Ecosystem: osvconstants.EcosystemDebian, Suffix: "11"},
				Version:   "5.1-2",
			},
		},
		{
			name: "Already-namespaced npm package (no duplicate prefix)",
			pkg: &extractor.Package{
				PURLType: purl.TypeNPM,
				Name:     "@aws-sdk/client-lambda",
				Version:  "3.1037.0",
				Metadata: &cdxmeta.Metadata{
					PURL: purlFromString(t, "pkg:npm/%40aws-sdk/client-lambda@3.1037.0"),
				},
			},
			want: osvutil.NormalizedPackage{
				Name:      "@aws-sdk/client-lambda",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemNPM),
				Version:   "3.1037.0",
			},
		},
		{
			// Syft writes "UNKNOWN" when a CycloneDX component has no version.
			// That placeholder must be unspecified, like an empty version, so it
			// is not queried as an installed release.
			name: "npm_UNKNOWN_version_placeholder_is_unspecified",
			pkg: &extractor.Package{
				PURLType: purl.TypeNPM,
				Name:     "jsonwebtoken",
				Version:  "UNKNOWN",
			},
			want: osvutil.NormalizedPackage{
				Name:      "jsonwebtoken",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemNPM),
				Version:   "",
			},
		},
		{
			name: "npm_empty_version_stays_unspecified",
			pkg: &extractor.Package{
				PURLType: purl.TypeNPM,
				Name:     "jsonwebtoken",
				Version:  "",
			},
			want: osvutil.NormalizedPackage{
				Name:      "jsonwebtoken",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemNPM),
				Version:   "",
			},
		},
		{
			name: "npm_vulnerable_version_unchanged",
			pkg: &extractor.Package{
				PURLType: purl.TypeNPM,
				Name:     "jsonwebtoken",
				Version:  "8.5.1",
			},
			want: osvutil.NormalizedPackage{
				Name:      "jsonwebtoken",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemNPM),
				Version:   "8.5.1",
			},
		},
		{
			name: "npm_fixed_version_unchanged",
			pkg: &extractor.Package{
				PURLType: purl.TypeNPM,
				Name:     "jsonwebtoken",
				Version:  "9.0.2",
			},
			want: osvutil.NormalizedPackage{
				Name:      "jsonwebtoken",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemNPM),
				Version:   "9.0.2",
			},
		},
		{
			// Arbitrary non-versions are out of scope; only the placeholder is
			// rewritten. "not-a-version" must still be passed through.
			name: "npm_non_version_string_is_not_rewritten",
			pkg: &extractor.Package{
				PURLType: purl.TypeNPM,
				Name:     "jsonwebtoken",
				Version:  "not-a-version",
			},
			want: osvutil.NormalizedPackage{
				Name:      "jsonwebtoken",
				Ecosystem: osvecosystem.FromEcosystem(osvconstants.EcosystemNPM),
				Version:   "not-a-version",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if tc.name == "Go major version suffix patch" {
				purlVal, _ := purl.FromString("pkg:golang/github.com/go-jose/go-jose@v4.1.3#v4")
				tc.pkg.Metadata = &cdxmeta.Metadata{
					PURL: &purlVal,
				}
			}

			got := osvutil.ParsePackage(tc.pkg)
			if got.Name != tc.want.Name {
				t.Errorf("ParsePackage().Name = %q, want %q", got.Name, tc.want.Name)
			}
			if got.Ecosystem != tc.want.Ecosystem {
				t.Errorf("ParsePackage().Ecosystem = %v, want %v", got.Ecosystem, tc.want.Ecosystem)
			}
			if got.Version != tc.want.Version {
				t.Errorf("ParsePackage().Version = %q, want %q", got.Version, tc.want.Version)
			}
			if got.Commit != tc.want.Commit {
				t.Errorf("ParsePackage().Commit = %q, want %q", got.Commit, tc.want.Commit)
			}
		})
	}
}

func purlFromString(t *testing.T, s string) *purl.PackageURL {
	t.Helper()
	p, err := purl.FromString(s)
	if err != nil {
		t.Fatalf("purl.FromString(%q) failed: %v", s, err)
	}
	return &p
}

func TestIsLocal(t *testing.T) {
	tests := []struct {
		name string
		pkg  *extractor.Package
		want bool
	}{
		{
			name: "metadata source local",
			pkg: &extractor.Package{
				Name:    "my-workspace",
				Version: "1.0.0",
				Metadata: &javascriptmeta.JavascriptPackageMetadata{
					Source: javascriptmeta.Local,
				},
			},
			want: true,
		},
		{
			name: "metadata source public registry",
			pkg: &extractor.Package{
				Name:    "lodash",
				Version: "4.17.21",
				Metadata: &javascriptmeta.JavascriptPackageMetadata{
					Source: javascriptmeta.PublicRegistry,
				},
			},
			want: false,
		},
		{
			name: "metadata source unknown",
			pkg: &extractor.Package{
				Name:    "foo",
				Version: "1.0.0",
				Metadata: &javascriptmeta.JavascriptPackageMetadata{
					Source: javascriptmeta.Unknown,
				},
			},
			want: false,
		},
		{
			name: "metadata source other",
			pkg: &extractor.Package{
				Name:    "git-pkg",
				Version: "1.0.0",
				Metadata: &javascriptmeta.JavascriptPackageMetadata{
					Source: javascriptmeta.Other,
				},
			},
			want: false,
		},
		{
			name: "nil metadata",
			pkg: &extractor.Package{
				Name:     "other-pkg",
				Version:  "1.0.0",
				PURLType: purl.TypeNPM,
			},
			want: false,
		},
		{
			name: "nil package",
			pkg:  nil,
			want: false,
		},
		{
			name: "typed nil pointer metadata",
			pkg: &extractor.Package{
				Name:     "nil-ptr-pkg",
				Version:  "1.0.0",
				Metadata: (*javascriptmeta.JavascriptPackageMetadata)(nil),
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := osvutil.IsLocal(tc.pkg)
			if got != tc.want {
				t.Errorf("IsLocal(%+v) = %v, want %v", tc.pkg, got, tc.want)
			}
		})
	}
}
