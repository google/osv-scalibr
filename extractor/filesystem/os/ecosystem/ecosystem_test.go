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

package ecosystem_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	apkmeta "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	cosmeta "github.com/google/osv-scalibr/extractor/filesystem/os/cos/metadata"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/os/ecosystem"
	flatpakmeta "github.com/google/osv-scalibr/extractor/filesystem/os/flatpak/metadata"
	freebsdmeta "github.com/google/osv-scalibr/extractor/filesystem/os/freebsd/metadata"
	nixmeta "github.com/google/osv-scalibr/extractor/filesystem/os/nix/metadata"
	pacmanmeta "github.com/google/osv-scalibr/extractor/filesystem/os/pacman/metadata"
	portagemeta "github.com/google/osv-scalibr/extractor/filesystem/os/portage/metadata"
	ospurl "github.com/google/osv-scalibr/extractor/filesystem/os/purl"
	rpmmeta "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	snapmeta "github.com/google/osv-scalibr/extractor/filesystem/os/snap/metadata"
	cdxmeta "github.com/google/osv-scalibr/extractor/filesystem/sbom/cdx/metadata"
	spdxmeta "github.com/google/osv-scalibr/extractor/filesystem/sbom/spdx/metadata"
	"github.com/google/osv-scalibr/purl"
)

func TestMakeEcosystemAPK(t *testing.T) {
	tests := []struct {
		desc     string
		metadata *apkmeta.Metadata
		want     string
	}{
		{
			desc: "OS_version_trimmed",
			metadata: &apkmeta.Metadata{
				OSVersionID: "4.5.6",
			},
			want: "Alpine:v4.5",
		},
		{
			desc: "short_OS_version_not_trimmed",
			metadata: &apkmeta.Metadata{
				OSVersionID: "4",
			},
			want: "Alpine:v4",
		},
		{
			desc:     "no OS version",
			metadata: &apkmeta.Metadata{},
			want:     "Alpine",
		},
		{
			desc: "BellSoft 1st case",
			metadata: &apkmeta.Metadata{
				OSID:        "alpaquita",
				OSVersionID: "23",
			},
			want: "Alpaquita:23",
		},
		{
			desc: "BellSoft 2nd case",
			metadata: &apkmeta.Metadata{
				OSID:        "alpaquita",
				OSVersionID: "stream",
			},
			want: "Alpaquita:stream",
		},
		{
			desc: "BellSoft 3rd case",
			metadata: &apkmeta.Metadata{
				OSID:        "bellsoft-hardened-containers",
				OSVersionID: "23",
			},
			want: "BellSoft Hardened Containers:23",
		},
		{
			desc: "BellSoft 4th case",
			metadata: &apkmeta.Metadata{
				OSID:        "bellsoft-hardened-containers",
				OSVersionID: "stream",
			},
			want: "BellSoft Hardened Containers:stream",
		},
		{
			desc: "Wolfi",
			metadata: &apkmeta.Metadata{
				OSID: "wolfi",
			},
			want: "Wolfi",
		},
		{
			desc: "Chainguard",
			metadata: &apkmeta.Metadata{
				OSID: "chainguard",
			},
			want: "Chainguard",
		},
		{
			desc: "MinimOS",
			metadata: &apkmeta.Metadata{
				OSID: "minimos",
			},
			want: "MinimOS",
		},
		{
			desc: "MinimOS_version_not_used_as_suffix",
			metadata: &apkmeta.Metadata{
				OSID:        "minimos",
				OSVersionID: "20241031",
			},
			want: "MinimOS",
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ecosystem.MakeEcosystem(tt.metadata)
			if diff := cmp.Diff(tt.want, got.String()); diff != "" {
				t.Errorf("ecosystem.MakeEcosystem(%v) (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakeEcosystemFreeBSD(t *testing.T) {
	tests := []struct {
		desc     string
		metadata *freebsdmeta.Metadata
		want     string
	}{
		{
			desc: "with_version",
			metadata: &freebsdmeta.Metadata{
				OSVersionID: "14.0",
			},
			want: "FreeBSD:14.0",
		},
		{
			desc:     "without_version",
			metadata: &freebsdmeta.Metadata{},
			want:     "FreeBSD",
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ecosystem.MakeEcosystem(tt.metadata)
			if diff := cmp.Diff(tt.want, got.String()); diff != "" {
				t.Errorf("ecosystem.MakeEcosystem(%v) (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakeEcosystemDebian(t *testing.T) {
	tests := []struct {
		desc     string
		metadata *dpkgmeta.Metadata
		want     string
	}{
		{
			desc: "OS_ID_present",
			metadata: &dpkgmeta.Metadata{
				OSID: "debian",
			},
			want: "Debian",
		},
		{
			desc:     "OS ID not present",
			metadata: &dpkgmeta.Metadata{},
			want:     "Linux",
		},
		{
			desc: "OS_version_present",
			metadata: &dpkgmeta.Metadata{
				OSID:        "debian",
				OSVersionID: "12",
			},
			want: "Debian:12",
		},
		{
			desc: "Echo",
			metadata: &dpkgmeta.Metadata{
				OSID: "echo",
			},
			want: "Echo",
		},
		{
			desc: "Echo_version_not_used_as_suffix",
			metadata: &dpkgmeta.Metadata{
				OSID:        "echo",
				OSVersionID: "2.0",
			},
			want: "Echo",
		},
		{
			desc: "OS_ID_present_(OpenWrt),_not_valid_ecosystem,_so_ecosystem_should_be_empty",
			metadata: &dpkgmeta.Metadata{
				OSID: "openwrt",
			},
			want: "",
		},
		{
			desc: "OS_version_present_(OpenWrt),_not_valid_ecosystem,_ecosystem_should_be_empty",
			metadata: &dpkgmeta.Metadata{
				OSID:        "openwrt",
				OSVersionID: "22.03.5",
			},
			want: "",
		},
		{
			desc: "OS_version_present_(Generic_Linux),_not_valid_ecosystem,_ecosystem_should_be_empty",
			metadata: &dpkgmeta.Metadata{
				OSID:        "linux",
				OSVersionID: "5",
			},
			want: "Linux:5",
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ecosystem.MakeEcosystem(tt.metadata)
			if diff := cmp.Diff(tt.want, got.String()); diff != "" {
				t.Errorf("ecosystem.MakeEcosystem(%v) (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestEcosystemPacman(t *testing.T) {
	tests := []struct {
		desc     string
		metadata *pacmanmeta.Metadata
		want     string
	}{
		{
			desc: "OS_ID_present",
			metadata: &pacmanmeta.Metadata{
				OSID: "arch",
			},
			want: "",
		},
		{
			desc:     "OS ID not present",
			metadata: &pacmanmeta.Metadata{},
			want:     "Linux",
		},
		{
			desc: "OS_version_present",
			metadata: &pacmanmeta.Metadata{
				OSID:        "arch",
				OSVersionID: "20241201.0.284684",
			},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ecosystem.MakeEcosystem(tt.metadata)
			if diff := cmp.Diff(tt.want, got.String()); diff != "" {
				t.Errorf("ecosystem.MakeEcosystem(%v) (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestEcosystemPortage(t *testing.T) {
	tests := []struct {
		desc     string
		metadata *portagemeta.Metadata
		want     string
	}{
		{
			desc: "OS_ID_present",
			metadata: &portagemeta.Metadata{
				OSID: "gentoo",
			},
			want: "",
		},
		{
			desc:     "OS ID not present",
			metadata: &portagemeta.Metadata{},
			want:     "Linux",
		},
		{
			desc: "OS_version_present",
			metadata: &portagemeta.Metadata{
				OSID:        "gentoo",
				OSVersionID: "2.17",
			},
			want: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ecosystem.MakeEcosystem(tt.metadata)
			if diff := cmp.Diff(tt.want, got.String()); diff != "" {
				t.Errorf("ecosystem.MakeEcosystem(%v) (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestEcosystemRPM(t *testing.T) {
	tests := []struct {
		desc     string
		metadata *rpmmeta.Metadata
		want     string
	}{
		{
			desc: "RHEL",
			metadata: &rpmmeta.Metadata{
				OSID: "rhel",
			},
			want: "Red Hat",
		},
		{
			desc: "RHEL_with_CPE_name",
			metadata: &rpmmeta.Metadata{
				OSID:      "rhel",
				OSCPEName: "cpe:/o:redhat:enterprise_linux:9::baseos",
			},
			want: "Red Hat:enterprise_linux:9::baseos",
		},
		{
			desc: "rocky_no_version",
			metadata: &rpmmeta.Metadata{
				OSID: "rocky",
			},
			want: "Rocky Linux",
		},
		{
			desc: "rocky_8",
			metadata: &rpmmeta.Metadata{
				OSID:        "rocky",
				OSVersionID: "8",
			},
			want: "Rocky Linux:8",
		},
		{
			// Real VERSION_ID from rockylinux:8 docker image is "8.10" not "8".
			// OSV.dev RLSA advisories use "Rocky Linux:8" (major only).
			desc: "rocky_8_point_release",
			metadata: &rpmmeta.Metadata{
				OSID:        "rocky",
				OSVersionID: "8.10",
			},
			want: "Rocky Linux:8",
		},
		{
			desc: "rocky_9",
			metadata: &rpmmeta.Metadata{
				OSID:        "rocky",
				OSVersionID: "9",
			},
			want: "Rocky Linux:9",
		},
		{
			desc: "rocky_9_point_release",
			metadata: &rpmmeta.Metadata{
				OSID:        "rocky",
				OSVersionID: "9.5",
			},
			want: "Rocky Linux:9",
		},
		{
			// /etc/ciq-release rewrites the rocky-release name. os-release
			// stays ID=rocky; the extractor copies the variant into OSName.
			desc: "rocky_google_optimized_point_release",
			metadata: &rpmmeta.Metadata{
				OSID:        "rocky",
				OSVersionID: "9.4",
				OSName:      "Rocky Linux Google Optimized",
			},
			want: "Rocky Linux Google Optimized:9",
		},
		{
			desc: "rocky_google_optimized_no_version",
			metadata: &rpmmeta.Metadata{
				OSID:   "rocky",
				OSName: "Rocky Linux Google Optimized",
			},
			want: "Rocky Linux Google Optimized",
		},
		{
			desc: "openEuler_base_version_from_pretty_name",
			metadata: &rpmmeta.Metadata{
				OSID:         "openEuler",
				OSPrettyName: "openEuler 24.03",
			},
			want: "openEuler:24.03",
		},
		{
			desc: "openEuler_LTS_qualifier",
			metadata: &rpmmeta.Metadata{
				OSID:         "openEuler",
				OSPrettyName: "openEuler 24.03 (LTS)",
			},
			want: "openEuler:24.03-LTS",
		},
		{
			desc: "openEuler_LTS_service_pack_qualifier",
			metadata: &rpmmeta.Metadata{
				OSID:         "openEuler",
				OSPrettyName: "openEuler 24.03 (LTS-SP1)",
			},
			want: "openEuler:24.03-LTS-SP1",
		},
		{
			desc: "openEuler_fallback_to_version_ID",
			metadata: &rpmmeta.Metadata{
				OSID:        "openEuler",
				OSVersionID: "24.03",
			},
			want: "openEuler:24.03",
		},
		{
			desc: "openEuler_no_version_details",
			metadata: &rpmmeta.Metadata{
				OSID: "openEuler",
			},
			want: "openEuler",
		},
		{
			desc: "AlmaLinux_9",
			metadata: &rpmmeta.Metadata{
				OSID:        "almalinux",
				OSVersionID: "9",
			},
			want: "AlmaLinux:9",
		},
		{
			// Real VERSION_ID from almalinux:9.0 docker image is "9.0" not "9".
			// OSV.dev ALSA advisories use "AlmaLinux:9" (major only).
			desc: "AlmaLinux_9_point_release",
			metadata: &rpmmeta.Metadata{
				OSID:        "almalinux",
				OSVersionID: "9.0",
			},
			want: "AlmaLinux:9",
		},
		{
			desc: "AlmaLinux_9_point_release_late",
			metadata: &rpmmeta.Metadata{
				OSID:        "almalinux",
				OSVersionID: "9.8",
			},
			want: "AlmaLinux:9",
		},
		{
			desc: "AlmaLinux_8",
			metadata: &rpmmeta.Metadata{
				OSID:        "almalinux",
				OSVersionID: "8",
			},
			want: "AlmaLinux:8",
		},
		{
			desc: "AlmaLinux_8_point_release",
			metadata: &rpmmeta.Metadata{
				OSID:        "almalinux",
				OSVersionID: "8.9",
			},
			want: "AlmaLinux:8",
		},
		{
			desc: "AlmaLinux_no_version",
			metadata: &rpmmeta.Metadata{
				OSID: "almalinux",
			},
			want: "AlmaLinux",
		},
		{
			desc: "Mageia_9",
			metadata: &rpmmeta.Metadata{
				OSID:        "mageia",
				OSVersionID: "9",
			},
			want: "Mageia:9",
		},
		{
			desc: "Mageia_8",
			metadata: &rpmmeta.Metadata{
				OSID:        "mageia",
				OSVersionID: "8",
			},
			want: "Mageia:8",
		},
		{
			desc: "Mageia_no_version",
			metadata: &rpmmeta.Metadata{
				OSID: "mageia",
			},
			want: "Mageia",
		},
		{
			desc: "SUSE_with_version",
			metadata: &rpmmeta.Metadata{
				OSID:        "sles",
				OSVersionID: "15.5",
			},
			want: "SUSE:15.5",
		},
		{
			desc: "SUSE_no_version",
			metadata: &rpmmeta.Metadata{
				OSID: "sles",
			},
			want: "SUSE",
		},
		{
			desc: "Azure_Linux_azurelinux_with_version",
			metadata: &rpmmeta.Metadata{
				OSID:        "azurelinux",
				OSVersionID: "3.0",
			},
			want: "Azure Linux:3.0",
		},
		{
			desc: "Azure_Linux_mariner_with_version",
			metadata: &rpmmeta.Metadata{
				OSID:        "mariner",
				OSVersionID: "2.0",
			},
			want: "Azure Linux:2.0",
		},
		{
			desc: "Azure_Linux_no_version",
			metadata: &rpmmeta.Metadata{
				OSID: "azurelinux",
			},
			want: "Azure Linux",
		},
		{
			// OSV.dev openSUSE advisories use suffix "Leap X.Y" (e.g. "openSUSE:Leap 15.5").
			// Confirmed via OSV.dev API: SUSE-SU-2022:1657-1 lists openSUSE:Leap 15.3 and 15.4.
			desc: "openSUSE_Leap_15.5",
			metadata: &rpmmeta.Metadata{
				OSID:        "opensuse-leap",
				OSVersionID: "15.5",
			},
			want: "openSUSE:Leap 15.5",
		},
		{
			desc: "openSUSE_Leap_15.3",
			metadata: &rpmmeta.Metadata{
				OSID:        "opensuse-leap",
				OSVersionID: "15.3",
			},
			want: "openSUSE:Leap 15.3",
		},
		{
			desc: "openSUSE_Leap_15.4",
			metadata: &rpmmeta.Metadata{
				OSID:        "opensuse-leap",
				OSVersionID: "15.4",
			},
			want: "openSUSE:Leap 15.4",
		},
		{
			// When VERSION_ID is missing, return the base ecosystem without suffix.
			desc: "openSUSE_Leap_no_version",
			metadata: &rpmmeta.Metadata{
				OSID: "opensuse-leap",
			},
			want: "openSUSE",
		},
		{
			desc:     "OS ID not present",
			metadata: &rpmmeta.Metadata{},
			want:     "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ecosystem.MakeEcosystem(tt.metadata)
			if diff := cmp.Diff(tt.want, got.String()); diff != "" {
				t.Errorf("ecosystem.MakeEcosystem(%v) (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestEcosystemSnap(t *testing.T) {
	tests := []struct {
		desc     string
		metadata *snapmeta.Metadata
		want     string
	}{
		{
			desc: "OS_ID_present",
			metadata: &snapmeta.Metadata{
				OSID: "ubuntu",
			},
			want: "Ubuntu",
		},
		{
			desc:     "OS ID not present",
			metadata: &snapmeta.Metadata{},
			want:     "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ecosystem.MakeEcosystem(tt.metadata)
			if diff := cmp.Diff(tt.want, got.String()); diff != "" {
				t.Errorf("ecosystem.MakeEcosystem(%v) (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakePackageURLFlatpak(t *testing.T) {
	pkgname := "pkgname"
	pkgid := "pkgid"
	pkgversion := "1.2.3"
	releasedate := "2024-05-02"
	osname := "Debian GNU/Linux"
	osid := "debian"
	osversionid := "12"
	osbuildid := "bookworm"
	developer := "developer"
	tests := []struct {
		desc     string
		metadata *flatpakmeta.Metadata
		want     *purl.PackageURL
	}{
		{
			desc: "Both_VERSION_ID_and_BUILD_ID_is_set",
			metadata: &flatpakmeta.Metadata{
				PackageName:    pkgname,
				PackageID:      pkgid,
				PackageVersion: pkgversion,
				ReleaseDate:    releasedate,
				OSName:         osname,
				OSID:           osid,
				OSVersionID:    osversionid,
				OSBuildID:      osbuildid,
				Developer:      developer,
			},
			want: &purl.PackageURL{
				Type:      purl.TypeFlatpak,
				Name:      pkgname,
				Namespace: "debian",
				Version:   pkgversion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro: "debian-12",
				}),
			},
		},
		{
			desc: "only_BUILD_ID_set",
			metadata: &flatpakmeta.Metadata{
				PackageName:    pkgname,
				PackageID:      pkgid,
				PackageVersion: pkgversion,
				ReleaseDate:    releasedate,
				OSName:         osname,
				OSID:           osid,
				OSBuildID:      osbuildid,
				Developer:      developer,
			},
			want: &purl.PackageURL{
				Type:      purl.TypeFlatpak,
				Name:      pkgname,
				Namespace: "debian",
				Version:   pkgversion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro: "debian-bookworm",
				}),
			},
		},
		{
			desc: "OS_ID_not_set",
			metadata: &flatpakmeta.Metadata{
				PackageName:    pkgname,
				PackageID:      pkgid,
				PackageVersion: pkgversion,
				ReleaseDate:    releasedate,
				OSName:         osname,
				OSVersionID:    osversionid,
				OSBuildID:      osbuildid,
				Developer:      developer,
			},
			want: &purl.PackageURL{
				Type:      purl.TypeFlatpak,
				Name:      pkgname,
				Namespace: "",
				Version:   pkgversion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro: "12",
				}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ospurl.MakePackageURL(pkgname, pkgversion, purl.TypeFlatpak, tt.metadata)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("ospurl.MakePackageURL(%v, %v, %v, %v): unexpected PURL (-want +got):\n%s", pkgname, pkgversion, purl.TypeFlatpak, tt.metadata, diff)
			}
		})
	}
}

func TestMakePackageURLAPK(t *testing.T) {
	tests := []struct {
		desc     string
		metadata *apkmeta.Metadata
		want     *purl.PackageURL
	}{
		{
			desc: "all_fields_present",
			metadata: &apkmeta.Metadata{
				PackageName: "Name",
				OriginName:  "originName",
				OSID:        "id",
				OSVersionID: "4.5.6",
			},
			want: &purl.PackageURL{
				Type:       purl.TypeApk,
				Name:       "name",
				Namespace:  "id",
				Version:    "1.2.3",
				Qualifiers: purl.QualifiersFromMap(map[string]string{purl.Distro: "4.5.6", purl.Origin: "originName"}),
			},
		},
		{
			desc: "OS_ID_missing",
			metadata: &apkmeta.Metadata{
				PackageName: "Name",
				OriginName:  "originName",
				OSVersionID: "4.5.6",
			},
			want: &purl.PackageURL{
				Type:       purl.TypeApk,
				Name:       "name",
				Namespace:  "alpine",
				Version:    "1.2.3",
				Qualifiers: purl.QualifiersFromMap(map[string]string{purl.Distro: "4.5.6", purl.Origin: "originName"}),
			},
		},
		{
			desc: "OS_version_ID_missing",
			metadata: &apkmeta.Metadata{
				PackageName: "Name",
				OriginName:  "originName",
				OSID:        "id",
			},
			want: &purl.PackageURL{
				Type:       purl.TypeApk,
				Name:       "name",
				Namespace:  "id",
				Version:    "1.2.3",
				Qualifiers: purl.QualifiersFromMap(map[string]string{purl.Origin: "originName"}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ospurl.MakePackageURL("name", "1.2.3", purl.TypeApk, tt.metadata)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("ospurl.MakePackageURL(%v): unexpected PURL (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakePackageURLCOS(t *testing.T) {
	tests := []struct {
		desc     string
		metadata *cosmeta.Metadata
		want     *purl.PackageURL
	}{
		{
			desc: "both_versions_present",
			metadata: &cosmeta.Metadata{
				OSVersionID: "101",
				OSVersion:   "97",
			},
			want: &purl.PackageURL{
				Type:       purl.TypeCOS,
				Name:       "name",
				Version:    "1.2.3",
				Qualifiers: purl.QualifiersFromMap(map[string]string{purl.Distro: "cos-101"}),
			},
		},
		{
			desc: "only_VERSION_set",
			metadata: &cosmeta.Metadata{
				OSVersion: "97",
			},
			want: &purl.PackageURL{
				Type:       purl.TypeCOS,
				Name:       "name",
				Version:    "1.2.3",
				Qualifiers: purl.QualifiersFromMap(map[string]string{purl.Distro: "cos-97"}),
			},
		},
		{
			desc: "only_VERSION_ID_set",
			metadata: &cosmeta.Metadata{
				OSVersionID: "101",
			},
			want: &purl.PackageURL{
				Type:       purl.TypeCOS,
				Name:       "name",
				Version:    "1.2.3",
				Qualifiers: purl.QualifiersFromMap(map[string]string{purl.Distro: "cos-101"}),
			},
		},
		{
			desc:     "no versions set",
			metadata: &cosmeta.Metadata{},
			want: &purl.PackageURL{
				Type:       purl.TypeCOS,
				Name:       "name",
				Version:    "1.2.3",
				Qualifiers: purl.Qualifiers{},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ospurl.MakePackageURL("name", "1.2.3", purl.TypeCOS, tt.metadata)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("ospurl.MakePackageURL(%v): unexpected PURL (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakePackageURLRPM(t *testing.T) {
	pkgname := "pkgname"
	source := "source.rpm"
	version := "1.2.3"
	epoch := 1
	tests := []struct {
		desc     string
		metadata *rpmmeta.Metadata
		want     *purl.PackageURL
	}{
		{
			desc: "version_ID_and_build_ID_present",
			metadata: &rpmmeta.Metadata{
				PackageName: pkgname,
				SourceRPM:   source,
				Epoch:       epoch,
				OSID:        "fedora",
				OSVersionID: "32",
				OSBuildID:   "asdf",
			},
			want: &purl.PackageURL{
				Type:      purl.TypeRPM,
				Name:      pkgname,
				Namespace: "fedora",
				Version:   version,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Epoch:     "1",
					purl.Distro:    "fedora-32",
					purl.SourceRPM: source,
				}),
			},
		},
		{
			desc: "only_build_ID_present",
			metadata: &rpmmeta.Metadata{
				PackageName: pkgname,
				SourceRPM:   source,
				Epoch:       epoch,
				OSID:        "fedora",
				OSBuildID:   "asdf",
			},
			want: &purl.PackageURL{
				Type:      purl.TypeRPM,
				Name:      pkgname,
				Namespace: "fedora",
				Version:   version,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Epoch:     "1",
					purl.Distro:    "fedora-asdf",
					purl.SourceRPM: source,
				}),
			},
		},
		{
			desc: "ID_missing",
			metadata: &rpmmeta.Metadata{
				PackageName: pkgname,
				SourceRPM:   source,
				Epoch:       epoch,
				OSVersionID: "32",
				OSBuildID:   "asdf",
			},
			want: &purl.PackageURL{
				Type:      purl.TypeRPM,
				Name:      pkgname,
				Namespace: "",
				Version:   version,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Epoch:     "1",
					purl.Distro:    "32",
					purl.SourceRPM: source,
				}),
			},
		},
		{
			desc: "SUSE_sles",
			metadata: &rpmmeta.Metadata{
				PackageName: pkgname,
				SourceRPM:   source,
				Epoch:       epoch,
				OSID:        "sles",
				OSVersionID: "15.5",
			},
			want: &purl.PackageURL{
				Type:      purl.TypeRPM,
				Name:      pkgname,
				Namespace: "suse",
				Version:   version,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Epoch:     "1",
					purl.Distro:    "sles-15.5",
					purl.SourceRPM: source,
				}),
			},
		},
		{
			desc: "Azure_Linux_azurelinux",
			metadata: &rpmmeta.Metadata{
				PackageName: pkgname,
				SourceRPM:   source,
				Epoch:       epoch,
				OSID:        "azurelinux",
				OSVersionID: "3.0",
			},
			want: &purl.PackageURL{
				Type:      purl.TypeRPM,
				Name:      pkgname,
				Namespace: "azurelinux",
				Version:   version,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Epoch:     "1",
					purl.Distro:    "azurelinux-3.0",
					purl.SourceRPM: source,
				}),
			},
		},
		{
			desc: "Azure_Linux_mariner",
			metadata: &rpmmeta.Metadata{
				PackageName: pkgname,
				SourceRPM:   source,
				Epoch:       epoch,
				OSID:        "mariner",
				OSVersionID: "2.0",
			},
			want: &purl.PackageURL{
				Type:      purl.TypeRPM,
				Name:      pkgname,
				Namespace: "azurelinux",
				Version:   version,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Epoch:     "1",
					purl.Distro:    "mariner-2.0",
					purl.SourceRPM: source,
				}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ospurl.MakePackageURL(pkgname, version, purl.TypeRPM, tt.metadata)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("ospurl.MakePackageURL(%v): unexpected PURL (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakePackageURLSnap(t *testing.T) {
	snapName := "testSnap"
	snapVersion := "1.2.3"
	snapGrade := "stable"
	snapType := "os"
	architectures := []string{"amd64", "arm64"}
	osID := "debian"
	osVersionCodename := "bookworm"
	osVersionID := "12"

	tests := []struct {
		desc     string
		metadata *snapmeta.Metadata
		want     *purl.PackageURL
	}{
		{
			desc: "Both_VERSION_CODENAME_and_VERSION_ID_are_set",
			metadata: &snapmeta.Metadata{
				Name:              snapName,
				Version:           snapVersion,
				Grade:             snapGrade,
				Type:              snapType,
				Architectures:     architectures,
				OSID:              osID,
				OSVersionCodename: osVersionCodename,
				OSVersionID:       osVersionID,
			},
			want: &purl.PackageURL{
				Type:      purl.TypeSnap,
				Name:      snapName,
				Namespace: osID,
				Version:   snapVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro: osVersionCodename,
				}),
			},
		},
		{
			desc: "Only_VERSION_ID_is_set",
			metadata: &snapmeta.Metadata{
				Name:          snapName,
				Version:       snapVersion,
				Grade:         snapGrade,
				Type:          snapType,
				Architectures: architectures,
				OSID:          osID,
				OSVersionID:   osVersionID,
			},
			want: &purl.PackageURL{
				Type:      purl.TypeSnap,
				Name:      snapName,
				Namespace: osID,
				Version:   snapVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro: osVersionID,
				}),
			},
		},
		{
			desc: "OSID,_VERSION_CODENAME_and_VERSION_ID_all_are_not_set",
			metadata: &snapmeta.Metadata{
				Name:          snapName,
				Version:       snapVersion,
				Grade:         snapGrade,
				Type:          snapType,
				Architectures: architectures,
			},
			want: &purl.PackageURL{
				Type:       purl.TypeSnap,
				Name:       snapName,
				Namespace:  "",
				Version:    snapVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ospurl.MakePackageURL(snapName, snapVersion, purl.TypeSnap, tt.metadata)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("ospurl.MakePackageURL(%v): unexpected PURL (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakePackageURLPacman(t *testing.T) {
	pkgName := "pkgName"
	pkgVersion := "pkgVersion"
	PackageDependencies := "pkgDependencies1, pkgDependencies2"

	tests := []struct {
		desc     string
		metadata *pacmanmeta.Metadata
		want     *purl.PackageURL
	}{
		{
			desc: "all_fields_present",
			metadata: &pacmanmeta.Metadata{
				PackageName:         pkgName,
				PackageVersion:      pkgVersion,
				OSID:                "arch",
				OSVersionID:         "20241201.0.284684",
				PackageDependencies: PackageDependencies,
			},
			want: &purl.PackageURL{
				Type:      purl.TypePacman,
				Name:      pkgName,
				Namespace: "arch",
				Version:   pkgVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro:              "20241201.0.284684",
					purl.PackageDependencies: PackageDependencies,
				}),
			},
		},
		{
			desc: "only_VERSION_ID_set",
			metadata: &pacmanmeta.Metadata{
				PackageName:         pkgName,
				PackageVersion:      pkgVersion,
				OSID:                "arch",
				OSVersionID:         "20241201.0.284684",
				PackageDependencies: PackageDependencies,
			},
			want: &purl.PackageURL{
				Type:      purl.TypePacman,
				Name:      pkgName,
				Namespace: "arch",
				Version:   pkgVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro:              "20241201.0.284684",
					purl.PackageDependencies: PackageDependencies,
				}),
			},
		},
		{
			desc: "OS_ID_not_set,_fallback_to_Linux",
			metadata: &pacmanmeta.Metadata{
				PackageName:         pkgName,
				PackageVersion:      pkgVersion,
				OSVersionID:         "20241201.0.284684",
				PackageDependencies: PackageDependencies,
			},
			want: &purl.PackageURL{
				Type:      purl.TypePacman,
				Name:      pkgName,
				Namespace: "linux",
				Version:   pkgVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro:              "20241201.0.284684",
					purl.PackageDependencies: PackageDependencies,
				}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ospurl.MakePackageURL(pkgName, pkgVersion, purl.TypePacman, tt.metadata)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("ospurl.MakePackageURL(%v): unexpected PURL (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakePackageURLPortage(t *testing.T) {
	pkgName := "pkgName"
	pkgVersion := "pkgVersion"

	tests := []struct {
		desc     string
		metadata *portagemeta.Metadata
		want     *purl.PackageURL
	}{
		{
			desc: "all_fields_present",
			metadata: &portagemeta.Metadata{
				PackageName:    pkgName,
				PackageVersion: pkgVersion,
				OSID:           "Gentoo",
				OSVersionID:    "20241201.0.284684",
			},
			want: &purl.PackageURL{
				Type:      purl.TypePortage,
				Name:      pkgName,
				Namespace: "Gentoo",
				Version:   pkgVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro: "20241201.0.284684",
				}),
			},
		},
		{
			desc: "only_VERSION_ID_set",
			metadata: &portagemeta.Metadata{
				PackageName:    pkgName,
				PackageVersion: pkgVersion,
				OSID:           "linux",
				OSVersionID:    "2.17",
			},
			want: &purl.PackageURL{
				Type:      purl.TypePortage,
				Name:      pkgName,
				Namespace: "linux",
				Version:   pkgVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro: "2.17",
				}),
			},
		},
		{
			desc: "ID_not_set,_fallback_to_linux",
			metadata: &portagemeta.Metadata{
				PackageName:    pkgName,
				PackageVersion: pkgVersion,
				OSVersionID:    "jammy",
			},
			want: &purl.PackageURL{
				Type:      purl.TypePortage,
				Name:      pkgName,
				Namespace: "linux",
				Version:   pkgVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					purl.Distro: "jammy",
				}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ospurl.MakePackageURL(pkgName, pkgVersion, purl.TypePortage, tt.metadata)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("ospurl.MakePackageURL(%v): unexpected PURL (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakePackageURLNix(t *testing.T) {
	pkgName := "pkgName"
	pkgVersion := "pkgVersion"
	pkgHash := "pkgHash"
	pkgOutput := "pkgOutput"

	tests := []struct {
		desc     string
		metadata *nixmeta.Metadata
		want     *purl.PackageURL
	}{
		{
			desc: "all_fields_present",
			metadata: &nixmeta.Metadata{
				PackageName:       pkgName,
				PackageVersion:    pkgVersion,
				PackageHash:       pkgHash,
				PackageOutput:     pkgOutput,
				OSID:              "nixos",
				OSVersionCodename: "vicuna",
				OSVersionID:       "24.11",
			},
			want: &purl.PackageURL{
				Type:    purl.TypeNix,
				Name:    pkgName,
				Version: pkgVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					"distro": "vicuna",
				}),
			},
		},
		{
			desc: "only_VERSION_ID_set",
			metadata: &nixmeta.Metadata{
				PackageName:    pkgName,
				PackageVersion: pkgVersion,
				PackageHash:    pkgHash,
				PackageOutput:  pkgOutput,
				OSID:           "nixos",
				OSVersionID:    "24.11",
			},
			want: &purl.PackageURL{
				Type:    purl.TypeNix,
				Name:    pkgName,
				Version: pkgVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					"distro": "24.11",
				}),
			},
		},
		{
			desc: "OS_ID_not_set,_fallback_to_Nixos",
			metadata: &nixmeta.Metadata{
				PackageName:       pkgName,
				PackageVersion:    pkgVersion,
				PackageHash:       pkgHash,
				PackageOutput:     pkgOutput,
				OSVersionCodename: "vicuna",
				OSVersionID:       "24.11",
			},
			want: &purl.PackageURL{
				Type:    purl.TypeNix,
				Name:    pkgName,
				Version: pkgVersion,
				Qualifiers: purl.QualifiersFromMap(map[string]string{
					"distro": "vicuna",
				}),
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ospurl.MakePackageURL(pkgName, pkgVersion, purl.TypeNix, tt.metadata)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("ospurl.MakePackageURL(%v): unexpected PURL (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}

func TestMakeEcosystemSBOM(t *testing.T) {
	tests := []struct {
		desc     string
		metadata any
		want     string
	}{
		{
			desc: "SPDX Alpine",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeApk,
					Namespace:  "alpine",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "v3.18"}),
				},
			},
			want: "Alpine:v3.18",
		},
		{
			desc: "SPDX Alpine (no v prefix)",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeApk,
					Namespace:  "alpine",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "3.18"}),
				},
			},
			want: "Alpine:v3.18",
		},
		{
			desc: "CDX Alpine",
			metadata: &cdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeApk,
					Namespace:  "alpine",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "v3.18"}),
				},
			},
			want: "Alpine:v3.18",
		},
		{
			desc: "SPDX Wolfi",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:      purl.TypeApk,
					Namespace: "wolfi",
					Name:      "nginx",
					Version:   "1.18.0",
				},
			},
			want: "Wolfi",
		},
		{
			desc: "SPDX Alpine invalid distro version",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeApk,
					Namespace:  "alpine",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "bad"}),
				},
			},
			want: "Alpine",
		},
		{
			desc: "SPDX Alpine invalid distro version (no minor)",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeApk,
					Namespace:  "alpine",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "v3"}),
				},
			},
			want: "Alpine",
		},
		{
			desc: "SPDX Wolfi with distro (should ignore distro)",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeApk,
					Namespace:  "wolfi",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "v3.18"}),
				},
			},
			want: "Wolfi",
		},
		{
			desc: "SPDX Debian with version",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeDebian,
					Namespace:  "debian",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "11"}),
				},
			},
			want: "Debian:11",
		},
		{
			desc: "SPDX Ubuntu with codename",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeDebian,
					Namespace:  "ubuntu",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "jammy"}),
				},
			},
			want: "Ubuntu:22.04:LTS",
		},
		{
			desc: "SPDX Debian with sid",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeDebian,
					Namespace:  "debian",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "sid"}),
				},
			},
			want: "Debian:sid",
		},
		{
			desc: "SPDX Debian with experimental",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeDebian,
					Namespace:  "debian",
					Name:       "nginx",
					Version:    "1.18.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "experimental"}),
				},
			},
			want: "Debian:experimental",
		},
		{
			desc: "SPDX Non-apk purl with distro (should ignore)",
			metadata: &spdxmeta.Metadata{
				PURL: &purl.PackageURL{
					Type:       purl.TypeNPM,
					Namespace:  "",
					Name:       "foo",
					Version:    "1.0.0",
					Qualifiers: purl.QualifiersFromMap(map[string]string{"distro": "v3.18"}),
				},
			},
			want: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.desc, func(t *testing.T) {
			got := ecosystem.MakeEcosystem(tt.metadata)
			if diff := cmp.Diff(tt.want, got.String()); diff != "" {
				t.Errorf("ecosystem.MakeEcosystem(%v) (-want +got):\n%s", tt.metadata, diff)
			}
		})
	}
}
