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

package rpm_test

import (
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/units"
	"github.com/google/osv-scalibr/extractor/filesystem/os/rpm"
	rpmmeta "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"
	"github.com/google/osv-scalibr/testing/fakefs"
	"github.com/google/osv-scalibr/testing/testcollector"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func TestFileRequired(t *testing.T) {
	tests := []struct {
		name               string
		path               string
		fileSizeBytes      int64
		maxFileSizeBytes   int64
		includeNestedRoots bool
		wantRequired       bool
		wantResultMetric   stats.FileRequiredResult
	}{
		// BDB
		{path: "usr/lib/sysimage/rpm/Packages", wantRequired: true},
		{path: "var/lib/rpm/Packages", wantRequired: true},
		{path: "usr/share/rpm/Packages", wantRequired: true},
		// NDB
		{path: "usr/lib/sysimage/rpm/Packages.db", wantRequired: true},
		{path: "var/lib/rpm/Packages.db", wantRequired: true},
		{path: "usr/share/rpm/Packages.db", wantRequired: true},
		// SQLite3
		{path: "usr/lib/sysimage/rpm/rpmdb.sqlite", wantRequired: true},
		{path: "var/lib/rpm/rpmdb.sqlite", wantRequired: true},
		{path: "usr/share/rpm/rpmdb.sqlite", wantRequired: true},
		// invalid
		{path: "rpm/rpmdb.sqlite", wantRequired: false},
		{path: "rpm/Packages.db", wantRequired: false},
		{path: "rpm/Packages", wantRequired: false},
		{path: "foo/var/lib/rpm/rpmdb.sqlite", wantRequired: false},
		{path: "foo/var/lib/rpm/Packages", wantRequired: false},
		{path: "/rpm/rpmdb.sqlite", wantRequired: false},
		{path: "/rpm/Packages.db", wantRequired: false},
		{path: "/rpm/Packages", wantRequired: false},
		{path: "/foo/var/lib/rpm/rpmdb.sqlite", wantRequired: false},
		{path: "/foo/var/lib/rpm/Packages", wantRequired: false},
		// Nested roots
		{path: "chroot/var/lib/rpm/Packages", includeNestedRoots: true, wantRequired: true},
		{path: "chroot/usr/lib/sysimage/rpm/rpmdb.sqlite", includeNestedRoots: true, wantRequired: true},
		{path: "chroot/usr/share/rpm/Packages.db", includeNestedRoots: true, wantRequired: true},
		{path: "chroot/myvar/lib/rpm/rpmdb.sqlite", includeNestedRoots: true, wantRequired: false},
		{path: "chroot/var/lib/rpm/rpmdb.sqlite-wal", includeNestedRoots: true, wantRequired: false},
		// File size limits
		{
			name:             "Packages file required if file size < max file size",
			path:             "usr/lib/sysimage/rpm/Packages",
			fileSizeBytes:    100 * units.KiB,
			maxFileSizeBytes: 1000 * units.KiB,
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "Packages file required if file size == max file size",
			path:             "usr/lib/sysimage/rpm/Packages",
			fileSizeBytes:    1000 * units.KiB,
			maxFileSizeBytes: 1000 * units.KiB,
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
		{
			name:             "Packages file not required if file size > max file size",
			path:             "usr/lib/sysimage/rpm/Packages",
			fileSizeBytes:    1000 * units.KiB,
			maxFileSizeBytes: 100 * units.KiB,
			wantRequired:     false,
			wantResultMetric: stats.FileRequiredResultSizeLimitExceeded,
		},
		{
			name:             "Packages file required if max file size set to 0",
			path:             "usr/lib/sysimage/rpm/Packages",
			fileSizeBytes:    100 * units.KiB,
			maxFileSizeBytes: 0,
			wantRequired:     true,
			wantResultMetric: stats.FileRequiredResultOK,
		},
	}

	for _, tt := range tests {
		desc := tt.name
		if desc == "" {
			desc = tt.path
		}

		t.Run(desc, func(t *testing.T) {
			collector := testcollector.New()
			e, err := rpm.New(&cpb.PluginConfig{
				MaxFileSizeBytes: tt.maxFileSizeBytes,
				PluginSpecific: []*cpb.PluginSpecificConfig{
					{Config: &cpb.PluginSpecificConfig_Rpm{Rpm: &cpb.RpmConfig{IncludeNestedRoots: tt.includeNestedRoots}}},
				},
			})
			if err != nil {
				t.Fatalf("rpm.New: %v", err)
			}
			e.(*rpm.Extractor).Stats = collector

			// Set a default file size if not specified.
			fileSizeBytes := tt.fileSizeBytes
			if fileSizeBytes == 0 {
				fileSizeBytes = 1000
			}

			isRequired := e.FileRequired(simplefileapi.New(tt.path, fakefs.FakeFileInfo{
				FileName: filepath.Base(tt.path),
				FileMode: fs.ModePerm,
				FileSize: fileSizeBytes,
			}))
			if isRequired != tt.wantRequired {
				t.Fatalf("FileRequired(%s): got %v, want %v", tt.path, isRequired, tt.wantRequired)
			}

			wantResultMetric := tt.wantResultMetric
			if wantResultMetric == "" && tt.wantRequired {
				wantResultMetric = stats.FileRequiredResultOK
			}
			gotResultMetric := collector.FileRequiredResult(tt.path)
			if wantResultMetric != "" && gotResultMetric != wantResultMetric {
				t.Errorf("FileRequired(%s) recorded result metric %v, want result metric %v", tt.path, gotResultMetric, wantResultMetric)
			}
		})
	}
}

const fedora38 = `NAME="Fedora Linux"
VERSION="38 (Container Image)"
ID=fedora
VERSION_ID=38
VERSION_CODENAME=""
PLATFORM_ID="platform:f38"
PRETTY_NAME="Fedora Linux 38 (Container Image)"
CPE_NAME="cpe:/o:fedoraproject:fedora:38"
DEFAULT_HOSTNAME="fedora"
REDHAT_BUGZILLA_PRODUCT="Fedora"
REDHAT_BUGZILLA_PRODUCT_VERSION=38
REDHAT_SUPPORT_PRODUCT="Fedora"
REDHAT_SUPPORT_PRODUCT_VERSION=38
SUPPORT_END=2024-05-14
VARIANT="Container Image"`

func TestExtract(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		osrelease  string
		timeoutval time.Duration
		// rpm -qa --qf "%{NAME}@%{VERSION}-%{RELEASE}\n" |sort |head -n 3
		wantPackages []*extractor.Package
		// rpm -qa | wc -l
		wantResults      int
		wantErr          error
		wantResultMetric stats.FileExtractedResult
	}{
		{
			name: "opensuse/leap:15.5_Packages.db_file_(NDB)",
			// docker run --rm --entrypoint cat opensuse/leap:15.5 /var/lib/rpm/Packages.db > third_party/scalibr/extractor/filesystem/os/rpm/testdata/Packages.db
			path:             "testdata/Packages.db",
			osrelease:        fedora38,
			wantResultMetric: stats.FileExtractedResultSuccess,
			wantPackages: []*extractor.Package{
				{
					Location: extractor.LocationFromPath("testdata/Packages.db"),
					Name:     "aaa_base",
					Version:  "84.87+git20180409.04c9dae-150300.10.3.1",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "aaa_base",
						Epoch:        0,
						SourceRPM:    "aaa_base-84.87+git20180409.04c9dae-150300.10.3.1.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "SUSE LLC <https://www.suse.com/>",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPL-2.0+"},
				},
				{
					Location: extractor.LocationFromPath("testdata/Packages.db"),
					Name:     "bash",
					Version:  "4.4-150400.25.22",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "bash",
						Epoch:        0,
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						SourceRPM:    "bash-4.4-150400.25.22.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						Vendor:       "SUSE LLC <https://www.suse.com/>",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPL-3.0-or-later"},
				},
				{
					Location: extractor.LocationFromPath("testdata/Packages.db"),
					Name:     "bash-sh",
					Version:  "4.4-150400.25.22",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "bash-sh",
						Epoch:        0,
						SourceRPM:    "bash-4.4-150400.25.22.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "SUSE LLC <https://www.suse.com/>",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPL-3.0-or-later"},
				},
			},
			wantResults: 137,
		},
		{
			name: "CentOS_7.9.2009_Packages_file_(Berkley_DB)",
			// docker run --rm --entrypoint cat centos:centos7.9.2009 /var/lib/rpm/Packages > third_party/scalibr/extractor/filesystem/os/rpm/testdata/Packages
			path:             "testdata/Packages",
			osrelease:        fedora38,
			wantResultMetric: stats.FileExtractedResultSuccess,
			wantPackages: []*extractor.Package{
				{
					Location: extractor.LocationFromPath("testdata/Packages"),
					Name:     "acl",
					Version:  "2.2.51-15.el7",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "acl",
						Epoch:        0,
						SourceRPM:    "acl-2.2.51-15.el7.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "CentOS",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPLv2+"},
				},
				{
					Location: extractor.LocationFromPath("testdata/Packages"),
					Name:     "audit-libs",
					Version:  "2.8.5-4.el7",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "audit-libs",
						Epoch:        0,
						SourceRPM:    "audit-2.8.5-4.el7.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "CentOS",
						Architecture: "x86_64",
					},
					Licenses: []string{"LGPLv2+"},
				},
				{
					Location: extractor.LocationFromPath("testdata/Packages"),
					Name:     "basesystem",
					Version:  "10.0-7.el7.centos",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "basesystem",
						Epoch:        0,
						SourceRPM:    "basesystem-10.0-7.el7.centos.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "CentOS",
						Architecture: "noarch",
					},
					Licenses: []string{"Public Domain"},
				},
			},
			wantResults: 148,
		},
		{
			name:             "file not found",
			path:             "testdata/foobar",
			wantPackages:     nil,
			wantResults:      0,
			wantErr:          os.ErrNotExist,
			wantResultMetric: stats.FileExtractedResultErrorUnknown,
		},
		{
			name:             "empty",
			path:             "testdata/empty.sqlite",
			wantPackages:     nil,
			wantResults:      0,
			wantErr:          io.EOF,
			wantResultMetric: stats.FileExtractedResultErrorUnknown,
		},
		{
			name:             "invalid",
			path:             "testdata/invalid",
			wantPackages:     nil,
			wantResults:      0,
			wantErr:          io.ErrUnexpectedEOF,
			wantResultMetric: stats.FileExtractedResultErrorUnknown,
		},
		{
			name:             "corrupt db times out",
			path:             "testdata/timeout/Packages",
			timeoutval:       1 * time.Second,
			wantPackages:     nil,
			wantResults:      0,
			wantErr:          cmpopts.AnyError,
			wantResultMetric: stats.FileExtractedResultErrorUnknown,
		},
		{
			name: "RockyLinux_9.2.20230513_rpmdb.sqlite_file_(sqlite3)",
			// docker run --rm --entrypoint cat rockylinux:9.2.20230513 /var/lib/rpm/rpmdb.sqlite > third_party/scalibr/extractor/filesystem/os/rpm/testdata/rpmdb.sqlite
			path:             "testdata/rpmdb.sqlite",
			osrelease:        fedora38,
			wantResultMetric: stats.FileExtractedResultSuccess,
			wantPackages: []*extractor.Package{
				{
					Location: extractor.LocationFromPath("testdata/rpmdb.sqlite"),
					Name:     "alternatives",
					Version:  "1.20-2.el9",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "alternatives",
						Epoch:        0,
						SourceRPM:    "chkconfig-1.20-2.el9.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "Rocky Enterprise Software Foundation",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPLv2"},
				},
				{
					Location: extractor.LocationFromPath("testdata/rpmdb.sqlite"),
					Name:     "audit-libs",
					Version:  "3.0.7-103.el9",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "audit-libs",
						Epoch:        0,
						SourceRPM:    "audit-3.0.7-103.el9.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "Rocky Enterprise Software Foundation",
						Architecture: "x86_64",
					},
					Licenses: []string{"LGPLv2+"},
				},
				{
					Location: extractor.LocationFromPath("testdata/rpmdb.sqlite"),
					Name:     "basesystem",
					Version:  "11-13.el9",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "basesystem",
						Epoch:        0,
						SourceRPM:    "basesystem-11-13.el9.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "Rocky Enterprise Software Foundation",
						Architecture: "noarch",
					},
					Licenses: []string{"Public Domain"},
				},
			},
			wantResults: 141,
		},
		{
			name: "osrelease:_no_version_id",
			// docker run --rm --entrypoint cat rockylinux:9.2.20230513 /var/lib/rpm/rpmdb.sqlite > third_party/scalibr/extractor/filesystem/os/rpm/testdata/rpmdb.sqlite
			path: "testdata/rpmdb.sqlite",
			osrelease: `ID=fedora
			BUILD_ID=asdf`,
			wantResultMetric: stats.FileExtractedResultSuccess,
			wantPackages: []*extractor.Package{
				{
					Location: extractor.LocationFromPath("testdata/rpmdb.sqlite"),
					Name:     "alternatives",
					Version:  "1.20-2.el9",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "alternatives",
						Epoch:        0,
						SourceRPM:    "chkconfig-1.20-2.el9.src.rpm",
						OSID:         "fedora",
						OSBuildID:    "asdf",
						Vendor:       "Rocky Enterprise Software Foundation",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPLv2"},
				},
				{
					Location: extractor.LocationFromPath("testdata/rpmdb.sqlite"),
					Name:     "audit-libs",
					Version:  "3.0.7-103.el9",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "audit-libs",
						Epoch:        0,
						SourceRPM:    "audit-3.0.7-103.el9.src.rpm",
						OSID:         "fedora",
						OSBuildID:    "asdf",
						Vendor:       "Rocky Enterprise Software Foundation",
						Architecture: "x86_64",
					},
					Licenses: []string{"LGPLv2+"},
				},
				{
					Location: extractor.LocationFromPath("testdata/rpmdb.sqlite"),
					Name:     "basesystem",
					Version:  "11-13.el9",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "basesystem",
						Epoch:        0,
						SourceRPM:    "basesystem-11-13.el9.src.rpm",
						OSID:         "fedora",
						OSBuildID:    "asdf",
						Vendor:       "Rocky Enterprise Software Foundation",
						Architecture: "noarch",
					},
					Licenses: []string{"Public Domain"},
				},
			},
			wantResults: 141,
		},
		{
			name: "custom_rpm",
			// https://www.redhat.com/sysadmin/create-rpm-package
			path: "testdata/Packages_epoch",
			osrelease: `NAME=Fedora
			VERSION="32 (Container Image)"
			ID=fedora
			VERSION_ID=32
			VERSION_CODENAME=""
			PLATFORM_ID="platform:f32"
			PRETTY_NAME="Fedora 32 (Container Image)"
			CPE_NAME="cpe:/o:fedoraproject:fedora:32"`,
			wantResultMetric: stats.FileExtractedResultSuccess,
			wantPackages: []*extractor.Package{
				{
					Location: extractor.LocationFromPath("testdata/Packages"),
					Name:     "hello",
					Version:  "0.0.1-rls",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "hello",
						Epoch:        1,
						SourceRPM:    "hello-0.0.1-rls.src.rpm",
						OSID:         "fedora",
						OSName:       "Fedora",
						OSPrettyName: "Fedora 32 (Container Image)",
						OSVersionID:  "32",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPL"},
				},
			},
			wantResults: 1,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := t.TempDir()
			createOsRelease(t, d, tt.osrelease)

			// Copy files to a temp directory, as sqlite can't open them directly.
			tmpPath, err := CopyFileToTempDir(t, tt.path, d)
			if err != nil {
				t.Fatalf("CopyFileToTempDir(%s) error: %v\n", tt.path, err)
			}

			info, err := os.Stat(tmpPath)
			if err != nil && !os.IsNotExist(err) {
				t.Fatalf("Failed to stat test file: %v", err)
			}

			collector := testcollector.New()
			e, err := rpm.New(&cpb.PluginConfig{
				PluginSpecific: []*cpb.PluginSpecificConfig{
					{
						Config: &cpb.PluginSpecificConfig_Rpm{
							Rpm: &cpb.RpmConfig{
								TimeoutSeconds: int64(tt.timeoutval.Seconds()),
							},
						},
					},
				},
			})
			if err != nil {
				t.Fatalf("rpm.New: %v", err)
			}
			e.(*rpm.Extractor).Stats = collector

			input := &filesystem.ScanInput{
				FS:   fakefs.DirFS(t, filepath.Dir(tmpPath)),
				Path: filepath.Base(tmpPath),
				Root: filepath.Dir(tmpPath),
				Info: info,
			}
			got, err := e.Extract(t.Context(), input)
			if !cmp.Equal(err, tt.wantErr, cmpopts.EquateErrors()) {
				t.Fatalf("Extract(%+v) error: got %v, want %v\n", tmpPath, err, tt.wantErr)
			}

			// Update location with the temp path.
			for _, p := range tt.wantPackages {
				p.Location = extractor.LocationFromPath(filepath.Base(tmpPath))
			}

			pkgs := got.Packages
			slices.SortFunc(pkgs, func(a, b *extractor.Package) int { return strings.Compare(a.Name, b.Name) })
			gotFirst3 := pkgs[:min(len(pkgs), 3)]
			if diff := cmp.Diff(tt.wantPackages, gotFirst3); diff != "" {
				t.Errorf("Extract(%s) (-want +got):\n%s", tmpPath, diff)
			}

			if len(pkgs) != tt.wantResults {
				t.Errorf("Extract(%s): got %d results, want %d\n", tmpPath, len(pkgs), tt.wantResults)
			}

			gotResultMetric := collector.FileExtractedResult(filepath.Base(tmpPath))
			if tt.wantResultMetric != "" && gotResultMetric != tt.wantResultMetric {
				t.Errorf("Extract(%s) recorded result metric %v, want result metric %v", tmpPath, gotResultMetric, tt.wantResultMetric)
			}

			var wantFileSize int64
			if info != nil {
				wantFileSize = info.Size()
			}
			gotFileSizeMetric := collector.FileExtractedFileSize(filepath.Base(tmpPath))
			if gotFileSizeMetric != wantFileSize {
				t.Errorf("Extract(%s) recorded file size %v, want file size %v", tmpPath, gotFileSizeMetric, wantFileSize)
			}
		})
	}
}

func TestExtractChroot(t *testing.T) {
	const scanPath = "chroot/var/lib/rpm/rpmdb.sqlite"
	for _, tt := range []struct {
		name, chrootOSRelease, wantOSID, wantVersion string
	}{
		{"uses_chroot_os_release", "ID=rocky\nVERSION_ID=9.2\n", "rocky", "9.2"},
		{"falls_back_to_outer_os_release", "", "fedora", "38"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			d := t.TempDir()
			createOsRelease(t, d, fedora38)
			if tt.chrootOSRelease != "" {
				createOsRelease(t, filepath.Join(d, "chroot"), tt.chrootOSRelease)
			}
			r, err := os.Open("testdata/rpmdb.sqlite")
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			info, err := r.Stat()
			if err != nil {
				t.Fatal(err)
			}
			e, err := rpm.New(&cpb.PluginConfig{
				PluginSpecific: []*cpb.PluginSpecificConfig{
					{Config: &cpb.PluginSpecificConfig_Rpm{Rpm: &cpb.RpmConfig{IncludeNestedRoots: true}}},
				},
			})
			if err != nil {
				t.Fatalf("rpm.New: %v", err)
			}
			got, err := e.Extract(t.Context(), &filesystem.ScanInput{
				FS: fakefs.DirFS(t, d), Path: scanPath, Reader: r, Root: d, Info: info,
			})
			if err != nil || len(got.Packages) == 0 {
				t.Fatalf("Extract(%s) found %d packages, err: %v", scanPath, len(got.Packages), err)
			}
			pkg := got.Packages[0]
			m := pkg.Metadata.(*rpmmeta.Metadata)
			if m.OSID != tt.wantOSID || m.OSVersionID != tt.wantVersion {
				t.Errorf("Extract(%s) got distro %s %s, want %s %s", scanPath, m.OSID, m.OSVersionID, tt.wantOSID, tt.wantVersion)
			}
			if diff := cmp.Diff(extractor.LocationFromPath(scanPath), pkg.Location); diff != "" {
				t.Errorf("Extract(%s) location mismatch (-want +got):\n%s", scanPath, diff)
			}
		})
	}
}

func TestExtract_VirtualFilesystem(t *testing.T) {
	tests := []struct {
		name       string
		path       string
		osrelease  string
		timeoutval time.Duration
		// rpm -qa --qf "%{NAME}@%{VERSION}-%{RELEASE}\n" |sort |head -n 3
		wantPackages []*extractor.Package
		// rpm -qa | wc -l
		wantResults int
		wantErr     error
	}{
		{
			name: "opensuse/leap:15.5_Packages.db_file_(NDB)",
			// docker run --rm --entrypoint cat opensuse/leap:15.5 /var/lib/rpm/Packages.db > third_party/scalibr/extractor/filesystem/os/rpm/testdata/Packages.db
			path:      "testdata/Packages.db",
			osrelease: fedora38,
			wantPackages: []*extractor.Package{
				{
					Location: extractor.LocationFromPath("testdata/Packages.db"),
					Name:     "aaa_base",
					Version:  "84.87+git20180409.04c9dae-150300.10.3.1",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "aaa_base",
						Epoch:        0,
						SourceRPM:    "aaa_base-84.87+git20180409.04c9dae-150300.10.3.1.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "SUSE LLC <https://www.suse.com/>",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPL-2.0+"},
				},
				{
					Location: extractor.LocationFromPath("testdata/Packages.db"),
					Name:     "bash",
					Version:  "4.4-150400.25.22",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "bash",
						Epoch:        0,
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						SourceRPM:    "bash-4.4-150400.25.22.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						Vendor:       "SUSE LLC <https://www.suse.com/>",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPL-3.0-or-later"},
				},
				{
					Location: extractor.LocationFromPath("testdata/Packages.db"),
					Name:     "bash-sh",
					Version:  "4.4-150400.25.22",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "bash-sh",
						Epoch:        0,
						SourceRPM:    "bash-4.4-150400.25.22.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "SUSE LLC <https://www.suse.com/>",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPL-3.0-or-later"},
				},
			},
			wantResults: 137,
		},
		{
			name: "CentOS_7.9.2009_Packages_file_(Berkley_DB)",
			// docker run --rm --entrypoint cat centos:centos7.9.2009 /var/lib/rpm/Packages > third_party/scalibr/extractor/filesystem/os/rpm/testdata/Packages
			path:      "testdata/Packages",
			osrelease: fedora38,
			wantPackages: []*extractor.Package{
				{
					Location: extractor.LocationFromPath("testdata/Packages"),
					Name:     "acl",
					Version:  "2.2.51-15.el7",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "acl",
						Epoch:        0,
						SourceRPM:    "acl-2.2.51-15.el7.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "CentOS",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPLv2+"},
				},
				{
					Location: extractor.LocationFromPath("testdata/Packages"),
					Name:     "audit-libs",
					Version:  "2.8.5-4.el7",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "audit-libs",
						Epoch:        0,
						SourceRPM:    "audit-2.8.5-4.el7.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "CentOS",
						Architecture: "x86_64",
					},
					Licenses: []string{"LGPLv2+"},
				},
				{
					Location: extractor.LocationFromPath("testdata/Packages"),
					Name:     "basesystem",
					Version:  "10.0-7.el7.centos",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "basesystem",
						Epoch:        0,
						SourceRPM:    "basesystem-10.0-7.el7.centos.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "CentOS",
						Architecture: "noarch",
					},
					Licenses: []string{"Public Domain"},
				},
			},
			wantResults: 148,
		},
		{
			name: "RockyLinux_9.2.20230513_rpmdb.sqlite_file_(sqlite3)",
			// docker run --rm --entrypoint cat rockylinux:9.2.20230513 /var/lib/rpm/rpmdb.sqlite > third_party/scalibr/extractor/filesystem/os/rpm/testdata/rpmdb.sqlite
			path:      "testdata/rpmdb.sqlite",
			osrelease: fedora38,
			wantPackages: []*extractor.Package{
				{
					Location: extractor.LocationFromPath("testdata/rpmdb.sqlite"),
					Name:     "alternatives",
					Version:  "1.20-2.el9",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "alternatives",
						Epoch:        0,
						SourceRPM:    "chkconfig-1.20-2.el9.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "Rocky Enterprise Software Foundation",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPLv2"},
				},
				{
					Location: extractor.LocationFromPath("testdata/rpmdb.sqlite"),
					Name:     "audit-libs",
					Version:  "3.0.7-103.el9",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "audit-libs",
						Epoch:        0,
						SourceRPM:    "audit-3.0.7-103.el9.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "Rocky Enterprise Software Foundation",
						Architecture: "x86_64",
					},
					Licenses: []string{"LGPLv2+"},
				},
				{
					Location: extractor.LocationFromPath("testdata/rpmdb.sqlite"),
					Name:     "basesystem",
					Version:  "11-13.el9",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "basesystem",
						Epoch:        0,
						SourceRPM:    "basesystem-11-13.el9.src.rpm",
						OSID:         "fedora",
						OSVersionID:  "38",
						OSName:       "Fedora Linux",
						OSPrettyName: "Fedora Linux 38 (Container Image)",
						Vendor:       "Rocky Enterprise Software Foundation",
						Architecture: "noarch",
					},
					Licenses: []string{"Public Domain"},
				},
			},
			wantResults: 141,
		},
		{
			name: "custom_rpm",
			// https://www.redhat.com/sysadmin/create-rpm-package
			path: "testdata/Packages_epoch",
			osrelease: `NAME=Fedora
			VERSION="32 (Container Image)"
			ID=fedora
			VERSION_ID=32
			VERSION_CODENAME=""
			PLATFORM_ID="platform:f32"
			PRETTY_NAME="Fedora 32 (Container Image)"
			CPE_NAME="cpe:/o:fedoraproject:fedora:32"`,

			wantPackages: []*extractor.Package{
				{
					Location: extractor.LocationFromPath("testdata/Packages_epoch"),
					Name:     "hello",
					Version:  "0.0.1-rls",
					PURLType: purl.TypeRPM,
					Metadata: &rpmmeta.Metadata{
						PackageName:  "hello",
						Epoch:        1,
						SourceRPM:    "hello-0.0.1-rls.src.rpm",
						OSID:         "fedora",
						OSName:       "Fedora",
						OSPrettyName: "Fedora 32 (Container Image)",
						OSVersionID:  "32",
						Architecture: "x86_64",
					},
					Licenses: []string{"GPL"},
				},
			},
			wantResults: 1,
		},
		{
			name:         "empty",
			path:         "testdata/empty.sqlite",
			wantPackages: nil,
			wantResults:  0,
			wantErr:      io.EOF,
		},
		{
			name:         "invalid",
			path:         "testdata/invalid",
			wantPackages: nil,
			wantResults:  0,
			wantErr:      io.ErrUnexpectedEOF,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := t.TempDir()
			createOsRelease(t, d, tt.osrelease)

			// Need to record scalibr files found in /tmp before the rpm extractor runs, as it may create
			// some. This is needed to compare the files found after the extractor runs.
			filesInTmpWant := scalibrFilesInTmp(t)

			r, err := os.Open(tt.path)
			defer func() {
				if err = r.Close(); err != nil {
					t.Errorf("Close(): %v", err)
				}
			}()
			if err != nil {
				t.Fatal(err)
			}

			info, err := os.Stat(tt.path)
			if err != nil {
				t.Fatalf("Failed to stat test file: %v", err)
			}

			input := &filesystem.ScanInput{
				FS: fakefs.DirFS(t, d), Path: tt.path, Reader: r, Info: info,
			}

			e, err := rpm.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("rpm.New: %v", err)
			}
			got, err := e.Extract(t.Context(), input)
			if !cmp.Equal(err, tt.wantErr, cmpopts.EquateErrors()) {
				t.Fatalf("Extract(%+v) error: got %v, want %v\n", tt.path, err, tt.wantErr)
			}

			pkgs := got.Packages
			slices.SortFunc(pkgs, func(a, b *extractor.Package) int { return strings.Compare(a.Name, b.Name) })
			gotFirst3 := pkgs[:min(len(pkgs), 3)]
			if diff := cmp.Diff(tt.wantPackages, gotFirst3); diff != "" {
				t.Errorf("Extract(%s) (-want +got):\n%s", tt.path, diff)
			}

			if len(pkgs) != tt.wantResults {
				t.Errorf("Extract(%s): got %d results, want %d\n", tt.path, len(pkgs), tt.wantResults)
			}

			// Check that no scalibr files remain in /tmp.
			filesInTmpGot := scalibrFilesInTmp(t)
			less := func(a, b string) bool { return a < b }
			if diff := cmp.Diff(filesInTmpWant, filesInTmpGot, cmpopts.SortSlices(less)); diff != "" {
				t.Errorf("returned unexpected diff (-want +got):\n%s", diff)
			}
		})
	}
}

// CopyFileToTempDir copies the passed in file to a temporary directory, then returns the new file path.
func CopyFileToTempDir(t *testing.T, filepath, root string) (string, error) {
	t.Helper()

	filename := path.Base(filepath)
	newfile := path.Join(root, filename)

	bytes, err := os.ReadFile(filepath)
	if os.IsNotExist(err) {
		return newfile, nil
	}
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(newfile, bytes, 0400); err != nil {
		return "", err
	}
	return newfile, nil
}

func createOsRelease(t *testing.T, root string, content string) {
	t.Helper()
	_ = os.MkdirAll(filepath.Join(root, "etc"), 0755)
	err := os.WriteFile(filepath.Join(root, "etc/os-release"), []byte(content), 0644)
	if err != nil {
		t.Fatalf("write to %s: %v\n", filepath.Join(root, "etc/os-release"), err)
	}
}

// scalibrFilesInTmp returns the list of filenames in /tmp that start with "scalibr-".
func scalibrFilesInTmp(t *testing.T) []string {
	t.Helper()

	var filenames []string
	files, err := os.ReadDir(os.TempDir())
	if err != nil {
		t.Fatalf("os.ReadDir('%q') error: %v", os.TempDir(), err)
	}

	for _, f := range files {
		name := f.Name()
		if strings.HasPrefix(name, "scalibr-") {
			filenames = append(filenames, f.Name())
		}
	}
	return filenames
}

func TestExtract_SQLiteReadOnlyDir(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("chmod 0555 does not restrict directory writes on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("chmod 0555 does not restrict root")
	}

	filesInTmpWant := scalibrFilesInTmp(t)

	root := t.TempDir()
	rpmDir := filepath.Join(root, "var", "lib", "rpm")
	if err := os.MkdirAll(rpmDir, 0o755); err != nil {
		t.Fatalf("os.MkdirAll: %v", err)
	}
	dbBytes, err := os.ReadFile("testdata/rpmdb.sqlite")
	if err != nil {
		t.Fatalf("os.ReadFile: %v", err)
	}
	dbFile := filepath.Join(rpmDir, "rpmdb.sqlite")
	if err := os.WriteFile(dbFile, dbBytes, 0o444); err != nil {
		t.Fatalf("os.WriteFile: %v", err)
	}
	if err := os.Chmod(rpmDir, 0o555); err != nil {
		t.Fatalf("os.Chmod(0555): %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(rpmDir, 0o755) })

	relPath := "var/lib/rpm/rpmdb.sqlite"
	info, err := os.Stat(dbFile)
	if err != nil {
		t.Fatalf("os.Stat: %v", err)
	}
	r, err := os.Open(dbFile)
	if err != nil {
		t.Fatalf("os.Open: %v", err)
	}
	defer func() { _ = r.Close() }()

	e, err := rpm.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("rpm.New: %v", err)
	}
	input := &filesystem.ScanInput{
		FS:     scalibrfs.DirFS(root),
		Root:   root,
		Path:   relPath,
		Info:   info,
		Reader: r,
	}
	got, err := e.Extract(t.Context(), input)
	if err != nil {
		t.Fatalf("Extract(%q) on 0555 dir failed: %v", relPath, err)
	}
	if len(got.Packages) == 0 {
		t.Fatalf("Extract(%q) returned 0 packages, want non-empty", relPath)
	}
	if diff := cmp.Diff(filesInTmpWant, scalibrFilesInTmp(t), cmpopts.SortSlices(func(a, b string) bool { return a < b })); diff != "" {
		t.Errorf("temporary files leaked (-want +got):\n%s", diff)
	}
}
