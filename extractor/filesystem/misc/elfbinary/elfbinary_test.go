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

package elfbinary_test

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	scalibr "github.com/google/osv-scalibr"
	"github.com/google/osv-scalibr/annotator/osduplicate/dpkg"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/units"
	"github.com/google/osv-scalibr/extractor/filesystem/misc/elfbinary"
	elfbinarymeta "github.com/google/osv-scalibr/extractor/filesystem/misc/elfbinary/metadata"
	dpkgextr "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory/vex"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

type fakeFileInfo struct {
	name string
	size int64
	mode fs.FileMode
}

func (f fakeFileInfo) Name() string       { return f.name }
func (f fakeFileInfo) Size() int64        { return f.size }
func (f fakeFileInfo) Mode() fs.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeFileInfo) Sys() any           { return nil }

type countingFileAPI struct {
	path      string
	info      fs.FileInfo
	statErr   error
	statCalls int
}

func (c *countingFileAPI) Path() string { return c.path }

func (c *countingFileAPI) Stat() (fs.FileInfo, error) {
	c.statCalls++
	if c.statErr != nil {
		return nil, c.statErr
	}
	return c.info, nil
}

type recordingStats struct {
	stats.NoopCollector

	requiredResults []stats.FileRequiredResult
}

func (r *recordingStats) AfterFileRequired(_ string, s *stats.FileRequiredStats) {
	r.requiredResults = append(r.requiredResults, s.Result)
}

type syntheticSection struct {
	name  string
	flags elf.SectionFlag
	data  []byte
}

// buildSyntheticELF64WithSections constructs a minimal valid 64-bit
// little-endian ELF binary with the specified sections. Used to wrap authentic
// .rodata/.data section dumps in TestExtract_RealBinaries, as well as for
// adversarial/boundary cases and oversized upstream binaries (chrome, envoy).
func buildSyntheticELF64WithSections(t *testing.T, elfType elf.Type, extraSections []syntheticSection) []byte {
	t.Helper()

	var shstrtab []byte
	shstrtab = append(shstrtab, 0) // index 0: empty section name
	shstrtabNameOff := uint32(len(shstrtab))
	shstrtab = append(shstrtab, []byte(".shstrtab\x00")...)
	nameOffs := make([]uint32, len(extraSections))
	for i, sec := range extraSections {
		nameOffs[i] = uint32(len(shstrtab))
		shstrtab = append(shstrtab, []byte(sec.name)...)
		shstrtab = append(shstrtab, 0)
	}

	const ehdrSize = 64
	const shdrSize = 64

	totalData := len(shstrtab)
	for _, sec := range extraSections {
		totalData += len(sec.data) + 8
	}
	buf := bytes.NewBuffer(make([]byte, 0, ehdrSize+totalData+(2+len(extraSections))*shdrSize))
	// Placeholder for ELF header.
	buf.Write(make([]byte, ehdrSize))

	shstrtabOff := uint64(buf.Len())
	buf.Write(shstrtab)

	dataOffs := make([]uint64, len(extraSections))
	for i, sec := range extraSections {
		for buf.Len()%8 != 0 {
			buf.WriteByte(0)
		}
		dataOffs[i] = uint64(buf.Len())
		buf.Write(sec.data)
	}

	// Align section header table to 8 bytes.
	for buf.Len()%8 != 0 {
		buf.WriteByte(0)
	}
	shoff := uint64(buf.Len())

	sections := []elf.Section64{
		{}, // SHT_NULL
		{
			Name:      shstrtabNameOff,
			Type:      uint32(elf.SHT_STRTAB),
			Off:       shstrtabOff,
			Size:      uint64(len(shstrtab)),
			Addralign: 1,
		},
	}
	for i, sec := range extraSections {
		flags := sec.flags
		if flags == 0 {
			flags = elf.SHF_ALLOC
		}
		sections = append(sections, elf.Section64{
			Name:      nameOffs[i],
			Type:      uint32(elf.SHT_PROGBITS),
			Flags:     uint64(flags),
			Off:       dataOffs[i],
			Size:      uint64(len(sec.data)),
			Addralign: 8,
		})
	}

	for _, sec := range sections {
		if err := binary.Write(buf, binary.LittleEndian, sec); err != nil {
			t.Fatalf("binary.Write section header: %v", err)
		}
	}

	out := buf.Bytes()
	ehdr := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{
			elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3],
			byte(elf.ELFCLASS64),
			byte(elf.ELFDATA2LSB),
			byte(elf.EV_CURRENT),
			byte(elf.ELFOSABI_NONE),
		},
		Type:      uint16(elfType),
		Machine:   uint16(elf.EM_X86_64),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     shoff,
		Ehsize:    ehdrSize,
		Shentsize: shdrSize,
		Shnum:     uint16(len(sections)),
		Shstrndx:  1,
	}
	hdrBuf := bytes.NewBuffer(make([]byte, 0, ehdrSize))
	if err := binary.Write(hdrBuf, binary.LittleEndian, ehdr); err != nil {
		t.Fatalf("binary.Write ELF header: %v", err)
	}
	copy(out[:ehdrSize], hdrBuf.Bytes())
	return out
}

// buildSyntheticELF64 constructs a minimal valid 64-bit little-endian ELF
// binary with an optional .rodata section.
func buildSyntheticELF64(t *testing.T, elfType elf.Type, includeRodata bool, rodata []byte) []byte {
	t.Helper()
	var sections []syntheticSection
	if includeRodata {
		sections = append(sections, syntheticSection{name: ".rodata", data: rodata})
	}
	return buildSyntheticELF64WithSections(t, elfType, sections)
}

func TestRequirements(t *testing.T) {
	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}
	if extr.Name() != "misc/elfbinary" {
		t.Errorf("Name() = %q, want %q", extr.Name(), "misc/elfbinary")
	}
	if extr.Version() != 0 {
		t.Errorf("Version() = %d, want 0", extr.Version())
	}
	wantCaps := &plugin.Capabilities{
		OS:            plugin.OSAny,
		Network:       plugin.NetworkAny,
		DirectFS:      false,
		RunningSystem: false,
	}
	if diff := cmp.Diff(wantCaps, extr.Requirements()); diff != "" {
		t.Errorf("Requirements() diff (-want +got):\n%s", diff)
	}
}

func TestFileRequired(t *testing.T) {
	tests := []struct {
		desc          string
		cfg           *cpb.PluginConfig
		path          string
		mode          fs.FileMode
		size          int64
		statErr       error
		want          bool
		wantStatCalls int
	}{
		{
			desc:          "non_matching_basename_skips_stat",
			path:          "usr/bin/bash",
			mode:          0o755,
			size:          1024,
			want:          false,
			wantStatCalls: 0,
		},
		{
			desc:          "phase2_mysqld_excluded_skips_stat",
			path:          "usr/sbin/mysqld",
			mode:          0o755,
			size:          1024,
			want:          false,
			wantStatCalls: 0,
		},
		{
			desc:          "phase2_mariadbd_excluded_skips_stat",
			path:          "usr/sbin/mariadbd",
			mode:          0o755,
			size:          1024,
			want:          false,
			wantStatCalls: 0,
		},
		{
			desc:          "phase2_postgres_excluded_skips_stat",
			path:          "usr/lib/postgresql/16/bin/postgres",
			mode:          0o755,
			size:          1024,
			want:          false,
			wantStatCalls: 0,
		},
		{
			desc:          "phase2_httpd_excluded_skips_stat",
			path:          "usr/sbin/httpd",
			mode:          0o755,
			size:          1024,
			want:          false,
			wantStatCalls: 0,
		},
		{
			desc:          "chrome_regular_without_exec_bit",
			path:          "repo/third_party/puppeteer/chrome-linux64/chrome",
			mode:          0o644,
			size:          250 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "chromium_executable",
			path:          "usr/bin/chromium",
			mode:          0o755,
			size:          100 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "chromium_browser",
			path:          "usr/bin/chromium-browser",
			mode:          0o755,
			size:          1024,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "chrome_headless_shell",
			path:          "root/.cache/ms-playwright/chromium/chrome-headless-shell",
			mode:          0o644,
			size:          120 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "headless_shell",
			path:          "home/user/.cache/puppeteer/headless_shell",
			mode:          0o644,
			size:          120 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "headless_shell_hyphenated",
			path:          "headless-shell/headless-shell",
			mode:          0o755,
			size:          120 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "chromedriver",
			path:          "opt/selenium/chromedriver",
			mode:          0o755,
			size:          15 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "envoy",
			path:          "usr/local/bin/envoy",
			mode:          0o755,
			size:          80 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "redis_server",
			path:          "usr/bin/redis-server",
			mode:          0o644,
			size:          10 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "nginx",
			path:          "usr/sbin/nginx",
			mode:          0o755,
			size:          2 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "haproxy",
			path:          "usr/sbin/haproxy",
			mode:          0o755,
			size:          5 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "fluent_bit",
			path:          "fluent-bit/bin/fluent-bit",
			mode:          0o755,
			size:          20 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "memcached",
			path:          "usr/bin/memcached",
			mode:          0o755,
			size:          1 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "directory_with_matching_name_rejected",
			path:          "opt/google/chrome",
			mode:          fs.ModeDir | 0o755,
			size:          4096,
			want:          false,
			wantStatCalls: 1,
		},
		{
			desc:          "symlink_with_matching_name_rejected",
			path:          "usr/bin/chrome",
			mode:          fs.ModeSymlink | 0o777,
			size:          32,
			want:          false,
			wantStatCalls: 1,
		},
		{
			desc:          "stat_error_rejected",
			path:          "usr/bin/nginx",
			statErr:       os.ErrPermission,
			want:          false,
			wantStatCalls: 1,
		},
		{
			desc:          "default_max_size_exact_allowed",
			path:          "opt/google/chrome/chrome",
			mode:          0o755,
			size:          350 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
		{
			desc:          "default_max_size_exceeded_skipped",
			path:          "opt/google/chrome/chrome",
			mode:          0o755,
			size:          350*units.MiB + 1,
			want:          false,
			wantStatCalls: 1,
		},
		{
			desc: "global_plugin_config_max_size_override",
			cfg: &cpb.PluginConfig{
				MaxFileSizeBytes: 10 * units.MiB,
			},
			path:          "usr/local/bin/envoy",
			mode:          0o755,
			size:          10*units.MiB + 1,
			want:          false,
			wantStatCalls: 1,
		},
		{
			desc: "specific_config_overrides_global_max_size",
			cfg: &cpb.PluginConfig{
				MaxFileSizeBytes: 10 * units.MiB,
				PluginSpecific: []*cpb.PluginSpecificConfig{
					{
						Config: &cpb.PluginSpecificConfig_ElfBinary{
							ElfBinary: &cpb.ElfBinaryConfig{
								MaxFileSizeBytes: 500 * units.MiB,
							},
						},
					},
				},
			},
			path:          "opt/google/chrome/chrome",
			mode:          0o755,
			size:          400 * units.MiB,
			want:          true,
			wantStatCalls: 1,
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			extr, err := elfbinary.New(tc.cfg)
			if err != nil {
				t.Fatalf("elfbinary.New: %v", err)
			}
			api := &countingFileAPI{
				path: tc.path,
				info: fakeFileInfo{
					name: filepath.Base(tc.path),
					size: tc.size,
					mode: tc.mode,
				},
				statErr: tc.statErr,
			}
			if got := extr.FileRequired(api); got != tc.want {
				t.Errorf("FileRequired(%q) = %v, want %v", tc.path, got, tc.want)
			}
			if api.statCalls != tc.wantStatCalls {
				t.Errorf("FileRequired(%q) called Stat() %d times, want %d", tc.path, api.statCalls, tc.wantStatCalls)
			}
		})
	}
}

func TestFileRequired_StatsCollector(t *testing.T) {
	raw, err := elfbinary.New(&cpb.PluginConfig{MaxFileSizeBytes: 1024})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}
	extr := raw.(*elfbinary.Extractor)
	rec := &recordingStats{}
	extr.Stats = rec

	extr.FileRequired(&countingFileAPI{
		path: "usr/sbin/nginx",
		info: fakeFileInfo{name: "nginx", size: 512, mode: 0o755},
	})
	extr.FileRequired(&countingFileAPI{
		path: "usr/sbin/nginx",
		info: fakeFileInfo{name: "nginx", size: 2048, mode: 0o755},
	})

	want := []stats.FileRequiredResult{
		stats.FileRequiredResultOK,
		stats.FileRequiredResultSizeLimitExceeded,
	}
	if diff := cmp.Diff(want, rec.requiredResults); diff != "" {
		t.Errorf("Stats.AfterFileRequired results diff (-want +got):\n%s", diff)
	}
}

type sectionFixture struct {
	name    string
	fixture string
}

func buildFixtureELF(t *testing.T, fixtures []sectionFixture) []byte {
	t.Helper()
	sections := make([]syntheticSection, 0, len(fixtures))
	for _, sf := range fixtures {
		data, err := os.ReadFile(sf.fixture)
		if err != nil {
			t.Fatalf("os.ReadFile(%q): %v", sf.fixture, err)
		}
		sections = append(sections, syntheticSection{
			name: sf.name,
			data: data,
		})
	}
	return buildSyntheticELF64WithSections(t, elf.ET_DYN, sections)
}

func TestExtract_RealBinaries(t *testing.T) {
	// Section fixtures are regenerated via testdata/gen_testdata.sh from pinned
	// upstream linux/amd64 container images using objcopy --dump-section.
	tests := []struct {
		desc        string
		sections    []sectionFixture
		scanPath    string
		wantName    string
		wantVersion string // empty means expect 0 packages
		wantVendor  string
		wantProduct string
		wantPURL    string
	}{
		{
			desc: "nginx_alpine",
			sections: []sectionFixture{
				{name: ".rodata", fixture: "testdata/nginx.rodata"},
			},
			scanPath:    "usr/sbin/nginx",
			wantName:    "nginx",
			wantVersion: "1.31.11",
			wantVendor:  "f5",
			wantProduct: "nginx",
			wantPURL:    "pkg:generic/f5/nginx@1.31.11",
		},
		{
			desc: "redis_7_2_alpine",
			sections: []sectionFixture{
				{name: ".rodata", fixture: "testdata/redis-server.rodata"},
			},
			scanPath:    "usr/local/bin/redis-server",
			wantName:    "redis",
			wantVersion: "7.2.17",
			wantVendor:  "redis",
			wantProduct: "redis",
			wantPURL:    "pkg:generic/redis/redis@7.2.17",
		},
		{
			desc: "memcached_alpine",
			sections: []sectionFixture{
				{name: ".rodata", fixture: "testdata/memcached.rodata"},
			},
			scanPath:    "usr/bin/memcached",
			wantName:    "memcached",
			wantVersion: "1.6.46",
			wantVendor:  "memcached",
			wantProduct: "memcached",
			wantPURL:    "pkg:generic/memcached/memcached@1.6.46",
		},
		{
			desc: "haproxy_alpine",
			sections: []sectionFixture{
				{name: ".rodata", fixture: "testdata/haproxy.rodata"},
				{name: ".data", fixture: "testdata/haproxy.data"},
			},
			scanPath:    "usr/local/sbin/haproxy",
			wantName:    "haproxy",
			wantVersion: "3.5.0",
			wantVendor:  "haproxy",
			wantProduct: "haproxy",
			wantPURL:    "pkg:generic/haproxy/haproxy@3.5.0",
		},
		{
			desc: "fluent_bit",
			sections: []sectionFixture{
				{name: ".rodata", fixture: "testdata/fluent-bit.rodata"},
			},
			scanPath:    "fluent-bit/bin/fluent-bit",
			wantName:    "fluent_bit",
			wantVersion: "5.2.1",
			wantVendor:  "treasuredata",
			wantProduct: "fluent_bit",
			wantPURL:    "pkg:generic/treasuredata/fluent_bit@5.2.1",
		},
		{
			desc: "valkey_named_redis_server_excluded",
			sections: []sectionFixture{
				{name: ".rodata", fixture: "testdata/valkey-redis-server.rodata"},
			},
			scanPath: "usr/local/bin/redis-server",
		},
		{
			desc: "openresty_named_nginx_excluded",
			sections: []sectionFixture{
				{name: ".rodata", fixture: "testdata/openresty-nginx.rodata"},
			},
			scanPath: "usr/sbin/nginx",
		},
	}

	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			elfBytes := buildFixtureELF(t, tc.sections)
			got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
				Path:   tc.scanPath,
				Info:   fakeFileInfo{name: filepath.Base(tc.scanPath), size: int64(len(elfBytes)), mode: 0o755},
				Reader: bytes.NewReader(elfBytes),
			})
			if err != nil {
				t.Fatalf("Extract(%q) unexpected error: %v", tc.scanPath, err)
			}

			if tc.wantVersion == "" {
				if len(got.Packages) != 0 {
					t.Fatalf("Extract(%q) = %+v, want 0 packages", tc.scanPath, got.Packages)
				}
				return
			}

			wantPkgs := []*extractor.Package{
				{
					Name:     tc.wantName,
					Version:  tc.wantVersion,
					PURLType: purl.TypeGeneric,
					Location: extractor.LocationFromPath(tc.scanPath),
					Metadata: &elfbinarymeta.Metadata{
						Vendor:  tc.wantVendor,
						Product: tc.wantProduct,
					},
				},
			}
			if diff := cmp.Diff(wantPkgs, got.Packages); diff != "" {
				t.Fatalf("Extract(%q) packages diff (-want +got):\n%s", tc.scanPath, diff)
			}
			if gotPURL := got.Packages[0].PURL().String(); gotPURL != tc.wantPURL {
				t.Errorf("Extract(%q) PURL = %q, want %q", tc.scanPath, gotPURL, tc.wantPURL)
			}
		})
	}
}

// TestExtract_OversizedUpstreamFamilies exercises Chrome (~200 MiB) and Envoy
// (~100 MiB) extraction paths that cannot be checked into testdata/ due to the
// 100 MiB repository file-size limit.
func TestExtract_OversizedUpstreamFamilies(t *testing.T) {
	tests := []struct {
		desc        string
		path        string
		elfType     elf.Type
		rodata      []byte
		wantName    string
		wantVersion string // empty means expect 0 packages
		wantVendor  string
		wantProduct string
		wantPURL    string
	}{
		{
			desc:        "chrome_anchored_et_dyn",
			path:        "opt/google/chrome/chrome",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00Mozilla/5.0 Chrome/131.0.6778.85 Safari/537.36\x00"),
			wantName:    "chrome",
			wantVersion: "131.0.6778.85",
			wantVendor:  "google",
			wantProduct: "chrome",
			wantPURL:    "pkg:generic/google/chrome@131.0.6778.85",
		},
		{
			desc:        "chrome_fallback_nul_delimited_product_version",
			path:        "home/dev/.cache/puppeteer/chrome/linux-159.0.8154.58/chrome-linux64/chrome",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00Google Chrome\x00159.0.8154.58\x00153.0.8010.0\x00159.0.8154.58\x00Chromium\x00"),
			wantName:    "chrome",
			wantVersion: "159.0.8154.58",
			wantVendor:  "google",
			wantProduct: "chrome",
			wantPURL:    "pkg:generic/google/chrome@159.0.8154.58",
		},
		{
			desc:        "chrome_headless_shell",
			path:        "root/.cache/ms-playwright/chromium-1140/chrome-headless-shell",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00HeadlessChrome/133.0.6943.53\x00"),
			wantName:    "chrome",
			wantVersion: "133.0.6943.53",
			wantVendor:  "google",
			wantProduct: "chrome",
			wantPURL:    "pkg:generic/google/chrome@133.0.6943.53",
		},
		{
			desc:        "chromedriver_binary",
			path:        "usr/local/bin/chromedriver",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00ChromeDriver 131.0.6778.85 (abcd1234)\x00"),
			wantName:    "chrome",
			wantVersion: "131.0.6778.85",
			wantVendor:  "google",
			wantProduct: "chrome",
			wantPURL:    "pkg:generic/google/chrome@131.0.6778.85",
		},
		{
			desc:        "envoy_scm_version_info",
			path:        "usr/local/bin/envoy",
			elfType:     elf.ET_EXEC,
			rodata:      []byte("\x000123456789abcdef0123456789abcdef01234567/1.30.10/Clean/RELEASE/BoringSSL\x00"),
			wantName:    "envoy",
			wantVersion: "1.30.10",
			wantVendor:  "envoyproxy",
			wantProduct: "envoy",
			wantPURL:    "pkg:generic/envoyproxy/envoy@1.30.10",
		},
		{
			desc:    "envoy_split_rodata_bazel_with_bundled_lib_decoys",
			path:    "usr/local/bin/envoy",
			elfType: elf.ET_DYN,
			rodata: []byte(
				"50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x00" +
					"OpenSSL 3.0.12\x001.2.13\x001.6.40\x001.14.9\x00" +
					"54.0.0\x001.0.0\x00envoy.filters.http.router\x001.39.2\x00",
			),
			wantName:    "envoy",
			wantVersion: "1.39.2",
			wantVendor:  "envoyproxy",
			wantProduct: "envoy",
			wantPURL:    "pkg:generic/envoyproxy/envoy@1.39.2",
		},
		{
			desc:    "envoy_missing_scm_revision_marker_rejected",
			path:    "usr/local/bin/envoy",
			elfType: elf.ET_DYN,
			rodata:  []byte("\x00envoy.filters.http.router\x0054.0.0\x001.0.0\x001.39.2\x00"),
		},
		{
			desc:    "envoy_missing_envoy_prefix_marker_rejected",
			path:    "usr/local/bin/envoy",
			elfType: elf.ET_DYN,
			rodata:  []byte("50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x001.39.2\x00"),
		},
		{
			desc:    "envoy_fallback_rejects_bundled_libs_only",
			path:    "usr/local/bin/envoy",
			elfType: elf.ET_DYN,
			rodata: []byte(
				"50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x00envoy.core\x00" +
					"54.0.0\x001.0.0\x001.2.13\x001.6.40\x001.14.9\x00",
			),
		},
	}

	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			elfBytes := buildSyntheticELF64(t, tc.elfType, true, tc.rodata)
			got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
				Path:   tc.path,
				Info:   fakeFileInfo{name: filepath.Base(tc.path), size: int64(len(elfBytes)), mode: 0o755},
				Reader: bytes.NewReader(elfBytes),
			})
			if err != nil {
				t.Fatalf("Extract(%q) unexpected error: %v", tc.path, err)
			}
			if tc.wantVersion == "" {
				if len(got.Packages) != 0 {
					t.Fatalf("Extract(%q) = %+v, want 0 packages", tc.path, got.Packages)
				}
				return
			}
			wantPkgs := []*extractor.Package{
				{
					Name:     tc.wantName,
					Version:  tc.wantVersion,
					PURLType: purl.TypeGeneric,
					Location: extractor.LocationFromPath(tc.path),
					Metadata: &elfbinarymeta.Metadata{
						Vendor:  tc.wantVendor,
						Product: tc.wantProduct,
					},
				},
			}
			if diff := cmp.Diff(wantPkgs, got.Packages); diff != "" {
				t.Fatalf("Extract(%q) packages diff (-want +got):\n%s", tc.path, diff)
			}
			if gotPURL := got.Packages[0].PURL().String(); gotPURL != tc.wantPURL {
				t.Errorf("Extract(%q) PURL = %q, want %q", tc.path, gotPURL, tc.wantPURL)
			}
		})
	}
}

func TestExtract_ChunkBoundarySpanning(t *testing.T) {
	const chunkSize = 64 * 1024

	tests := []struct {
		desc        string
		path        string
		rodata      []byte
		wantVersion string // empty means expect 0 packages
	}{
		{
			desc: "nginx_spanning_64kb_boundary",
			path: "usr/sbin/nginx",
			rodata: func() []byte {
				b := bytes.Repeat([]byte("A"), chunkSize-5)
				b = append(b, []byte("\x00nginx/1.27.3\x00")...)
				b = append(b, bytes.Repeat([]byte("B"), 4096)...)
				return b
			}(),
			wantVersion: "1.27.3",
		},
		{
			desc: "envoy_spanning_64kb_boundary",
			path: "usr/local/bin/envoy",
			rodata: func() []byte {
				b := bytes.Repeat([]byte("X"), chunkSize-25)
				b = append(b, []byte("\x000123456789abcdef0123456789abcdef01234567/1.32.4/Clean/RELEASE/BoringSSL\x00")...)
				b = append(b, bytes.Repeat([]byte("Y"), 1024)...)
				return b
			}(),
			wantVersion: "1.32.4",
		},
		{
			desc: "chrome_nul_delimited_spanning_64kb_boundary",
			path: "opt/google/chrome/chrome",
			rodata: func() []byte {
				b := bytes.Repeat([]byte("Z"), chunkSize-7)
				b = append(b, []byte("\x00131.0.6778.85\x00")...)
				b = append(b, bytes.Repeat([]byte("W"), 2048)...)
				b = append(b, []byte("\x00Chromium\x00")...)
				return b
			}(),
			wantVersion: "131.0.6778.85",
		},
		{
			desc: "nginx_exclude_marker_spanning_64kb_boundary",
			path: "usr/sbin/nginx",
			rodata: func() []byte {
				head := []byte("\x00nginx/1.25.5\x00")
				b := append([]byte(nil), head...)
				b = append(b, bytes.Repeat([]byte("A"), chunkSize-len(head)-4)...)
				b = append(b, []byte("OpenResty\x00")...)
				b = append(b, bytes.Repeat([]byte("B"), 1024)...)
				return b
			}(),
		},
	}

	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, tc.rodata)
			input := &filesystem.ScanInput{
				Path:   tc.path,
				Info:   fakeFileInfo{name: filepath.Base(tc.path), size: int64(len(elfBytes)), mode: 0o755},
				Reader: bytes.NewReader(elfBytes),
			}
			got, err := extr.Extract(t.Context(), input)
			if err != nil {
				t.Fatalf("Extract(%q) unexpected error: %v", tc.path, err)
			}
			if tc.wantVersion == "" {
				if len(got.Packages) != 0 {
					t.Fatalf("Extract(%q) = %+v, want 0 packages", tc.path, got.Packages)
				}
				return
			}
			if len(got.Packages) != 1 || got.Packages[0].Version != tc.wantVersion {
				t.Fatalf("Extract(%q) got packages %+v, want single package with version %q", tc.path, got.Packages, tc.wantVersion)
			}
		})
	}
}

func TestExtract_NegativeAndEdgeCases(t *testing.T) {
	tests := []struct {
		desc    string
		path    string
		content []byte
	}{
		{
			desc:    "shell_wrapper_script_with_version_text",
			path:    "usr/bin/chromium-browser",
			content: []byte("#!/bin/sh\n# Chrome/131.0.6778.85\nexec /opt/google/chrome/chrome \"$@\"\n"),
		},
		{
			desc:    "empty_file",
			path:    "usr/sbin/nginx",
			content: []byte{},
		},
		{
			desc:    "short_non_elf_file",
			path:    "usr/sbin/nginx",
			content: []byte("abc"),
		},
		{
			desc:    "corrupt_elf_header",
			path:    "usr/sbin/nginx",
			content: []byte("\x7fELFcorrupt-header-data-nginx/1.25.5"),
		},
		{
			desc:    "et_rel_object_file_ignored",
			path:    "usr/sbin/nginx",
			content: buildSyntheticELF64(t, elf.ET_REL, true, []byte("\x00nginx/1.25.5\x00")),
		},
		{
			desc:    "elf_missing_rodata",
			path:    "usr/sbin/nginx",
			content: buildSyntheticELF64(t, elf.ET_DYN, false, nil),
		},
		{
			desc:    "chrome_without_identity_marker_rejected",
			path:    "usr/local/bin/chrome",
			content: buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00131.0.6778.85\x00unrelated binary\x00")),
		},
		{
			desc:    "elf_with_no_matching_version",
			path:    "usr/bin/memcached",
			content: buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00hello world\x00no version here\x00")),
		},
		{
			desc:    "unrecognized_basename",
			path:    "usr/sbin/mysqld",
			content: buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00nginx/1.25.5\x00")),
		},
	}

	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			input := &filesystem.ScanInput{
				Path:   tc.path,
				Info:   fakeFileInfo{name: filepath.Base(tc.path), size: int64(len(tc.content)), mode: 0o755},
				Reader: bytes.NewReader(tc.content),
			}
			got, err := extr.Extract(t.Context(), input)
			if err != nil {
				t.Fatalf("Extract(%q) returned unexpected error: %v", tc.path, err)
			}
			if len(got.Packages) != 0 {
				t.Errorf("Extract(%q) = %+v, want 0 packages", tc.path, got.Packages)
			}
		})
	}
}

type countingStreamReader struct {
	r    io.Reader
	read int64
}

func (c *countingStreamReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += int64(n)
	return n, err
}

func TestExtract_NonReaderAtSucceeds(t *testing.T) {
	memcachedBytes := buildFixtureELF(t, []sectionFixture{
		{name: ".rodata", fixture: "testdata/memcached.rodata"},
	})
	script := append([]byte("#!/bin/sh\n"), bytes.Repeat([]byte("A"), 128*1024)...)
	wantMemcached := []*extractor.Package{
		{
			Name:     "memcached",
			Version:  "1.6.46",
			PURLType: purl.TypeGeneric,
			Location: extractor.LocationFromPath("usr/bin/memcached"),
			Metadata: &elfbinarymeta.Metadata{
				Vendor:  "memcached",
				Product: "memcached",
			},
		},
	}

	testCases := []struct {
		name     string
		path     string
		data     []byte
		wantPkgs []*extractor.Package
	}{
		{
			name:     "elf_stream_extracts_package",
			path:     "usr/bin/memcached",
			data:     memcachedBytes,
			wantPkgs: wantMemcached,
		},
		{
			name: "non_elf_stream_returns_empty",
			path: "usr/bin/chromium-browser",
			data: script,
		},
	}

	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			t.Setenv("TMPDIR", tmpDir)

			input := &filesystem.ScanInput{
				Path:   tc.path,
				Info:   fakeFileInfo{name: filepath.Base(tc.path), size: int64(len(tc.data)), mode: 0o755},
				Reader: struct{ io.Reader }{bytes.NewReader(tc.data)},
			}

			got, err := extr.Extract(t.Context(), input)
			if err != nil {
				t.Fatalf("Extract(%q) unexpected error: %v", tc.path, err)
			}
			if diff := cmp.Diff(tc.wantPkgs, got.Packages); diff != "" {
				t.Errorf("Extract(%q) packages diff (-want +got):\n%s", tc.path, diff)
			}
			entries, readErr := os.ReadDir(tmpDir)
			if readErr != nil {
				t.Fatalf("os.ReadDir(%q): %v", tmpDir, readErr)
			}
			if len(entries) != 0 {
				t.Errorf("Extract(%q) created %d temp files in %q, want 0", tc.path, len(entries), tmpDir)
			}
		})
	}
}

func TestExtract_NonReaderAtBounds(t *testing.T) {
	elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00nginx/1.27.4\x00"))
	elfLen := int64(len(elfBytes))

	t.Run("non_elf_oversized_fast_reject_reads_only_magic", func(t *testing.T) {
		extr, err := elfbinary.New(&cpb.PluginConfig{MaxFileSizeBytes: 64})
		if err != nil {
			t.Fatalf("elfbinary.New: %v", err)
		}
		payload := append([]byte("MZ\x00\x00"), bytes.Repeat([]byte("A"), 1024)...)
		cr := &countingStreamReader{r: bytes.NewReader(payload)}

		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(payload)), mode: 0o755},
			Reader: cr,
		})
		if err != nil {
			t.Fatalf("Extract non-ELF stream unexpected error: %v", err)
		}
		if len(got.Packages) != 0 {
			t.Errorf("Extract non-ELF stream = %+v, want 0 packages", got.Packages)
		}
		if cr.read != 4 {
			t.Errorf("Extract non-ELF stream read %d bytes, want 4", cr.read)
		}
	})

	t.Run("short_streams_under_4_bytes_return_empty", func(t *testing.T) {
		extr, err := elfbinary.New(&cpb.PluginConfig{MaxFileSizeBytes: 64})
		if err != nil {
			t.Fatalf("elfbinary.New: %v", err)
		}
		for _, payload := range [][]byte{{}, []byte("a"), []byte("\x7fEL")} {
			cr := &countingStreamReader{r: bytes.NewReader(payload)}
			got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
				Path:   "usr/sbin/nginx",
				Info:   fakeFileInfo{name: "nginx", size: int64(len(payload)), mode: 0o755},
				Reader: cr,
			})
			if err != nil {
				t.Fatalf("Extract short stream (%q) unexpected error: %v", payload, err)
			}
			if len(got.Packages) != 0 {
				t.Errorf("Extract short stream (%q) = %+v, want 0 packages", payload, got.Packages)
			}
		}
	})

	t.Run("elf_stream_exceeding_max_file_size_returns_memory_limit_error", func(t *testing.T) {
		const limit int64 = 64
		extr, err := elfbinary.New(&cpb.PluginConfig{MaxFileSizeBytes: limit})
		if err != nil {
			t.Fatalf("elfbinary.New: %v", err)
		}
		cr := &countingStreamReader{r: bytes.NewReader(elfBytes)}

		_, err = extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: elfLen, mode: 0o755},
			Reader: cr,
		})
		if !errors.Is(err, filesystem.ErrExtractorMemoryLimitExceeded) {
			t.Fatalf("Extract oversized ELF stream error = %v, want %v", err, filesystem.ErrExtractorMemoryLimitExceeded)
		}
		if cr.read > limit+1 {
			t.Errorf("Extract oversized ELF stream read %d bytes, want <= %d", cr.read, limit+1)
		}
	})

	t.Run("elf_stream_exact_max_file_size_succeeds", func(t *testing.T) {
		extr, err := elfbinary.New(&cpb.PluginConfig{MaxFileSizeBytes: elfLen})
		if err != nil {
			t.Fatalf("elfbinary.New: %v", err)
		}
		cr := &countingStreamReader{r: bytes.NewReader(elfBytes)}

		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: elfLen, mode: 0o755},
			Reader: cr,
		})
		if err != nil {
			t.Fatalf("Extract exact-limit ELF stream unexpected error: %v", err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Version != "1.27.4" {
			t.Fatalf("Extract exact-limit ELF stream got %+v, want nginx@1.27.4", got.Packages)
		}
	})

	t.Run("elf_stream_limit_under_magic_size_returns_memory_limit_error", func(t *testing.T) {
		extr, err := elfbinary.New(&cpb.PluginConfig{MaxFileSizeBytes: 3})
		if err != nil {
			t.Fatalf("elfbinary.New: %v", err)
		}
		cr := &countingStreamReader{r: bytes.NewReader(elfBytes)}

		_, err = extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: elfLen, mode: 0o755},
			Reader: cr,
		})
		if !errors.Is(err, filesystem.ErrExtractorMemoryLimitExceeded) {
			t.Fatalf("Extract ELF stream with limit=3 error = %v, want %v", err, filesystem.ErrExtractorMemoryLimitExceeded)
		}
	})

	t.Run("reader_at_skips_redundant_max_file_size_check", func(t *testing.T) {
		extr, err := elfbinary.New(&cpb.PluginConfig{MaxFileSizeBytes: 64})
		if err != nil {
			t.Fatalf("elfbinary.New: %v", err)
		}

		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: elfLen, mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract ReaderAt unexpected error: %v", err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Version != "1.27.4" {
			t.Fatalf("Extract ReaderAt got %+v, want nginx@1.27.4", got.Packages)
		}
	})
}

func TestExtract_ContextCancelled(t *testing.T) {
	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}
	elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, bytes.Repeat([]byte("A"), 256*1024))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	input := &filesystem.ScanInput{
		Path:   "usr/sbin/nginx",
		Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
		Reader: bytes.NewReader(elfBytes),
	}
	_, err = extr.Extract(ctx, input)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Extract with canceled context error = %v, want %v", err, context.Canceled)
	}
}

func TestStandaloneOSDuplicateIntegration(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skipf("Test skipped, OS unsupported: %v", runtime.GOOS)
	}

	nginxBytes := buildFixtureELF(t, []sectionFixture{
		{name: ".rodata", fixture: "testdata/nginx.rodata"},
	})
	memcachedBytes := buildFixtureELF(t, []sectionFixture{
		{name: ".rodata", fixture: "testdata/memcached.rodata"},
	})

	root := t.TempDir()
	writeFile := func(relPath string, data []byte, mode fs.FileMode) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("MkdirAll(%q): %v", full, err)
		}
		if err := os.WriteFile(full, data, mode); err != nil {
			t.Fatalf("WriteFile(%q): %v", full, err)
		}
	}

	writeFile("etc/os-release", []byte("ID=debian\nVERSION_ID=\"12\"\n"), 0o644)
	writeFile("var/lib/dpkg/status", []byte(
		"Package: nginx\n"+
			"Status: install ok installed\n"+
			"Architecture: amd64\n"+
			"Version: 1.31.11-1\n\n",
	), 0o644)
	writeFile("var/lib/dpkg/info/nginx.list", []byte("/usr/sbin/nginx\n"), 0o644)

	// Non-executable mode on nginx also verifies non-+x file support end-to-end.
	writeFile("usr/sbin/nginx", nginxBytes, 0o644)
	writeFile("usr/local/bin/memcached", memcachedBytes, 0o755)

	elfExtr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}
	dpkgExtractor, err := dpkgextr.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("dpkgextr.New: %v", err)
	}
	dpkgDupAnno, err := dpkg.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("dpkg.New: %v", err)
	}

	res := scalibr.New().Scan(t.Context(), &scalibr.ScanConfig{
		ScanRoots: scalibrfs.RealFSScanRoots(root),
		Plugins: []plugin.Plugin{
			elfExtr,
			dpkgExtractor,
			dpkgDupAnno,
		},
		Capabilities: &plugin.Capabilities{
			OS: plugin.OSLinux,
		},
	})
	if res.Status.Status != plugin.ScanStatusSucceeded {
		t.Fatalf("scalibr.Scan status = %v (reason=%q), want Succeeded", res.Status.Status, res.Status.FailureReason)
	}

	var nginxPkg, memcachedPkg *extractor.Package
	for _, pkg := range res.Inventory.Packages {
		loc := pkg.Location.Descriptor.PathOrEmpty()
		switch loc {
		case "usr/sbin/nginx":
			nginxPkg = pkg
		case "usr/local/bin/memcached":
			memcachedPkg = pkg
		}
	}

	if nginxPkg == nil {
		t.Fatal("expected misc/elfbinary package at usr/sbin/nginx, got nil")
	}
	wantSignals := []*vex.PackageExploitabilitySignal{
		{
			Plugin:          dpkg.Name,
			Justification:   vex.ComponentNotPresent,
			MatchesAllVulns: true,
		},
	}
	if diff := cmp.Diff(wantSignals, nginxPkg.ExploitabilitySignals, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("OS-owned nginx ExploitabilitySignals diff (-want +got):\n%s", diff)
	}

	if memcachedPkg == nil {
		t.Fatal("expected misc/elfbinary package at usr/local/bin/memcached, got nil")
	}
	if len(memcachedPkg.ExploitabilitySignals) != 0 {
		t.Errorf("unmanaged memcached ExploitabilitySignals = %+v, want empty", memcachedPkg.ExploitabilitySignals)
	}
	if memcachedPkg.PURL().String() != "pkg:generic/memcached/memcached@1.6.46" {
		t.Errorf("unmanaged memcached PURL = %q, want %q", memcachedPkg.PURL().String(), "pkg:generic/memcached/memcached@1.6.46")
	}
}

func TestExtract_LargeRodataBoundedHeap(t *testing.T) {
	// Construct a 16 MiB .rodata ELF where the version sits near the end,
	// forcing the full sliding-window scan without early exit.
	rodata := make([]byte, 16*units.MiB)
	copy(rodata[len(rodata)-64:], []byte("\x00nginx/1.27.4\x00"))
	elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, rodata)

	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	input := &filesystem.ScanInput{
		Path:   "usr/sbin/nginx",
		Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
		Reader: bytes.NewReader(elfBytes),
	}
	got, err := extr.Extract(t.Context(), input)
	if err != nil {
		t.Fatalf("Extract large .rodata failed: %v", err)
	}

	runtime.ReadMemStats(&after)
	if len(got.Packages) != 1 || got.Packages[0].Version != "1.27.4" {
		t.Fatalf("Extract large .rodata got %+v, want nginx@1.27.4", got.Packages)
	}
	if after.TotalAlloc > before.TotalAlloc {
		allocDelta := after.TotalAlloc - before.TotalAlloc
		if allocDelta >= uint64(16*units.MiB) {
			t.Errorf("Extract 16 MiB .rodata allocated %d bytes, want < %d bytes", allocDelta, 16*units.MiB)
		}
	}
}

func buildSyntheticELF32(t *testing.T, rodata []byte) []byte {
	t.Helper()

	var shstrtab []byte
	shstrtab = append(shstrtab, 0)
	shstrtabNameOff := uint32(len(shstrtab))
	shstrtab = append(shstrtab, []byte(".shstrtab\x00")...)
	rodataNameOff := uint32(len(shstrtab))
	shstrtab = append(shstrtab, []byte(".rodata\x00")...)

	const ehdrSize = 52
	const shdrSize = 40

	buf := bytes.NewBuffer(make([]byte, 0, ehdrSize+len(shstrtab)+len(rodata)+3*shdrSize))
	buf.Write(make([]byte, ehdrSize))

	shstrtabOff := uint32(buf.Len())
	buf.Write(shstrtab)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	rodataOff := uint32(buf.Len())
	buf.Write(rodata)
	for buf.Len()%4 != 0 {
		buf.WriteByte(0)
	}
	shoff := uint32(buf.Len())

	sections := []elf.Section32{
		{},
		{
			Name:      shstrtabNameOff,
			Type:      uint32(elf.SHT_STRTAB),
			Off:       shstrtabOff,
			Size:      uint32(len(shstrtab)),
			Addralign: 1,
		},
		{
			Name:      rodataNameOff,
			Type:      uint32(elf.SHT_PROGBITS),
			Flags:     uint32(elf.SHF_ALLOC),
			Off:       rodataOff,
			Size:      uint32(len(rodata)),
			Addralign: 4,
		},
	}
	for _, sec := range sections {
		if err := binary.Write(buf, binary.LittleEndian, sec); err != nil {
			t.Fatalf("binary.Write ELF32 section: %v", err)
		}
	}

	out := buf.Bytes()
	ehdr := elf.Header32{
		Ident: [elf.EI_NIDENT]byte{
			elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3],
			byte(elf.ELFCLASS32),
			byte(elf.ELFDATA2LSB),
			byte(elf.EV_CURRENT),
			byte(elf.ELFOSABI_NONE),
		},
		Type:      uint16(elf.ET_DYN),
		Machine:   uint16(elf.EM_386),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     shoff,
		Ehsize:    ehdrSize,
		Shentsize: shdrSize,
		Shnum:     uint16(len(sections)),
		Shstrndx:  1,
	}
	hdrBuf := bytes.NewBuffer(make([]byte, 0, ehdrSize))
	if err := binary.Write(hdrBuf, binary.LittleEndian, ehdr); err != nil {
		t.Fatalf("binary.Write ELF32 header: %v", err)
	}
	copy(out[:ehdrSize], hdrBuf.Bytes())
	return out
}

func buildSyntheticELF64BigEndian(t *testing.T, rodata []byte) []byte {
	t.Helper()

	var shstrtab []byte
	shstrtab = append(shstrtab, 0)
	shstrtabNameOff := uint32(len(shstrtab))
	shstrtab = append(shstrtab, []byte(".shstrtab\x00")...)
	rodataNameOff := uint32(len(shstrtab))
	shstrtab = append(shstrtab, []byte(".rodata\x00")...)

	const ehdrSize = 64
	const shdrSize = 64

	buf := bytes.NewBuffer(make([]byte, 0, ehdrSize+len(shstrtab)+len(rodata)+3*shdrSize))
	buf.Write(make([]byte, ehdrSize))

	shstrtabOff := uint64(buf.Len())
	buf.Write(shstrtab)
	for buf.Len()%8 != 0 {
		buf.WriteByte(0)
	}
	rodataOff := uint64(buf.Len())
	buf.Write(rodata)
	for buf.Len()%8 != 0 {
		buf.WriteByte(0)
	}
	shoff := uint64(buf.Len())

	sections := []elf.Section64{
		{},
		{
			Name:      shstrtabNameOff,
			Type:      uint32(elf.SHT_STRTAB),
			Off:       shstrtabOff,
			Size:      uint64(len(shstrtab)),
			Addralign: 1,
		},
		{
			Name:      rodataNameOff,
			Type:      uint32(elf.SHT_PROGBITS),
			Flags:     uint64(elf.SHF_ALLOC),
			Off:       rodataOff,
			Size:      uint64(len(rodata)),
			Addralign: 8,
		},
	}
	for _, sec := range sections {
		if err := binary.Write(buf, binary.BigEndian, sec); err != nil {
			t.Fatalf("binary.Write BE ELF64 section: %v", err)
		}
	}

	out := buf.Bytes()
	ehdr := elf.Header64{
		Ident: [elf.EI_NIDENT]byte{
			elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3],
			byte(elf.ELFCLASS64),
			byte(elf.ELFDATA2MSB),
			byte(elf.EV_CURRENT),
			byte(elf.ELFOSABI_NONE),
		},
		Type:      uint16(elf.ET_EXEC),
		Machine:   uint16(elf.EM_S390),
		Version:   uint32(elf.EV_CURRENT),
		Shoff:     shoff,
		Ehsize:    ehdrSize,
		Shentsize: shdrSize,
		Shnum:     uint16(len(sections)),
		Shstrndx:  1,
	}
	hdrBuf := bytes.NewBuffer(make([]byte, 0, ehdrSize))
	if err := binary.Write(hdrBuf, binary.BigEndian, ehdr); err != nil {
		t.Fatalf("binary.Write BE ELF64 header: %v", err)
	}
	copy(out[:ehdrSize], hdrBuf.Bytes())
	return out
}

func TestExtract_UntrustedELFDefense(t *testing.T) {
	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	t.Run("compressed_data_section_rejected", func(t *testing.T) {
		elfBytes := buildSyntheticELF64WithSections(t, elf.ET_DYN, []syntheticSection{
			{
				name: ".rodata",
				data: []byte("\x00no version here\x00"),
			},
			{
				name:  ".data",
				flags: elf.SHF_ALLOC | elf.SHF_COMPRESSED,
				data:  []byte("\x00 version 2.8.33-21143c5, released 2026/11/26\x00"),
			},
		})
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/local/sbin/haproxy",
			Info:   fakeFileInfo{name: "haproxy", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract compressed .data returned unexpected error: %v", err)
		}
		if len(got.Packages) != 0 {
			t.Errorf("Extract compressed .data = %+v, want 0 packages", got.Packages)
		}
	})

	t.Run("elf32_little_endian_supported", func(t *testing.T) {
		elfBytes := buildSyntheticELF32(t, []byte("\x00nginx/1.26.2\x00"))
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract ELF32 failed: %v", err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Version != "1.26.2" {
			t.Fatalf("Extract ELF32 got %+v, want nginx@1.26.2", got.Packages)
		}
	})

	t.Run("elf64_big_endian_supported", func(t *testing.T) {
		elfBytes := buildSyntheticELF64BigEndian(t, []byte("\x00memcached 1.6.31\x00"))
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/bin/memcached",
			Info:   fakeFileInfo{name: "memcached", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract big-endian ELF64 failed: %v", err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Version != "1.6.31" {
			t.Fatalf("Extract big-endian ELF64 got %+v, want memcached@1.6.31", got.Packages)
		}
	})
}

func TestExtract_NilInputOrReader(t *testing.T) {
	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	t.Run("nil_input", func(t *testing.T) {
		if _, err := extr.Extract(t.Context(), nil); err == nil {
			t.Fatal("Extract(nil) returned nil error, want error")
		}
	})

	t.Run("nil_reader", func(t *testing.T) {
		if _, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path: "opt/google/chrome/chrome",
		}); err == nil {
			t.Fatal("Extract(nil Reader) returned nil error, want error")
		}
	})
}

func TestExtract_ChromeFallbackVersionsBounded(t *testing.T) {
	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	// Build a Chrome .rodata containing 4096 distinct NUL-delimited version
	// strings (filling the cap), then an extra occurrence of the first tracked
	// version (verifying tracked keys still increment at the cap), followed by
	// repeated occurrences of a 4097th higher version (which must be dropped).
	var rodata bytes.Buffer
	rodata.WriteString("\x00Chromium\x00")
	const capKeys = 4096
	for i := range capKeys {
		fmt.Fprintf(&rodata, "\x00100.0.%d.0\x00", 1000+i)
	}
	// Repeat an already-tracked version so its count becomes 2.
	rodata.WriteString("\x00100.0.1000.0\x00")
	// Add 5 occurrences of a higher version beyond the 4096-key cap.
	for range 5 {
		rodata.WriteString("\x00199.0.9999.99\x00")
	}

	elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, rodata.Bytes())
	got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
		Path:   "opt/google/chrome/chrome",
		Info:   fakeFileInfo{name: "chrome", size: int64(len(elfBytes)), mode: 0o755},
		Reader: bytes.NewReader(elfBytes),
	})
	if err != nil {
		t.Fatalf("Extract bounded fallback versions failed: %v", err)
	}
	if len(got.Packages) != 1 || got.Packages[0].Version != "100.0.1000.0" {
		t.Fatalf("Extract bounded fallback versions got %+v, want chrome@100.0.1000.0", got.Packages)
	}
}

func TestExtract_ChunkBoundaryAnchorsAndBounds(t *testing.T) {
	const (
		chunkSize   = 64 * 1024
		overlapSize = 256
	)

	extr, err := elfbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("elfbinary.New: %v", err)
	}

	t.Run("chrome_mid_version_split_at_64kb_not_truncated", func(t *testing.T) {
		// Place "\x00Chrome/131.0.6778.8" ending right at byte 65536 and "5\x00"
		// starting at byte 65536 so a naive '$' anchor on chunk 1 would
		// prematurely return "131.0.6778.8".
		prefix := "\x00Chrome/131.0.6778.8"
		rodata := bytes.Repeat([]byte("A"), chunkSize-len(prefix))
		rodata = append(rodata, []byte(prefix+"5\x00")...)
		rodata = append(rodata, bytes.Repeat([]byte("B"), 1024)...)

		elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, rodata)
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "opt/google/chrome/chrome",
			Info:   fakeFileInfo{name: "chrome", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract failed: %v", err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Version != "131.0.6778.85" {
			t.Fatalf("Extract got %+v, want chrome@131.0.6778.85 (not truncated)", got.Packages)
		}
	})

	t.Run("nginx_mid_version_split_at_64kb_not_truncated", func(t *testing.T) {
		// Place "\x00nginx/1.25.1" ending at byte 65536 and "5\x00" starting at
		// byte 65536 so chunk 1 must not prematurely match "1.25.1".
		prefix := "\x00nginx/1.25.1"
		rodata := bytes.Repeat([]byte("A"), chunkSize-len(prefix))
		rodata = append(rodata, []byte(prefix+"5\x00")...)
		rodata = append(rodata, bytes.Repeat([]byte("B"), 1024)...)

		elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, rodata)
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract failed: %v", err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Version != "1.25.15" {
			t.Fatalf("Extract got %+v, want nginx@1.25.15 (not truncated)", got.Packages)
		}
	})

	t.Run("prefixed_identifier_at_overlap_start_not_matched", func(t *testing.T) {
		// Align "custom_nginx/1.25.5\x00" so "nginx/1.25.5" starts right at
		// .rodata offset (chunkSize - overlapSize), which becomes window[0] on
		// chunk 2. A naive '^' anchor on chunk 2 would spuriously match it.
		prefix := "custom_"
		targetOffset := chunkSize - overlapSize
		rodata := bytes.Repeat([]byte("A"), targetOffset-len(prefix))
		rodata = append(rodata, []byte(prefix+"nginx/1.25.5\x00")...)
		rodata = append(rodata, bytes.Repeat([]byte("B"), 4096)...)

		elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, rodata)
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract failed: %v", err)
		}
		if len(got.Packages) != 0 {
			t.Fatalf("Extract got %+v, want 0 packages for prefixed identifier at overlap boundary", got.Packages)
		}
	})

	t.Run("version_at_exact_rodata_start_and_eof_without_nuls", func(t *testing.T) {
		elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, []byte("nginx/1.25.5"))
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract failed: %v", err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Version != "1.25.5" {
			t.Fatalf("Extract got %+v, want nginx@1.25.5", got.Packages)
		}
	})

	t.Run("version_at_exact_64kb_eof_without_trailing_nul", func(t *testing.T) {
		banner := "\x00nginx/1.27.4"
		rodata := bytes.Repeat([]byte("A"), chunkSize-len(banner))
		rodata = append(rodata, []byte(banner)...)

		elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, rodata)
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract failed: %v", err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Version != "1.27.4" {
			t.Fatalf("Extract got %+v, want nginx@1.27.4", got.Packages)
		}
	})

	t.Run("chrome_overlong_minor_version_rejected", func(t *testing.T) {
		rodata := []byte("\x00Chromium\x00131.00000000000000000000.6778.85\x00")
		elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, rodata)
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "opt/google/chrome/chrome",
			Info:   fakeFileInfo{name: "chrome", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract failed: %v", err)
		}
		if len(got.Packages) != 0 {
			t.Fatalf("Extract got %+v, want 0 packages for overlong Chrome minor version", got.Packages)
		}
	})
}
