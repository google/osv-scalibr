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

package cppbinary_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	scalibr "github.com/google/osv-scalibr"
	"github.com/google/osv-scalibr/annotator/osduplicate/dpkg"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/units"
	"github.com/google/osv-scalibr/extractor/filesystem/misc/cppbinary"
	cppbinarymeta "github.com/google/osv-scalibr/extractor/filesystem/misc/cppbinary/metadata"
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
// little-endian ELF binary with the specified sections.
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
	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
	}
	if extr.Name() != "misc/cppbinary" {
		t.Errorf("Name() = %q, want %q", extr.Name(), "misc/cppbinary")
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
						Config: &cpb.PluginSpecificConfig_CppBinary{
							CppBinary: &cpb.CppBinaryConfig{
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
			extr, err := cppbinary.New(tc.cfg)
			if err != nil {
				t.Fatalf("cppbinary.New: %v", err)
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
	raw, err := cppbinary.New(&cpb.PluginConfig{MaxFileSizeBytes: 1024})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
	}
	extr := raw.(*cppbinary.Extractor)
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

func TestExtract_AllPhase1Families(t *testing.T) {
	tests := []struct {
		desc        string
		path        string
		elfType     elf.Type
		rodata      []byte
		wantName    string
		wantVersion string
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
			desc:        "chrome_puppeteer_cache_nul_delimited_product_version",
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
			desc:        "chromium_et_exec",
			path:        "usr/bin/chromium",
			elfType:     elf.ET_EXEC,
			rodata:      []byte("\x00Chromium 130.0.6723.91\x00"),
			wantName:    "chrome",
			wantVersion: "130.0.6723.91",
			wantVendor:  "google",
			wantProduct: "chrome",
			wantPURL:    "pkg:generic/google/chrome@130.0.6723.91",
		},
		{
			desc:        "chromium_browser_binary",
			path:        "usr/lib/chromium-browser/chromium-browser",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00Google Chrome 132.0.6834.110\x00"),
			wantName:    "chrome",
			wantVersion: "132.0.6834.110",
			wantVendor:  "google",
			wantProduct: "chrome",
			wantPURL:    "pkg:generic/google/chrome@132.0.6834.110",
		},
		{
			desc:        "chrome_headless_shell_playwright",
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
			desc:        "headless_shell_vendored_gob",
			path:        "third_party/browsers/linux/headless_shell",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00HeadlessChrome/134.0.6998.35\x00"),
			wantName:    "chrome",
			wantVersion: "134.0.6998.35",
			wantVendor:  "google",
			wantProduct: "chrome",
			wantPURL:    "pkg:generic/google/chrome@134.0.6998.35",
		},
		{
			desc:        "headless_shell_hyphenated_chromedp",
			path:        "headless-shell/headless-shell",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00Chrome/\x00Chromium\x00153.0.8010.0\x00159.0.8154.59\x00"),
			wantName:    "chrome",
			wantVersion: "159.0.8154.59",
			wantVendor:  "google",
			wantProduct: "chrome",
			wantPURL:    "pkg:generic/google/chrome@159.0.8154.59",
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
			desc:        "envoy_banner_string",
			path:        "opt/istio/bin/envoy",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00envoy/1.31.2\x00"),
			wantName:    "envoy",
			wantVersion: "1.31.2",
			wantVendor:  "envoyproxy",
			wantProduct: "envoy",
			wantPURL:    "pkg:generic/envoyproxy/envoy@1.31.2",
		},
		{
			desc:        "redis_server_banner",
			path:        "usr/local/bin/redis-server",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00Redis server v=7.2.5 sha=00000000:0\x00"),
			wantName:    "redis",
			wantVersion: "7.2.5",
			wantVendor:  "redis",
			wantProduct: "redis",
			wantPURL:    "pkg:generic/redis/redis@7.2.5",
		},
		{
			desc:        "redis_server_info_field",
			path:        "opt/redis/redis-server",
			elfType:     elf.ET_EXEC,
			rodata:      []byte("\x00redis_version:7.4.1\x00"),
			wantName:    "redis",
			wantVersion: "7.4.1",
			wantVendor:  "redis",
			wantProduct: "redis",
			wantPURL:    "pkg:generic/redis/redis@7.4.1",
		},
		{
			desc:        "nginx_version",
			path:        "usr/sbin/nginx",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00nginx/1.25.5\x00"),
			wantName:    "nginx",
			wantVersion: "1.25.5",
			wantVendor:  "f5",
			wantProduct: "nginx",
			wantPURL:    "pkg:generic/f5/nginx@1.25.5",
		},
		{
			desc:        "haproxy_version_with_commit",
			path:        "usr/sbin/haproxy",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00HAProxy version 2.8.9-1a2b3c4 2024/04/05\x00"),
			wantName:    "haproxy",
			wantVersion: "2.8.9",
			wantVendor:  "haproxy",
			wantProduct: "haproxy",
			wantPURL:    "pkg:generic/haproxy/haproxy@2.8.9",
		},
		{
			desc:        "haproxy_legacy_hyphen_banner",
			path:        "opt/haproxy/haproxy",
			elfType:     elf.ET_EXEC,
			rodata:      []byte("\x00HA-Proxy version 2.4.22 2023/02/14\x00"),
			wantName:    "haproxy",
			wantVersion: "2.4.22",
			wantVendor:  "haproxy",
			wantProduct: "haproxy",
			wantPURL:    "pkg:generic/haproxy/haproxy@2.4.22",
		},
		{
			desc:        "fluent_bit_banner",
			path:        "fluent-bit/bin/fluent-bit",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00Fluent Bit v3.1.8\x00"),
			wantName:    "fluent_bit",
			wantVersion: "3.1.8",
			wantVendor:  "treasuredata",
			wantProduct: "fluent_bit",
			wantPURL:    "pkg:generic/treasuredata/fluent_bit@3.1.8",
		},
		{
			desc:        "memcached_package_string",
			path:        "usr/bin/memcached",
			elfType:     elf.ET_DYN,
			rodata:      []byte("\x00memcached 1.6.29\x00"),
			wantName:    "memcached",
			wantVersion: "1.6.29",
			wantVendor:  "memcached",
			wantProduct: "memcached",
			wantPURL:    "pkg:generic/memcached/memcached@1.6.29",
		},
	}

	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			elfBytes := buildSyntheticELF64(t, tc.elfType, true, tc.rodata)
			input := &filesystem.ScanInput{
				Path:   tc.path,
				Info:   fakeFileInfo{name: filepath.Base(tc.path), size: int64(len(elfBytes)), mode: 0o644},
				Reader: bytes.NewReader(elfBytes),
			}

			got, err := extr.Extract(t.Context(), input)
			if err != nil {
				t.Fatalf("Extract(%q) unexpected error: %v", tc.path, err)
			}

			wantPkgs := []*extractor.Package{
				{
					Name:     tc.wantName,
					Version:  tc.wantVersion,
					PURLType: purl.TypeGeneric,
					Location: extractor.LocationFromPath(tc.path),
					Metadata: &cppbinarymeta.Metadata{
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
		wantVersion string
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
	}

	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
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

	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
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

func TestExtract_NonReaderAtSucceeds(t *testing.T) {
	elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00envoy/1.30.10\x00"))
	script := append([]byte("#!/bin/sh\n"), bytes.Repeat([]byte("A"), 128*1024)...)
	wantEnvoy := []*extractor.Package{
		{
			Name:     "envoy",
			Version:  "1.30.10",
			PURLType: purl.TypeGeneric,
			Location: extractor.LocationFromPath("usr/local/bin/envoy"),
			Metadata: &cppbinarymeta.Metadata{
				Vendor:  "envoyproxy",
				Product: "envoy",
			},
		},
	}

	testCases := []struct {
		name          string
		path          string
		data          []byte
		includeInfo   bool
		maxFileSize   int64
		wantPkgs      []*extractor.Package
		wantErrSubstr string
		maxBytesRead  int
	}{
		{
			name:        "elf_stream_extracts_package",
			path:        "usr/local/bin/envoy",
			data:        elfBytes,
			includeInfo: true,
			wantPkgs:    wantEnvoy,
		},
		{
			name:        "non_elf_stream_returns_empty",
			path:        "usr/bin/chromium-browser",
			data:        script,
			includeInfo: true,
		},
		{
			name:          "oversized_stream_enforces_max_file_size_and_bounds_reads",
			path:          "usr/local/bin/envoy",
			data:          bytes.Repeat([]byte("A"), 4096),
			maxFileSize:   128,
			wantErrSubstr: "exceeds max file size",
			maxBytesRead:  129,
		},
		{
			name:         "exact_limit_stream_succeeds",
			path:         "usr/local/bin/envoy",
			data:         elfBytes,
			maxFileSize:  int64(len(elfBytes)),
			wantPkgs:     wantEnvoy,
			maxBytesRead: len(elfBytes),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			tmpDir := t.TempDir()
			t.Setenv("TMPDIR", tmpDir)

			cfg := &cpb.PluginConfig{}
			if tc.maxFileSize > 0 {
				cfg.PluginSpecific = []*cpb.PluginSpecificConfig{
					{
						Config: &cpb.PluginSpecificConfig_CppBinary{
							CppBinary: &cpb.CppBinaryConfig{MaxFileSizeBytes: tc.maxFileSize},
						},
					},
				}
			}
			extr, err := cppbinary.New(cfg)
			if err != nil {
				t.Fatalf("cppbinary.New: %v", err)
			}
			tr := &trackingReader{r: bytes.NewReader(tc.data)}
			input := &filesystem.ScanInput{Path: tc.path, Reader: tr}
			if tc.includeInfo {
				input.Info = fakeFileInfo{name: filepath.Base(tc.path), size: int64(len(tc.data)), mode: 0o755}
			}

			got, err := extr.Extract(t.Context(), input)
			if tc.wantErrSubstr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr) {
					t.Fatalf("Extract(%q) error = %v, want substring %q", tc.path, err, tc.wantErrSubstr)
				}
			} else if err != nil {
				t.Fatalf("Extract(%q) unexpected error: %v", tc.path, err)
			}
			if diff := cmp.Diff(tc.wantPkgs, got.Packages); diff != "" {
				t.Errorf("Extract(%q) packages diff (-want +got):\n%s", tc.path, diff)
			}
			if tc.maxBytesRead > 0 && tr.bytesRead > tc.maxBytesRead {
				t.Errorf("Extract(%q) read %d bytes, want <= %d", tc.path, tr.bytesRead, tc.maxBytesRead)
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

func TestExtract_ContextCancelled(t *testing.T) {
	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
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
		"Package: google-chrome-stable\n"+
			"Status: install ok installed\n"+
			"Architecture: amd64\n"+
			"Version: 131.0.6778.85-1\n\n",
	), 0o644)
	writeFile("var/lib/dpkg/info/google-chrome-stable.list", []byte("/opt/google/chrome/chrome\n"), 0o644)

	chromeELF := buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00Chrome/131.0.6778.85\x00"))
	envoyELF := buildSyntheticELF64(t, elf.ET_EXEC, true, []byte("\x00envoy/1.30.10\x00"))
	// Non-executable mode on chrome also verifies GoB/non-+x support end-to-end.
	writeFile("opt/google/chrome/chrome", chromeELF, 0o644)
	writeFile("usr/local/bin/envoy", envoyELF, 0o755)

	cppExtr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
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
			cppExtr,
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

	var chromePkg, envoyPkg *extractor.Package
	for _, pkg := range res.Inventory.Packages {
		loc := pkg.Location.Descriptor.PathOrEmpty()
		switch loc {
		case "opt/google/chrome/chrome":
			chromePkg = pkg
		case "usr/local/bin/envoy":
			envoyPkg = pkg
		}
	}

	if chromePkg == nil {
		t.Fatal("expected misc/cppbinary package at opt/google/chrome/chrome, got nil")
	}
	wantSignals := []*vex.PackageExploitabilitySignal{
		{
			Plugin:          dpkg.Name,
			Justification:   vex.ComponentNotPresent,
			MatchesAllVulns: true,
		},
	}
	if diff := cmp.Diff(wantSignals, chromePkg.ExploitabilitySignals, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("OS-owned chrome ExploitabilitySignals diff (-want +got):\n%s", diff)
	}

	if envoyPkg == nil {
		t.Fatal("expected misc/cppbinary package at usr/local/bin/envoy, got nil")
	}
	if len(envoyPkg.ExploitabilitySignals) != 0 {
		t.Errorf("unmanaged envoy ExploitabilitySignals = %+v, want empty", envoyPkg.ExploitabilitySignals)
	}
	if envoyPkg.PURL().String() != "pkg:generic/envoyproxy/envoy@1.30.10" {
		t.Errorf("unmanaged envoy PURL = %q, want %q", envoyPkg.PURL().String(), "pkg:generic/envoyproxy/envoy@1.30.10")
	}
}

func TestExtract_LargeRodataBoundedHeap(t *testing.T) {
	// Construct a 16 MiB .rodata ELF where the version sits near the end,
	// forcing the full sliding-window scan without early exit.
	rodata := make([]byte, 16*units.MiB)
	copy(rodata[len(rodata)-64:], []byte("\x00nginx/1.27.4\x00"))
	elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, rodata)

	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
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

type trackingReader struct {
	r         io.Reader
	bytesRead int
}

func (tr *trackingReader) Read(p []byte) (int, error) {
	n, err := tr.r.Read(p)
	tr.bytesRead += n
	return n, err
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
	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
	}

	t.Run("compressed_shstrtab_rejected_without_decompression", func(t *testing.T) {
		// Craft an ELF64 whose .shstrtab has SHF_COMPRESSED with a valid zlib
		// payload and a Chdr64 header. Even when valid zlib data is present,
		// compressed .shstrtab sections must be rejected without decompression.
		shstrRaw := []byte("\x00.shstrtab\x00.rodata\x00")
		var zbuf bytes.Buffer
		zw := zlib.NewWriter(&zbuf)
		if _, err := zw.Write(shstrRaw); err != nil {
			t.Fatalf("zlib.Write: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("zlib.Close: %v", err)
		}
		chdr := elf.Chdr64{
			Type:      uint32(elf.COMPRESS_ZLIB),
			Size:      uint64(len(shstrRaw)),
			Addralign: 1,
		}
		var payload bytes.Buffer
		if err := binary.Write(&payload, binary.LittleEndian, chdr); err != nil {
			t.Fatalf("binary.Write Chdr64: %v", err)
		}
		payload.Write(zbuf.Bytes())

		const ehdrSize = 64
		const shdrSize = 64
		buf := bytes.NewBuffer(make([]byte, ehdrSize))
		shstrOff := uint64(buf.Len())
		buf.Write(payload.Bytes())
		for buf.Len()%8 != 0 {
			buf.WriteByte(0)
		}
		rodataOff := uint64(buf.Len())
		rodata := []byte("\x00nginx/1.25.5\x00")
		buf.Write(rodata)
		for buf.Len()%8 != 0 {
			buf.WriteByte(0)
		}
		shoff := uint64(buf.Len())
		sections := []elf.Section64{
			{},
			{
				Name:      1,
				Type:      uint32(elf.SHT_STRTAB),
				Flags:     uint64(elf.SHF_COMPRESSED),
				Off:       shstrOff,
				Size:      uint64(payload.Len()),
				Addralign: 1,
			},
			{
				Name:      11,
				Type:      uint32(elf.SHT_PROGBITS),
				Flags:     uint64(elf.SHF_ALLOC),
				Off:       rodataOff,
				Size:      uint64(len(rodata)),
				Addralign: 8,
			},
		}
		for _, sec := range sections {
			if err := binary.Write(buf, binary.LittleEndian, sec); err != nil {
				t.Fatalf("binary.Write section: %v", err)
			}
		}
		out := buf.Bytes()
		ehdr := elf.Header64{
			Ident: [elf.EI_NIDENT]byte{
				elf.ELFMAG[0], elf.ELFMAG[1], elf.ELFMAG[2], elf.ELFMAG[3],
				byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT), byte(elf.ELFOSABI_NONE),
			},
			Type: uint16(elf.ET_DYN), Machine: uint16(elf.EM_X86_64), Version: uint32(elf.EV_CURRENT),
			Shoff: shoff, Ehsize: ehdrSize, Shentsize: shdrSize, Shnum: uint16(len(sections)), Shstrndx: 1,
		}
		var hdrBuf bytes.Buffer
		if err := binary.Write(&hdrBuf, binary.LittleEndian, ehdr); err != nil {
			t.Fatalf("binary.Write header: %v", err)
		}
		copy(out[:ehdrSize], hdrBuf.Bytes())

		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(out)), mode: 0o755},
			Reader: bytes.NewReader(out),
		})
		if err != nil {
			t.Fatalf("Extract compressed .shstrtab returned unexpected error: %v", err)
		}
		if len(got.Packages) != 0 {
			t.Errorf("Extract compressed .shstrtab = %+v, want 0 packages", got.Packages)
		}
	})

	t.Run("oversized_shstrtab_rejected", func(t *testing.T) {
		elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00nginx/1.25.5\x00"))
		// Patch .shstrtab (section 1) Size to 16 MiB (> 4 MiB cap).
		shoff := binary.LittleEndian.Uint64(elfBytes[40:48])
		sec1SizeOff := shoff + 64 + 32 // section 1, sh_size field offset
		binary.LittleEndian.PutUint64(elfBytes[sec1SizeOff:sec1SizeOff+8], uint64(16*units.MiB))

		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract oversized .shstrtab returned unexpected error: %v", err)
		}
		if len(got.Packages) != 0 {
			t.Errorf("Extract oversized .shstrtab = %+v, want 0 packages", got.Packages)
		}
	})

	t.Run("excessive_shnum_rejected", func(t *testing.T) {
		elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00nginx/1.25.5\x00"))
		// Patch e_shnum (offset 60) to 5000 (> 4096 cap).
		binary.LittleEndian.PutUint16(elfBytes[60:62], 5000)

		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract excessive shnum returned unexpected error: %v", err)
		}
		if len(got.Packages) != 0 {
			t.Errorf("Extract excessive shnum = %+v, want 0 packages", got.Packages)
		}
	})

	t.Run("long_shstrtab_section_names_bounded_allocations", func(t *testing.T) {
		// Craft a ~4.25 MiB ELF64 with a 4 MiB .shstrtab whose offset 0 is a
		// ~4 MiB non-NUL run followed by "\x00.rodata2\x00.rodata\x00", and
		// 4096 section headers where 4094 point to sh_name = 0, one points to
		// ".rodata2" (decoy), and the last points to ".rodata". Unbounded
		// sectionName lookups would scan/allocate ~16 GiB per file.
		const (
			ehdrSize = 64
			shdrSize = 64
			shnum    = 4096
		)
		suffix := []byte("\x00.rodata2\x00.rodata\x00")
		shstrtab := bytes.Repeat([]byte{'A'}, int(4*units.MiB)-len(suffix))
		shstrtab = append(shstrtab, suffix...)
		rodata2NameOff := uint32(len(shstrtab) - len(".rodata2\x00.rodata\x00"))
		rodataNameOff := uint32(len(shstrtab) - len(".rodata\x00"))

		decoyRodata := []byte("\x00nginx/9.9.9\x00")
		realRodata := []byte("\x00nginx/1.27.5\x00")

		buf := bytes.NewBuffer(make([]byte, 0, ehdrSize+len(shstrtab)+len(decoyRodata)+len(realRodata)+shnum*shdrSize+16))
		buf.Write(make([]byte, ehdrSize))

		shstrtabOff := uint64(buf.Len())
		buf.Write(shstrtab)
		for buf.Len()%8 != 0 {
			buf.WriteByte(0)
		}
		decoyOff := uint64(buf.Len())
		buf.Write(decoyRodata)
		for buf.Len()%8 != 0 {
			buf.WriteByte(0)
		}
		realOff := uint64(buf.Len())
		buf.Write(realRodata)
		for buf.Len()%8 != 0 {
			buf.WriteByte(0)
		}
		shoff := uint64(buf.Len())

		sections := make([]elf.Section64, shnum)
		// Section 0: SHT_NULL (Name: 0).
		// Section 1: .shstrtab (Name: 0).
		sections[1] = elf.Section64{
			Name:      0,
			Type:      uint32(elf.SHT_STRTAB),
			Off:       shstrtabOff,
			Size:      uint64(len(shstrtab)),
			Addralign: 1,
		}
		for i := 2; i < shnum-2; i++ {
			sections[i] = elf.Section64{
				Name:      0,
				Type:      uint32(elf.SHT_PROGBITS),
				Flags:     uint64(elf.SHF_ALLOC),
				Off:       decoyOff,
				Size:      uint64(len(decoyRodata)),
				Addralign: 1,
			}
		}
		sections[shnum-2] = elf.Section64{
			Name:      rodata2NameOff,
			Type:      uint32(elf.SHT_PROGBITS),
			Flags:     uint64(elf.SHF_ALLOC),
			Off:       decoyOff,
			Size:      uint64(len(decoyRodata)),
			Addralign: 1,
		}
		sections[shnum-1] = elf.Section64{
			Name:      rodataNameOff,
			Type:      uint32(elf.SHT_PROGBITS),
			Flags:     uint64(elf.SHF_ALLOC),
			Off:       realOff,
			Size:      uint64(len(realRodata)),
			Addralign: 1,
		}
		for _, sec := range sections {
			if err := binary.Write(buf, binary.LittleEndian, sec); err != nil {
				t.Fatalf("binary.Write section: %v", err)
			}
		}

		elfBytes := buf.Bytes()
		ehdr := elf.Header64{
			Ident: [elf.EI_NIDENT]byte{
				0x7f, 'E', 'L', 'F',
				byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT), byte(elf.ELFOSABI_NONE),
			},
			Type:      uint16(elf.ET_DYN),
			Machine:   uint16(elf.EM_X86_64),
			Version:   uint32(elf.EV_CURRENT),
			Shoff:     shoff,
			Ehsize:    ehdrSize,
			Shentsize: shdrSize,
			Shnum:     shnum,
			Shstrndx:  1,
		}
		var hdrBuf bytes.Buffer
		if err := binary.Write(&hdrBuf, binary.LittleEndian, ehdr); err != nil {
			t.Fatalf("binary.Write header: %v", err)
		}
		copy(elfBytes[:ehdrSize], hdrBuf.Bytes())

		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)

		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/sbin/nginx",
			Info:   fakeFileInfo{name: "nginx", size: int64(len(elfBytes)), mode: 0o755},
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract long .shstrtab failed: %v", err)
		}

		runtime.ReadMemStats(&after)
		if len(got.Packages) != 1 || got.Packages[0].Version != "1.27.5" {
			t.Fatalf("Extract long .shstrtab got %+v, want nginx@1.27.5", got.Packages)
		}
		if after.TotalAlloc > before.TotalAlloc {
			allocDelta := after.TotalAlloc - before.TotalAlloc
			if allocDelta >= uint64(32*units.MiB) {
				t.Errorf("Extract with 4 MiB .shstrtab and 4096 sh_name=0 headers allocated %d bytes, want < %d bytes", allocDelta, 32*units.MiB)
			}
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

func TestExtract_ReaderAtEnforcesMaxFileSize(t *testing.T) {
	extr, err := cppbinary.New(&cpb.PluginConfig{
		PluginSpecific: []*cpb.PluginSpecificConfig{
			{
				Config: &cpb.PluginSpecificConfig_CppBinary{
					CppBinary: &cpb.CppBinaryConfig{
						MaxFileSizeBytes: 128,
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
	}
	elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00envoy/1.30.10\x00"))
	_, err = extr.Extract(t.Context(), &filesystem.ScanInput{
		Path:   "usr/local/bin/envoy",
		Info:   fakeFileInfo{name: "envoy", size: int64(len(elfBytes)), mode: 0o755},
		Reader: bytes.NewReader(elfBytes),
	})
	if err == nil {
		t.Fatal("Extract oversized io.ReaderAt returned nil error, want size-limit error")
	}
	if !strings.Contains(err.Error(), "exceeds max file size") {
		t.Errorf("Extract oversized io.ReaderAt error = %q, want substring %q", err.Error(), "exceeds max file size")
	}
}

func TestExtract_MaxInt64LimitNoOverflow(t *testing.T) {
	extr, err := cppbinary.New(&cpb.PluginConfig{
		PluginSpecific: []*cpb.PluginSpecificConfig{
			{
				Config: &cpb.PluginSpecificConfig_CppBinary{
					CppBinary: &cpb.CppBinaryConfig{
						MaxFileSizeBytes: math.MaxInt64,
					},
				},
			},
		},
	})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
	}
	elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00envoy/1.30.10\x00"))
	got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
		Path:   "usr/local/bin/envoy",
		Reader: bytes.NewReader(elfBytes),
	})
	if err != nil {
		t.Fatalf("Extract with MaxInt64 limit failed: %v", err)
	}
	if len(got.Packages) != 1 || got.Packages[0].Version != "1.30.10" {
		t.Fatalf("Extract with MaxInt64 limit got %+v, want envoy@1.30.10", got.Packages)
	}
}

func TestExtract_NilInputOrReader(t *testing.T) {
	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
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

func TestExtract_ReaderAtEnforcesMaxFileSizeWhenInfoNil(t *testing.T) {
	elfBytes := buildSyntheticELF64(t, elf.ET_DYN, true, []byte("\x00envoy/1.30.10\x00"))
	newExtr := func(limit int64) filesystem.Extractor {
		t.Helper()
		e, err := cppbinary.New(&cpb.PluginConfig{
			PluginSpecific: []*cpb.PluginSpecificConfig{
				{
					Config: &cpb.PluginSpecificConfig_CppBinary{
						CppBinary: &cpb.CppBinaryConfig{
							MaxFileSizeBytes: limit,
						},
					},
				},
			},
		})
		if err != nil {
			t.Fatalf("cppbinary.New: %v", err)
		}
		return e
	}

	t.Run("bytes_reader_exceeds_limit_with_nil_info", func(t *testing.T) {
		extr := newExtr(128)
		_, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/local/bin/envoy",
			Reader: bytes.NewReader(elfBytes),
		})
		if err == nil {
			t.Fatal("Extract oversized bytes.Reader with nil Info returned nil error, want size-limit error")
		}
		if !strings.Contains(err.Error(), "exceeds max file size") {
			t.Errorf("Extract error = %q, want substring %q", err.Error(), "exceeds max file size")
		}
	})

	t.Run("os_file_exceeds_limit_with_nil_info", func(t *testing.T) {
		extr := newExtr(128)
		p := filepath.Join(t.TempDir(), "envoy")
		if err := os.WriteFile(p, elfBytes, 0o644); err != nil {
			t.Fatalf("os.WriteFile: %v", err)
		}
		f, err := os.Open(p)
		if err != nil {
			t.Fatalf("os.Open: %v", err)
		}
		defer f.Close()

		_, err = extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/local/bin/envoy",
			Reader: f,
		})
		if err == nil {
			t.Fatal("Extract oversized *os.File with nil Info returned nil error, want size-limit error")
		}
		if !strings.Contains(err.Error(), "exceeds max file size") {
			t.Errorf("Extract error = %q, want substring %q", err.Error(), "exceeds max file size")
		}
	})

	t.Run("exact_limit_with_nil_info_allowed", func(t *testing.T) {
		extr := newExtr(int64(len(elfBytes)))
		got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
			Path:   "usr/local/bin/envoy",
			Reader: bytes.NewReader(elfBytes),
		})
		if err != nil {
			t.Fatalf("Extract at exact max file size with nil Info failed: %v", err)
		}
		if len(got.Packages) != 1 || got.Packages[0].Version != "1.30.10" {
			t.Fatalf("Extract at exact max file size got %+v, want envoy@1.30.10", got.Packages)
		}
	})
}

func TestExtract_ChromeFallbackVersionsBounded(t *testing.T) {
	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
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

	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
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

func TestExtract_RealBinaryLayoutsAndDecoys(t *testing.T) {
	const chunkSize = 64 * 1024

	tests := []struct {
		desc        string
		path        string
		sections    []syntheticSection
		wantVersion string // empty means expect 0 packages
		wantVendor  string
		wantProduct string
	}{
		{
			desc: "envoy_split_rodata_bazel_with_grpc_and_lib_decoys",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte(
						"50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x00" +
							"OpenSSL 3.0.12\x00zlib 1.3.1\x00nghttp2/1.61.0\x00" +
							"54.0.0\x001.0.0\x00envoy.filters.http.router\x001.39.2\x00",
					),
				},
			},
			wantVersion: "1.39.2",
			wantVendor:  "envoyproxy",
			wantProduct: "envoy",
		},
		{
			desc: "envoy_split_rodata_modified_prerelease_with_decoys",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte(
						"\x0054.0.0\x001.0.0\x00envoy.extensions.filters\x00" +
							"0123456789abcdef0123456789abcdef01234567\x00Modified\x00" +
							"1.39.3-dev\x00",
					),
				},
			},
			wantVersion: "1.39.3-dev",
			wantVendor:  "envoyproxy",
			wantProduct: "envoy",
		},
		{
			desc: "envoy_split_rodata_spanning_64kb_boundaries",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: func() []byte {
						b := bytes.Repeat([]byte("A"), chunkSize-20)
						b = append(b, []byte("\x0050d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x00")...)
						b = append(b, bytes.Repeat([]byte("B"), chunkSize-40)...)
						b = append(b, []byte("\x00envoy.config.bootstrap\x0054.0.0\x001.0.0\x001.39.3\x00")...)
						return b
					}(),
				},
			},
			wantVersion: "1.39.3",
			wantVendor:  "envoyproxy",
			wantProduct: "envoy",
		},
		{
			desc: "envoy_missing_scm_revision_marker_rejected",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00envoy.filters.http.router\x0054.0.0\x001.0.0\x001.39.2\x00"),
				},
			},
		},
		{
			desc: "envoy_missing_envoy_prefix_marker_rejected",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x001.39.2\x00"),
				},
			},
		},
		{
			desc: "envoy_only_grpc_and_1_0_0_decoys_rejected",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x00envoy.core\x0054.0.0\x001.0.0\x00"),
				},
			},
		},
		{
			desc: "envoy_fallback_accepts_1_15_0_over_frequent_bundled_lib_decoys",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte(
						"50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x00envoy.core\x00" +
							"1.2.13\x001.2.13\x001.2.13\x001.6.40\x001.6.40\x001.14.9\x001.15.0\x00",
					),
				},
			},
			wantVersion: "1.15.0",
			wantVendor:  "envoyproxy",
			wantProduct: "envoy",
		},
		{
			desc: "envoy_fallback_accepts_1_28_0",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x00envoy.core\x001.28.0\x00"),
				},
			},
			wantVersion: "1.28.0",
			wantVendor:  "envoyproxy",
			wantProduct: "envoy",
		},
		{
			desc: "envoy_fallback_accepts_1_32_1",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x00envoy.core\x001.32.1\x00"),
				},
			},
			wantVersion: "1.32.1",
			wantVendor:  "envoyproxy",
			wantProduct: "envoy",
		},
		{
			desc: "envoy_fallback_rejects_bundled_zlib_libpng_1_14_and_malformed_versions",
			path: "usr/local/bin/envoy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte(
						"50d48c6c6c964b06f1365cb54ed05a7e03ac631f\x00Clean\x00envoy.core\x00" +
							"1.2.13\x001.6.40\x001.14.9\x0021.28.0\x001.28.0.1\x00",
					),
				},
			},
		},
		{
			desc: "nginx_upstream_without_fork_markers",
			path: "usr/sbin/nginx",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00OpenSSL 3.1.4\x00zlib 1.3.1\x00nginx/1.27.5\x00"),
				},
			},
			wantVersion: "1.27.5",
			wantVendor:  "f5",
			wantProduct: "nginx",
		},
		{
			desc: "nginx_fork_openresty_mixed_case_excluded",
			path: "usr/sbin/nginx",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00nginx/1.25.3\x00OpenResty/1.25.3.1\x00"),
				},
			},
		},
		{
			desc: "nginx_fork_openresty_lowercase_excluded",
			path: "usr/sbin/nginx",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00openresty\x00nginx/1.25.3\x00"),
				},
			},
		},
		{
			desc: "nginx_fork_angie_mixed_case_excluded",
			path: "usr/sbin/nginx",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00nginx/1.25.3\x00Angie/1.6.0\x00"),
				},
			},
		},
		{
			desc: "nginx_fork_angie_lowercase_excluded",
			path: "usr/sbin/nginx",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00angie\x00nginx/1.25.3\x00"),
				},
			},
		},
		{
			desc: "nginx_fork_openresty_in_chunk2_after_chunk1_version_excluded",
			path: "usr/sbin/nginx",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: func() []byte {
						b := []byte("\x00nginx/1.25.5\x00")
						b = append(b, bytes.Repeat([]byte("A"), chunkSize+1024)...)
						b = append(b, []byte("\x00OpenResty\x00")...)
						return b
					}(),
				},
			},
		},
		{
			desc: "nginx_fork_openresty_spanning_64kb_boundary_excluded",
			path: "usr/sbin/nginx",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: func() []byte {
						head := []byte("\x00nginx/1.25.5\x00")
						b := append([]byte(nil), head...)
						b = append(b, bytes.Repeat([]byte("A"), chunkSize-len(head)-4)...)
						b = append(b, []byte("OpenResty\x00")...)
						b = append(b, bytes.Repeat([]byte("B"), 1024)...)
						return b
					}(),
				},
			},
		},
		{
			desc: "redis_fork_valkey_mixed_case_excluded",
			path: "usr/local/bin/redis-server",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00Redis server v=7.2.4 sha=00000000:0\x00Valkey\x00"),
				},
			},
		},
		{
			desc: "redis_fork_valkey_lowercase_excluded",
			path: "usr/local/bin/redis-server",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00valkey\x00Redis server v=7.2.4\x00"),
				},
			},
		},
		{
			desc: "redis_fork_valkey_in_chunk2_after_chunk1_version_excluded",
			path: "usr/local/bin/redis-server",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: func() []byte {
						b := []byte("\x00redis_version:7.2.4\x00")
						b = append(b, bytes.Repeat([]byte("A"), chunkSize+1024)...)
						b = append(b, []byte("\x00valkey\x00")...)
						return b
					}(),
				},
			},
		},
		{
			desc: "redis_fork_valkey_spanning_64kb_boundary_excluded",
			path: "usr/local/bin/redis-server",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: func() []byte {
						head := []byte("\x007.2.4buildkitsandbox-1794254988000000000\x00")
						b := append([]byte(nil), head...)
						b = append(b, bytes.Repeat([]byte("A"), chunkSize-len(head)-3)...)
						b = append(b, []byte("Valkey\x00")...)
						b = append(b, bytes.Repeat([]byte("B"), 1024)...)
						return b
					}(),
				},
			},
		},
		{
			desc: "redis_build_id_7_2_with_since_and_lua_cjson_decoys",
			path: "usr/local/bin/redis-server",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte(
						"\x00Redis server v=%s sha=%s:%d malloc=%s bits=%d build=%llx\x00" +
							"1.0.0\x002.1.0\x00lua_cjson.c\x006.0.0\x007.2.0\x00OpenSSL 3.1.4\x00" +
							"7.2.17buildkitsandbox-1794254988000000000\x00",
					),
				},
			},
			wantVersion: "7.2.17",
			wantVendor:  "redis",
			wantProduct: "redis",
		},
		{
			desc: "redis_build_id_6_2_alpine",
			path: "usr/local/bin/redis-server",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x002.1.0\x006.2.0\x006.2.24buildkitsandbox-1794254988000000000\x00"),
				},
			},
			wantVersion: "6.2.24",
			wantVendor:  "redis",
			wantProduct: "redis",
		},
		{
			desc: "redis_decoys_only_rejected",
			path: "usr/local/bin/redis-server",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00Redis server v=%s\x001.0.0\x002.1.0\x00lua_cjson.c\x007.2.0\x00"),
				},
			},
		},
		{
			desc: "haproxy_rodata_adjacent_haproxy_symbol_with_decoys",
			path: "usr/local/sbin/haproxy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00OpenSSL 3.1.4\x00zlib, version 1.3.1.\x002.8.33-21143c5\x00haproxy_sticktable_\x00"),
				},
			},
			wantVersion: "2.8.33",
			wantVendor:  "haproxy",
			wantProduct: "haproxy",
		},
		{
			desc: "haproxy_data_section_released_banner_with_rodata_decoys",
			path: "usr/local/sbin/haproxy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00OpenSSL 3.1.4\x00Lua, version 5.4.6.\x00nghttp2/1.61.0\x00"),
				},
				{
					name: ".data",
					data: []byte("\x00 version 2.8.33-21143c5, released 2026/11/26\x00"),
				},
			},
			wantVersion: "2.8.33",
			wantVendor:  "haproxy",
			wantProduct: "haproxy",
		},
		{
			desc: "haproxy_data_section_version_follows_with_multi_nul_padding",
			path: "usr/local/sbin/haproxy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00OpenSSL 3.1.4\x00"),
				},
				{
					name: ".data",
					data: []byte("\x002.9.15-e872a3f\x00\x00HAProxy version follows\x00"),
				},
			},
			wantVersion: "2.9.15",
			wantVendor:  "haproxy",
			wantProduct: "haproxy",
		},
		{
			desc: "haproxy_data_section_without_rodata",
			path: "usr/local/sbin/haproxy",
			sections: []syntheticSection{
				{
					name: ".data",
					data: []byte("\x00 version 2.8.33-21143c5, released 2026/11/26\x00"),
				},
			},
			wantVersion: "2.8.33",
			wantVendor:  "haproxy",
			wantProduct: "haproxy",
		},
		{
			desc: "haproxy_decoys_without_released_date_rejected",
			path: "usr/local/sbin/haproxy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00foo, version 1.2.3.\x00"),
				},
				{
					name: ".data",
					data: []byte("\x00bar, version 4.5.6\x00"),
				},
			},
		},
		{
			desc: "haproxy_compressed_data_section_rejected",
			path: "usr/local/sbin/haproxy",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00no version here\x00"),
				},
				{
					name:  ".data",
					flags: elf.SHF_ALLOC | elf.SHF_COMPRESSED,
					data:  []byte("\x00 version 2.8.33-21143c5, released 2026/11/26\x00"),
				},
			},
		},
		{
			desc: "non_haproxy_does_not_scan_data_section",
			path: "usr/sbin/nginx",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte("\x00no version here\x00"),
				},
				{
					name: ".data",
					data: []byte("\x00nginx/1.27.3\x00"),
				},
			},
		},
		{
			desc: "fluent_bit_json_metadata_with_lib_decoys",
			path: "fluent-bit/bin/fluent-bit",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte(
						"\x00cjson 1.7.15\x00OpenSSL 3.0.12\x00LuaJIT 2.1.0\x00nghttp2/1.59.0\x00libyaml 0.2.5\x00" +
							`{"verbose":false,"pedantic":false,"ssl_required":false,"name":"fluent-bit","lang":"c","version":"3.1.10"}` + "\x00",
					),
				},
			},
			wantVersion: "3.1.10",
			wantVendor:  "treasuredata",
			wantProduct: "fluent_bit",
		},
		{
			desc: "fluent_bit_printf_adjacent_version_with_lib_decoys",
			path: "fluent-bit/bin/fluent-bit",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte(
						"\x00cjson 1.7.15\x00OpenSSL 3.0.12\x00" +
							"3.1.10\x00%sFluent Bit v%s%s\n\x00",
					),
				},
			},
			wantVersion: "3.1.10",
			wantVendor:  "treasuredata",
			wantProduct: "fluent_bit",
		},
		{
			desc: "fluent_bit_decoys_only_rejected",
			path: "fluent-bit/bin/fluent-bit",
			sections: []syntheticSection{
				{
					name: ".rodata",
					data: []byte(
						"\x00cjson 1.7.15\x00OpenSSL 3.0.12\x00LuaJIT 2.1.0\x00nghttp2/1.59.0\x00" +
							`{"name":"other-lib","lang":"c","version":"9.9.9"}` + "\x00",
					),
				},
			},
		},
	}

	extr, err := cppbinary.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cppbinary.New: %v", err)
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			elfBytes := buildSyntheticELF64WithSections(t, elf.ET_DYN, tc.sections)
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
					Name:     tc.wantProduct,
					Version:  tc.wantVersion,
					PURLType: purl.TypeGeneric,
					Location: extractor.LocationFromPath(tc.path),
					Metadata: &cppbinarymeta.Metadata{
						Vendor:  tc.wantVendor,
						Product: tc.wantProduct,
					},
				},
			}
			if diff := cmp.Diff(wantPkgs, got.Packages); diff != "" {
				t.Fatalf("Extract(%q) packages diff (-want +got):\n%s", tc.path, diff)
			}
		})
	}
}
