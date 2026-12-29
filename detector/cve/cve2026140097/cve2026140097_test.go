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

package cve2026140097_test

import (
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/detector"
	"github.com/google/osv-scalibr/detector/cve/cve2026140097"
	"github.com/google/osv-scalibr/detector/detectorrunner"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagejson"
	"github.com/google/osv-scalibr/extractor/standalone/os/netports"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"
	"github.com/google/osv-scalibr/testing/fakefs"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func newTestDetector(t *testing.T) *cve2026140097.Detector {
	t.Helper()
	d, err := cve2026140097.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cve2026140097.New() failed: %v", err)
	}
	return d.(*cve2026140097.Detector)
}

func makePkgIndex(t *testing.T, pkgs ...*extractor.Package) *packageindex.PackageIndex {
	t.Helper()
	px, err := packageindex.New(pkgs)
	if err != nil {
		t.Fatalf("packageindex.New() failed: %v", err)
	}
	return px
}

func vitePkg(name, version, loc string) *extractor.Package {
	return &extractor.Package{
		Name:     name,
		Version:  version,
		PURLType: purl.TypeNPM,
		Location: extractor.LocationFromPath(loc),
	}
}

func netportPkg(port uint32, cmdline string) *extractor.Package {
	return &extractor.Package{
		Name: "network-port",
		Metadata: &netports.Metadata{
			Port:     port,
			Protocol: "tcp",
			Cmdline:  cmdline,
		},
	}
}

func writeTestFile(t *testing.T, root, rel string, content []byte) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", filepath.Dir(full), err)
	}
	if err := os.WriteFile(full, content, 0o644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", full, err)
	}
}

func symlinkOrSkipWindows(t *testing.T, oldname, newname string) {
	t.Helper()
	if err := os.Symlink(oldname, newname); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("os.Symlink unsupported without privileges on Windows: %v", err)
		}
		t.Fatalf("os.Symlink(%q, %q) failed: %v", oldname, newname, err)
	}
}

func copyFixtureToTempDir(t *testing.T, fixtureDir string) string {
	t.Helper()
	dst := t.TempDir()
	err := filepath.WalkDir(fixtureDir, func(srcPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(fixtureDir, srcPath)
		if err != nil || rel == "." {
			return err
		}
		// Fixture dirs use "nm" instead of "node_modules" to satisfy third_party
		// ComplianceLint (NoThirdPartySubdir); restore real layout in temp dir.
		parts := strings.Split(filepath.ToSlash(rel), "/")
		for i, p := range parts {
			if p == "nm" {
				parts[i] = "node_modules"
			}
		}
		target := filepath.Join(dst, filepath.FromSlash(strings.Join(parts, "/")))
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		data, err := os.ReadFile(srcPath)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
	if err != nil {
		t.Fatalf("copyFixtureToTempDir(%q) failed: %v", fixtureDir, err)
	}
	return dst
}

func TestDetectorMetadata(t *testing.T) {
	det := newTestDetector(t)
	if got := det.Name(); got != cve2026140097.Name {
		t.Errorf("Name() = %q, want %q", got, cve2026140097.Name)
	}
	if !det.Requirements().RunningSystem {
		t.Errorf("Requirements().RunningSystem = false, want true")
	}
	if diff := cmp.Diff([]string{netports.Name}, det.OptionalExtractors()); diff != "" {
		t.Errorf("OptionalExtractors() diff (-want +got):\n%s", diff)
	}
	if got := det.DetectedFinding().GenericFindings; len(got) != 1 || got[0].Target != nil {
		t.Errorf("DetectedFinding().GenericFindings = %+v, want 1 finding with Target == nil", got)
	}
}

func TestScanVersionBoundaries(t *testing.T) {
	tests := []struct {
		name    string
		pkgName string
		version string
		wantHit bool
	}{
		{name: "vite_3_2_9_safe", pkgName: "vite", version: "3.2.9", wantHit: false},
		{name: "vite_4_0_0_vuln", pkgName: "vite", version: "4.0.0", wantHit: true},
		{name: "vite_6_4_5_vuln", pkgName: "vite", version: "6.4.5", wantHit: true},
		{name: "vite_6_4_6_safe", pkgName: "vite", version: "6.4.6", wantHit: false},
		{name: "vite_7_3_7_vuln", pkgName: "vite", version: "7.3.7", wantHit: true},
		{name: "vite_7_3_8_safe", pkgName: "vite", version: "7.3.8", wantHit: false},
		{name: "vite_8_1_6_vuln", pkgName: "vite", version: "8.1.6", wantHit: true},
		{name: "vite_8_1_7_safe", pkgName: "vite", version: "8.1.7", wantHit: false},
		{name: "vite_8_2_4_vuln", pkgName: "vite", version: "8.2.4", wantHit: true},
		{name: "vite_8_2_5_safe", pkgName: "vite", version: "8.2.5", wantHit: false},
		{name: "vite_8_3_6_vuln", pkgName: "vite", version: "8.3.6", wantHit: true},
		{name: "vite_8_3_7_safe", pkgName: "vite", version: "8.3.7", wantHit: false},
		{name: "vite_plus_1_5_0_vuln", pkgName: "vite-plus", version: "1.5.0", wantHit: true},
		{name: "vite_plus_1_5_1_safe", pkgName: "vite-plus", version: "1.5.1", wantHit: false},
		{name: "vite_plus_non_semver_workspace_safe", pkgName: "vite-plus", version: "workspace:*", wantHit: false},
		{name: "vite_plus_non_semver_invalid_safe", pkgName: "vite-plus", version: "latest", wantHit: false},
	}

	det := newTestDetector(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			px := makePkgIndex(t,
				vitePkg(tc.pkgName, tc.version, "srv/app/node_modules/"+tc.pkgName+"/package.json"),
				netportPkg(5173, "node /srv/app/node_modules/.bin/"+tc.pkgName),
			)
			got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: fstest.MapFS{}, Path: "/"}, px)
			if err != nil {
				t.Fatalf("Scan(%s) error = %v, want nil", tc.name, err)
			}
			if (len(got.GenericFindings) > 0) != tc.wantHit {
				t.Errorf("Scan(%s@%s) hit = %v, want %v", tc.pkgName, tc.version, len(got.GenericFindings) > 0, tc.wantHit)
			}
		})
	}
}

func TestScanLiveExposureMatrix(t *testing.T) {
	vulnPkg := vitePkg("vite", "6.4.5", "srv/app/node_modules/vite/package.json")

	tests := []struct {
		name     string
		files    fstest.MapFS
		pkgs     []*extractor.Package
		rootPath string
		wantHit  bool
		wantSub  string
	}{
		{
			name: "safe_dormant_checkout_or_prod_container_zero_fp",
			files: fstest.MapFS{
				"srv/app/package.json":   {Data: []byte(`{"name":"app","scripts":{"dev":"vite --host"}}`)},
				"srv/app/vite.config.ts": {Data: []byte("export default { server: { host: true } };\n")},
			},
			pkgs:     []*extractor.Package{vulnPkg},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name:  "vuln_netports_live_listener_without_host_flag",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vulnPkg,
				netportPkg(5173, "node /srv/app/node_modules/.bin/vite"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "netport=tcp/5173",
		},
		{
			name:  "vuln_netports_windows_drive_path",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "7.3.7", `Users\dev\app\node_modules\vite\package.json`),
				netportPkg(5173, `node.exe C:\Users\dev\app\node_modules\vite\bin\vite.js --host`),
			},
			rootPath: `C:\`,
			wantHit:  true,
			wantSub:  "project=Users/dev/app; package=vite@7.3.7",
		},
		{
			name:  "vuln_netports_windows_quoted_program_files_and_spaces",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "7.3.7", `Users\dev\my app\node_modules\vite\package.json`),
				netportPkg(5173, `"C:\Program Files\nodejs\node.exe" "C:\Users\dev\my app\node_modules\vite\bin\vite.js" --host`),
			},
			rootPath: `C:\`,
			wantHit:  true,
			wantSub:  "project=Users/dev/my app; package=vite@7.3.7",
		},
		{
			name:  "vuln_netports_wrapper_value_flags_node_require_and_pnpm_dir",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vulnPkg,
				netportPkg(5173, "node -r dotenv/config /srv/app/node_modules/.bin/vite --host"),
				netportPkg(5174, "pnpm --dir /srv/app exec vite --host"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "netport=tcp/5173",
		},
		{
			name: "safe_ipv4_mapped_loopback_and_vite_plus_non_dev_subcommands",
			files: fstest.MapFS{
				"proc/21/cmdline":        {Data: []byte("node\x00/srv/app/node_modules/.bin/vite\x00")},
				"srv/app/vite.config.js": {Data: []byte("export default { server: { host: '::ffff:127.0.0.1' } };\n")},
			},
			pkgs: []*extractor.Package{
				vulnPkg,
				netportPkg(5173, "node /srv/app/node_modules/.bin/vp test --host"),
			},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name:  "safe_netports_preview_and_build_ignored",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vulnPkg,
				netportPkg(4173, "node /srv/app/node_modules/.bin/vite preview --host"),
				netportPkg(5173, "grep vite --host"),
			},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name:  "safe_netports_patched_project_does_not_blame_dormant_vuln",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vulnPkg,
				vitePkg("vite", "6.4.6", "srv/patched/node_modules/vite/package.json"),
				netportPkg(5173, "node /srv/patched/node_modules/.bin/vite --host"),
			},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name:  "safe_nested_plugin_vuln_vite_does_not_fp_patched_app",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.6", "srv/app/node_modules/vite/package.json"),
				vitePkg("vite", "6.4.5", "srv/app/node_modules/old-plugin/node_modules/vite/package.json"),
				netportPkg(5173, "node /srv/app/node_modules/.bin/vite --host"),
			},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name:  "vuln_nested_plugin_patched_vite_does_not_mask_vuln_app",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.5", "srv/app/node_modules/vite/package.json"),
				vitePkg("vite", "6.4.6", "srv/app/node_modules/new-plugin/node_modules/vite/package.json"),
				netportPkg(5173, "node /srv/app/node_modules/.bin/vite --host"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "package=vite@6.4.5",
		},
		{
			name:  "vuln_pnpm_store_direct_vite_recognized",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.5", "srv/app/node_modules/.pnpm/vite@6.4.5/node_modules/vite/package.json"),
				netportPkg(5173, "node /srv/app/node_modules/.bin/vite"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "package=vite@6.4.5",
		},
		{
			name: "vuln_proc_bare_vite_with_config_env_fallback_host",
			files: fstest.MapFS{
				"proc/21/cmdline":        {Data: []byte("node\x00/srv/app/node_modules/.bin/vite\x00")},
				"srv/app/vite.config.ts": {Data: []byte("const urlRe = /https?:\\/\\//;\nexport default { server: { host: process.env.HOST || '0.0.0.0' as const, port: 5173 } };\n")},
			},
			pkgs:     []*extractor.Package{vulnPkg},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "proc=21(config=srv/app/vite.config.ts:server.host=0.0.0.0)",
		},
		{
			name: "vuln_proc_config_string_false_is_hostname",
			files: fstest.MapFS{
				"proc/21/cmdline":        {Data: []byte("node\x00/srv/app/node_modules/.bin/vite\x00")},
				"srv/app/vite.config.js": {Data: []byte("export default { server: { host: 'false' } };\n")},
			},
			pkgs:     []*extractor.Package{vulnPkg},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "server.host=false",
		},
		{
			name: "safe_proc_cli_no_host_overrides_exposed_config",
			files: fstest.MapFS{
				"proc/21/cmdline":        {Data: []byte("node\x00/srv/app/node_modules/.bin/vite\x00--no-host\x00")},
				"srv/app/vite.config.js": {Data: []byte("export default { server: { host: true } };\n")},
			},
			pkgs:     []*extractor.Package{vulnPkg},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name: "safe_proc_bare_vite_with_type_alias_interface_plugins_test_only",
			files: fstest.MapFS{
				"proc/21/cmdline": {Data: []byte("node\x00/srv/app/node_modules/.bin/vite\x00")},
				"srv/app/vite.config.ts": {Data: []byte(strings.Join([]string{
					"type TypeAliasCfg = { server: { host: true } };",
					"interface MockCfg { server: { host: true } }",
					"export default {",
					"  plugins: [mockPlugin({ server: { host: '0.0.0.0' } })],",
					"  test: { server: { host: '0.0.0.0' } },",
					"  preview: { host: true },",
					"  server: { proxy: { '/api': { host: '0.0.0.0' } }, host: '127.0.0.2', port: 5173 },",
					"};",
				}, "\n"))},
			},
			pkgs:     []*extractor.Package{vulnPkg},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name: "vuln_proc_hoisted_monorepo_via_cwd_symlink",
			files: fstest.MapFS{
				"proc/21/cmdline":                  {Data: []byte("node\x00/srv/mono/node_modules/.bin/vite\x00")},
				"proc/21/cwd":                      {Data: []byte("/srv/mono/apps/web"), Mode: fs.ModeSymlink},
				"srv/mono/apps/web/vite.config.ts": {Data: []byte("export default { server: { host: true } };\n")},
			},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.5", "srv/mono/node_modules/vite/package.json"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "project=srv/mono/apps/web",
		},
		{
			name: "vuln_proc_global_vite_binary_resolved_via_cwd",
			files: fstest.MapFS{
				"proc/21/cmdline": {Data: []byte("node\x00/usr/local/bin/vite\x00--host\x00")},
				"proc/21/cwd":     {Data: []byte("/srv/app"), Mode: fs.ModeSymlink},
			},
			pkgs:     []*extractor.Package{vulnPkg},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "project=srv/app",
		},
		{
			name: "vuln_proc_cmdline_explicit_host_flag",
			files: fstest.MapFS{
				"proc/21/cmdline": {Data: []byte("node\x00/srv/app/node_modules/.bin/vite\x00--host\x00")},
			},
			pkgs:     []*extractor.Package{vulnPkg},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "proc=21(--host)",
		},
		{
			name:  "vuln_netports_root_level_node_modules_install",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.5", "node_modules/vite/package.json"),
				netportPkg(5173, "node /node_modules/.bin/vite --host"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "project=.; package=vite@6.4.5; location=node_modules/vite/package.json",
		},
		{
			name:  "vuln_netports_escaped_quotes_in_double_quoted_wrapper_flag",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vulnPkg,
				netportPkg(5173, `node --title="dev \"server\" mode" /srv/app/node_modules/.bin/vite --host`),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "netport=tcp/5173",
		},
		{
			name: "vuln_proc_config_regex_char_class_with_slash",
			files: fstest.MapFS{
				"proc/21/cmdline":        {Data: []byte("node\x00/srv/app/node_modules/.bin/vite\x00")},
				"srv/app/vite.config.ts": {Data: []byte("const pathRe = /^[/\\\\\"]+/i;\nexport default { server: { host: '0.0.0.0' } };\n")},
			},
			pkgs:     []*extractor.Package{vulnPkg},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "proc=21(config=srv/app/vite.config.ts:server.host=0.0.0.0)",
		},
		{
			name:  "vuln_patched_vite_does_not_mask_vuln_vite_plus_same_root",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.6", "srv/app/node_modules/vite/package.json"),
				vitePkg("vite-plus", "1.5.0", "srv/app/node_modules/vite-plus/package.json"),
				netportPkg(5173, "node /srv/app/node_modules/.bin/vp --host"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "package=vite-plus@1.5.0",
		},
		{
			name:  "safe_vuln_vite_plus_does_not_fp_patched_vite_same_root",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.6", "srv/app/node_modules/vite/package.json"),
				vitePkg("vite-plus", "1.5.0", "srv/app/node_modules/vite-plus/package.json"),
				netportPkg(5173, "node /srv/app/node_modules/.bin/vite --host"),
			},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name:  "vuln_direct_vite_beats_safe_pnpm_store_copy_same_root",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.5", "srv/app/node_modules/vite/package.json"),
				vitePkg("vite", "3.2.9", "srv/app/node_modules/.pnpm/vite@3.2.9/node_modules/vite/package.json"),
				netportPkg(5173, "node /srv/app/node_modules/.bin/vite --host"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "package=vite@6.4.5",
		},
		{
			name:  "safe_direct_patched_vite_beats_vuln_pnpm_store_copy_same_root",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.5", "srv/app/node_modules/.pnpm/vite@6.4.5/node_modules/vite/package.json"),
				vitePkg("vite", "6.4.6", "srv/app/node_modules/vite/package.json"),
				netportPkg(5173, "node /srv/app/node_modules/.bin/vite --host"),
			},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name:  "vuln_pnpm_store_vuln_not_masked_by_safe_pnpm_copy_same_root",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "3.2.9", "srv/app/node_modules/.pnpm/vite@3.2.9/node_modules/vite/package.json"),
				vitePkg("vite", "6.4.5", "srv/app/node_modules/.pnpm/vite@6.4.5/node_modules/vite/package.json"),
				netportPkg(5173, "node /srv/app/node_modules/.bin/vite --host"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "package=vite@6.4.5",
		},
		{
			name:  "safe_netports_explicit_no_host_and_loopback_host_suppressed",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vulnPkg,
				netportPkg(9229, "node --inspect=0.0.0.0:9229 /srv/app/node_modules/.bin/vite --no-host"),
				netportPkg(9230, "node --inspect=0.0.0.0:9230 /srv/app/node_modules/.bin/vite --host 127.0.0.1"),
			},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name:  "safe_netports_unindexed_project_root_does_not_blame_dormant_vuln",
			files: fstest.MapFS{},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.5", "srv/dormant/node_modules/vite/package.json"),
				netportPkg(5173, "node /srv/other/node_modules/.bin/vite --host"),
			},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name: "safe_proc_patched_app_binary_beats_vuln_monorepo_cwd",
			files: fstest.MapFS{
				"proc/21/cmdline": {Data: []byte("node\x00/srv/mono/apps/patched/node_modules/.bin/vite\x00--host\x00")},
				"proc/21/cwd":     {Data: []byte("/srv/mono"), Mode: fs.ModeSymlink},
			},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.5", "srv/mono/node_modules/vite/package.json"),
				vitePkg("vite", "6.4.6", "srv/mono/apps/patched/node_modules/vite/package.json"),
			},
			rootPath: "/",
			wantHit:  false,
		},
		{
			name: "vuln_proc_vuln_app_binary_beats_patched_monorepo_cwd",
			files: fstest.MapFS{
				"proc/21/cmdline": {Data: []byte("node\x00/srv/mono/apps/vuln/node_modules/.bin/vite\x00--host\x00")},
				"proc/21/cwd":     {Data: []byte("/srv/mono"), Mode: fs.ModeSymlink},
			},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.6", "srv/mono/node_modules/vite/package.json"),
				vitePkg("vite", "6.4.5", "srv/mono/apps/vuln/node_modules/vite/package.json"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "package=vite@6.4.5; location=srv/mono/apps/vuln/node_modules/vite/package.json",
		},
		{
			name: "vuln_proc_relative_node_modules_binary_joined_against_cwd",
			files: fstest.MapFS{
				"proc/21/cmdline": {Data: []byte("node\x00./apps/vuln/node_modules/.bin/vite\x00--host\x00")},
				"proc/21/cwd":     {Data: []byte("/srv/mono"), Mode: fs.ModeSymlink},
			},
			pkgs: []*extractor.Package{
				vitePkg("vite", "6.4.6", "srv/mono/node_modules/vite/package.json"),
				vitePkg("vite", "6.4.5", "srv/mono/apps/vuln/node_modules/vite/package.json"),
			},
			rootPath: "/",
			wantHit:  true,
			wantSub:  "package=vite@6.4.5; location=srv/mono/apps/vuln/node_modules/vite/package.json",
		},
		{
			name: "safe_proc_ignored_on_virtual_scanroot",
			files: fstest.MapFS{
				"proc/21/cmdline": {Data: []byte("node\x00/srv/app/node_modules/.bin/vite\x00--host\x00")},
			},
			pkgs:     []*extractor.Package{vulnPkg},
			rootPath: "",
			wantHit:  false,
		},
	}

	det := newTestDetector(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: tc.files, Path: tc.rootPath}, makePkgIndex(t, tc.pkgs...))
			if err != nil {
				t.Fatalf("Scan(%s) error = %v, want nil", tc.name, err)
			}
			if !tc.wantHit {
				if len(got.GenericFindings) != 0 {
					t.Errorf("Scan(%s) returned %+v, want 0 findings", tc.name, got.GenericFindings)
				}
				return
			}
			if len(got.GenericFindings) != 1 {
				t.Fatalf("Scan(%s) returned %d findings, want 1", tc.name, len(got.GenericFindings))
			}
			if diff := cmp.Diff(det.DetectedFinding().GenericFindings[0].Adv, got.GenericFindings[0].Adv); diff != "" {
				t.Errorf("Scan(%s) advisory diff (-want +got):\n%s", tc.name, diff)
			}
			if got.GenericFindings[0].Target == nil || !strings.Contains(got.GenericFindings[0].Target.Extra, tc.wantSub) {
				t.Errorf("Scan(%s) Target.Extra = %v, want substring %q", tc.name, got.GenericFindings[0].Target, tc.wantSub)
			}
		})
	}
}

func TestScanRealExtractorPipeline(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		extra   []*extractor.Package
		wantHit bool
		wantSub string
	}{
		{
			name:    "create_vite_vuln_with_live_netport",
			fixture: "testdata/create_vite_vuln",
			extra:   []*extractor.Package{netportPkg(5173, "node /srv/app/node_modules/.bin/vite")},
			wantHit: true,
			wantSub: "package=vite@6.4.5",
		},
		{
			name:    "prod_container_dormant_zero_fp",
			fixture: "testdata/prod_container_dormant",
			wantHit: false,
		},
		{
			name:    "nested_plugin_vite_safe_zero_fp",
			fixture: "testdata/nested_plugin_vite_safe",
			extra:   []*extractor.Package{netportPkg(5173, "node /srv/app/node_modules/.bin/vite --host")},
			wantHit: false,
		},
	}

	pkgExt, err := packagejson.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("packagejson.New() failed: %v", err)
	}
	det := newTestDetector(t)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := copyFixtureToTempDir(t, tc.fixture)
			scanRoot := fakefs.ConfinedScanRoot(t, root)
			inv, _, err := filesystem.Run(t.Context(), &filesystem.Config{
				Stats:      stats.NoopCollector{},
				Extractors: []filesystem.Extractor{pkgExt},
				ScanRoots:  []*scalibrfs.ScanRoot{scanRoot},
			})
			if err != nil {
				t.Fatalf("filesystem.Run(%q) failed: %v", tc.fixture, err)
			}
			if len(inv.Packages) == 0 {
				t.Fatalf("filesystem.Run(%q) extracted 0 packages, want >= 1", tc.fixture)
			}
			allPkgs := slices.Concat(inv.Packages, tc.extra)
			px := makePkgIndex(t, allPkgs...)
			got, _, err := detectorrunner.Run(t.Context(), stats.NoopCollector{}, []detector.Detector{det}, scanRoot, px)
			if err != nil {
				t.Fatalf("detectorrunner.Run(%q) failed: %v", tc.fixture, err)
			}
			if !tc.wantHit {
				if len(got.GenericFindings) != 0 {
					t.Errorf("detectorrunner.Run(%q) returned %+v, want 0 findings", tc.fixture, got.GenericFindings)
				}
				return
			}
			if len(got.GenericFindings) != 1 {
				t.Fatalf("detectorrunner.Run(%q) returned %d findings, want 1", tc.fixture, len(got.GenericFindings))
			}
			if extra := got.GenericFindings[0].Target.Extra; !strings.Contains(extra, tc.wantSub) {
				t.Errorf("detectorrunner.Run(%q) Target.Extra = %q, want substring %q", tc.fixture, extra, tc.wantSub)
			}
		})
	}
}

func TestScanMultiInstanceAndConfinedDirFSViaDetectorRunner(t *testing.T) {
	t.Setenv("TEST_SRCDIR", "")

	outside := t.TempDir()
	outsideCfg := filepath.Join(outside, "vite.config.js")
	if err := os.WriteFile(outsideCfg, []byte("export default { server: { host: true } };\n"), 0o644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", outsideCfg, err)
	}

	root := t.TempDir()
	writeTestFile(t, root, "srv/app1/vite.config.js", []byte("export default { server: { host: true } };\n"))
	writeTestFile(t, root, "proc/101/cmdline", []byte("node\x00/srv/app1/node_modules/.bin/vite\x00"))
	writeTestFile(t, root, "proc/102/cmdline", []byte("node\x00/srv/escape/node_modules/.bin/vite\x00"))
	if err := os.MkdirAll(filepath.Join(root, "srv/escape"), 0o755); err != nil {
		t.Fatalf("os.MkdirAll() failed: %v", err)
	}
	symlinkOrSkipWindows(t, outsideCfg, filepath.Join(root, "srv/escape/vite.config.js"))

	px := makePkgIndex(t,
		vitePkg("vite", "6.4.5", "srv/app1/node_modules/vite/package.json"),
		vitePkg("vite", "7.3.7", "srv/app2/node_modules/vite/package.json"),
		vitePkg("vite", "6.4.5", "srv/escape/node_modules/vite/package.json"),
		netportPkg(5174, "node /srv/app2/node_modules/.bin/vite --host"),
	)
	det := newTestDetector(t)
	got, _, err := detectorrunner.Run(t.Context(), stats.NoopCollector{}, []detector.Detector{det}, fakefs.ConfinedScanRoot(t, root), px)
	if err != nil {
		t.Fatalf("detectorrunner.Run() error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 1 {
		t.Fatalf("detectorrunner.Run() returned %d findings, want 1", len(got.GenericFindings))
	}
	if diff := cmp.Diff(det.DetectedFinding().GenericFindings[0].Adv, got.GenericFindings[0].Adv); diff != "" {
		t.Errorf("detectorrunner.Run() advisory diff (-want +got):\n%s", diff)
	}
	lines := strings.Split(got.GenericFindings[0].Target.Extra, "\n")
	if len(lines) != 2 {
		t.Errorf("detectorrunner.Run() Target.Extra has %d lines (%q), want 2", len(lines), got.GenericFindings[0].Target.Extra)
	}
}

func TestScanAdversarialDoSUnclosedAndDeepOrChain(t *testing.T) {
	det := newTestDetector(t)
	unclosedConfig := strings.Repeat("test:{", 100000) + strings.Repeat("interface {", 10000) + strings.Repeat("type T = {", 10000)
	deepOrConfig := "export default { server: { host: " + strings.Repeat("false || ", 100000) + "'0.0.0.0' } };\n"
	repeatedTypeConfig := strings.Repeat("type ", 400000)

	files := fstest.MapFS{
		"proc/10/cmdline":      {Data: []byte("node\x00/srv/a/node_modules/.bin/vite\x00")},
		"proc/11/cmdline":      {Data: []byte("node\x00/srv/b/node_modules/.bin/vite\x00")},
		"proc/12/cmdline":      {Data: []byte("node\x00/srv/c/node_modules/.bin/vite\x00")},
		"srv/a/vite.config.ts": {Data: []byte(unclosedConfig)},
		"srv/b/vite.config.js": {Data: []byte(deepOrConfig)},
		"srv/c/vite.config.ts": {Data: []byte(repeatedTypeConfig)},
	}
	px := makePkgIndex(t,
		vitePkg("vite", "6.4.5", "srv/a/node_modules/vite/package.json"),
		vitePkg("vite", "6.4.5", "srv/b/node_modules/vite/package.json"),
		vitePkg("vite", "6.4.5", "srv/c/node_modules/vite/package.json"),
	)

	start := time.Now()
	got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: files, Path: "/"}, px)
	if err != nil {
		t.Fatalf("Scan(adversarial DoS) error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 0 {
		t.Errorf("Scan(adversarial DoS) returned %+v, want 0 findings", got.GenericFindings)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Scan(adversarial DoS) took %v, want < 2s", elapsed)
	}
}

func TestScanCanceledContext(t *testing.T) {
	det := newTestDetector(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := det.Scan(ctx, &scalibrfs.ScanRoot{FS: fstest.MapFS{}}, makePkgIndex(t))
	if err == nil {
		t.Errorf("Scan(canceled) error = nil, want context.Canceled")
	}
	if diff := cmp.Diff(inventory.Finding{}, got); diff != "" {
		t.Errorf("Scan(canceled) diff (-want +got):\n%s", diff)
	}
}
