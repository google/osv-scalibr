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
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/detector/cve/cve2026140097"
	"github.com/google/osv-scalibr/extractor"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/testing/fakefs"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func npmPackage(name, version, loc string) *extractor.Package {
	return &extractor.Package{
		Name:     name,
		Version:  version,
		PURLType: purl.TypeNPM,
		Location: extractor.LocationFromPath(loc),
	}
}

func writeTestRoot(t *testing.T, files map[string]string) *scalibrfs.ScanRoot {
	t.Helper()
	root := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("MkdirAll(%q) failed: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("WriteFile(%q) failed: %v", full, err)
		}
	}
	return fakefs.ConfinedScanRoot(t, root)
}

func TestScanDifferentialAndEdgeCases(t *testing.T) {
	tests := []struct {
		name         string
		pkgs         []*extractor.Package
		files        map[string]string
		wantFindings int
		wantExtraSub string
	}{
		{
			name: "vulnerable_vite_7_3_7_with_server_host_true",
			pkgs: []*extractor.Package{npmPackage("vite", "7.3.7", "srv/app/node_modules/vite/package.json")},
			files: map[string]string{
				"srv/app/vite.config.ts": `export default defineConfig({ server: { host: true, port: 5173 } });`,
			},
			wantFindings: 1,
			wantExtraSub: "srv/app/vite.config.ts:server.host=true",
		},
		{
			name: "patched_vite_7_3_8_with_server_host_true",
			pkgs: []*extractor.Package{npmPackage("vite", "7.3.8", "srv/app/node_modules/vite/package.json")},
			files: map[string]string{
				"srv/app/vite.config.ts": `export default { server: { host: true } };`,
			},
			wantFindings: 0,
		},
		{
			name: "vulnerable_vite_6_4_5_with_package_json_host_flag",
			pkgs: []*extractor.Package{npmPackage("vite", "6.4.5", "web/node_modules/.pnpm/vite@6.4.5/node_modules/vite/package.json")},
			files: map[string]string{
				"web/package.json": `{"scripts": {"dev": "vite --host 0.0.0.0 --port 5173"}}`,
			},
			wantFindings: 1,
			wantExtraSub: "web/package.json:scripts.dev(--host)",
		},
		{
			name: "patched_vite_6_4_6",
			pkgs: []*extractor.Package{npmPackage("vite", "6.4.6", "web/node_modules/vite/package.json")},
			files: map[string]string{
				"web/package.json": `{"scripts": {"dev": "vite --host"}}`,
			},
			wantFindings: 0,
		},
		{
			name: "vulnerable_vite_8_1_6_and_8_2_4_and_8_3_6",
			pkgs: []*extractor.Package{
				npmPackage("vite", "8.1.6", "a/node_modules/vite/package.json"),
				npmPackage("vite", "8.2.4", "b/node_modules/vite/package.json"),
				npmPackage("vite", "8.3.6", "c/node_modules/vite/package.json"),
			},
			files: map[string]string{
				"a/vite.config.mjs": "export default { server: { host: '0.0.0.0' } };",
				"b/vite.config.js":  "config.server.host = '::';",
				"c/package.json":    `{"scripts": {"dev": "npx vite --host"}}`,
			},
			wantFindings: 3,
		},
		{
			name: "patched_vite_8_1_7_8_2_5_8_3_7",
			pkgs: []*extractor.Package{
				npmPackage("vite", "8.1.7", "a/node_modules/vite/package.json"),
				npmPackage("vite", "8.2.5", "b/node_modules/vite/package.json"),
				npmPackage("vite", "8.3.7", "c/node_modules/vite/package.json"),
			},
			files: map[string]string{
				"a/vite.config.mjs": "export default { server: { host: true } };",
				"b/vite.config.js":  "export default { server: { host: true } };",
				"c/package.json":    `{"scripts": {"dev": "vite --host"}}`,
			},
			wantFindings: 0,
		},
		{
			name: "vulnerable_vite_plus_1_5_0_vs_patched_1_5_1",
			pkgs: []*extractor.Package{
				npmPackage("vite-plus", "1.5.0", "vp_vuln/package-lock.json"),
				npmPackage("vite-plus", "1.5.1", "vp_safe/package-lock.json"),
			},
			files: map[string]string{
				"vp_vuln/package.json": `{"scripts": {"dev": "vp --host"}}`,
				"vp_safe/package.json": `{"scripts": {"dev": "vp --host"}}`,
			},
			wantFindings: 1,
			wantExtraSub: "package=vite-plus@1.5.0",
		},
		{
			name: "mitigated_commented_preview_hmr_and_loopback_negatives",
			pkgs: []*extractor.Package{npmPackage("vite", "7.3.7", "srv/app/node_modules/vite/package.json")},
			files: map[string]string{
				"srv/app/vite.config.ts": `
					// server: { host: true }
					/* server: { host: '0.0.0.0' } */
					export default {
						preview: { host: true },
						server: {
							host: '127.0.0.2',
							hmr: { host: '0.0.0.0' },
						},
					};
				`,
				"srv/app/package.json": `{
					"scripts": {
						"dev": "vite --host localhost",
						"dev2": "vite --host=127.0.0.1",
						"dev3": "vite --host=127.0.0.2",
						"build": "vite build --host",
						"preview": "vite -c vite.config.ts preview --host"
					}
				}`,
				"srv/app/vite.config.ts.bak": `export default { server: { host: true } };`,
			},
			wantFindings: 0,
		},
		{
			name: "vite_3_x_out_of_affected_range",
			pkgs: []*extractor.Package{npmPackage("vite", "3.2.9", "old/node_modules/vite/package.json")},
			files: map[string]string{
				"old/vite.config.js": `export default { server: { host: true } };`,
			},
			wantFindings: 0,
		},
		{
			name: "quoted_keys_regex_literals_and_runner_flag_wrappers",
			pkgs: []*extractor.Package{
				npmPackage("vite", "7.3.7", "q1/node_modules/vite/package.json"),
				npmPackage("vite", "7.3.7", "q2/node_modules/vite/package.json"),
				npmPackage("vite", "7.3.7", "q3/node_modules/vite/package.json"),
				npmPackage("vite", "7.3.7", "q4/node_modules/vite/package.json"),
			},
			files: map[string]string{
				"q1/vite.config.js": `const stripQuotes = /'/g; export default { "server": { "host": '0.0.0.0' } };`,
				"q2/package.json":   `{"scripts": {"dev": "cross-env NODE_ENV=dev dotenv -e .env.local -- npx -y vite --host"}}`,
				"q3/package.json":   `{"scripts": {"dev": "node api.js & pnpm --filter web exec vite --host=0.0.0.0"}}`,
				"q4/package.json":   `{"scripts": {"dev": "bun --cwd app vite --host"}}`,
			},
			wantFindings: 4,
		},
		{
			name: "string_literals_inside_server_block_and_multiline_ternary_no_fp",
			pkgs: []*extractor.Package{npmPackage("vite", "7.3.7", "fp/node_modules/vite/package.json")},
			files: map[string]string{
				"fp/vite.config.ts": `
					const help = "server.host = true and server: { host: '0.0.0.0' }";
					export default {
						server: {
							note: "do not set\nhost: true",
							cors: isProd ?
								host : true,
							origin: useCustom ? cfg.host : 'http://0.0.0.0:3000',
							port: 5173,
						},
					};
				`,
			},
			wantFindings: 0,
		},
		{
			name: "transitive_nested_and_direct_patched_override_over_pnpm_store",
			pkgs: []*extractor.Package{
				npmPackage("vite", "7.3.7", "app/node_modules/some-tool/node_modules/vite/package.json"),
				npmPackage("vite", "7.3.7", "pnpm_app/node_modules/.pnpm/vite@7.3.7/node_modules/vite/package.json"),
				npmPackage("vite", "7.3.8", "pnpm_app/node_modules/vite/package.json"),
				npmPackage("vite", "7.3.7", "pnpm_trans/node_modules/.pnpm/other@1.0.0/node_modules/vite/package.json"),
			},
			files: map[string]string{
				"app/vite.config.ts":        `export default { server: { host: true } };`,
				"pnpm_app/vite.config.ts":   `export default { server: { host: true } };`,
				"pnpm_trans/vite.config.ts": `export default { server: { host: true } };`,
			},
			wantFindings: 0,
		},
		{
			name: "hoisted_monorepo_workspaces_yarn_object_and_pnpm_yaml",
			pkgs: []*extractor.Package{
				npmPackage("vite", "7.3.7", "mono/node_modules/vite/package.json"),
				npmPackage("vite", "7.3.7", "pmono/node_modules/vite/package.json"),
			},
			files: map[string]string{
				"mono/package.json":                             `{"workspaces": {"packages": ["apps/*"]}}`,
				"mono/apps/web/vite.config.ts":                  `export default { server: { host: true } };`,
				"mono/apps/safe/vite.config.ts":                 `export default { server: { host: true } };`,
				"mono/apps/safe/node_modules/vite/package.json": `{"name":"vite","version":"7.3.8"}`,
				"pmono/pnpm-workspace.yaml":                     "packages:\n  - 'ui/*' # frontend apps\n",
				"pmono/ui/portal/vite.config.ts":                `export default { server: { host: '0.0.0.0' } };`,
			},
			wantFindings: 2,
			wantExtraSub: "project=mono/apps/web",
		},
		{
			name: "nested_server_blocks_stay_linear_without_oom",
			pkgs: []*extractor.Package{npmPackage("vite", "7.3.7", "dos/node_modules/vite/package.json")},
			files: map[string]string{
				"dos/vite.config.js": strings.Repeat("server:{", 5000) + strings.Repeat("}", 5000),
			},
			wantFindings: 0,
		},
	}

	det, err := cve2026140097.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			px, err := packageindex.New(tc.pkgs)
			if err != nil {
				t.Fatalf("packageindex.New() failed: %v", err)
			}
			scanRoot := writeTestRoot(t, tc.files)
			got, err := det.Scan(t.Context(), scanRoot, px)
			if err != nil {
				t.Fatalf("Scan() failed: %v", err)
			}
			if len(got.GenericFindings) != tc.wantFindings {
				t.Fatalf("Scan() returned %d findings, want %d: %+v", len(got.GenericFindings), tc.wantFindings, got.GenericFindings)
			}
			if tc.wantExtraSub != "" {
				if got.GenericFindings[0].Target == nil {
					t.Fatalf("Scan() finding[0].Target = nil, want non-nil")
				}
				if !strings.Contains(got.GenericFindings[0].Target.Extra, tc.wantExtraSub) {
					t.Errorf("Scan() Target.Extra = %q, want substring %q", got.GenericFindings[0].Target.Extra, tc.wantExtraSub)
				}
			}
		})
	}
}

func TestDetectedFindingAndMultiInstanceAdvisoryConsistency(t *testing.T) {
	det, err := cve2026140097.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}
	declared := det.DetectedFinding()
	if len(declared.GenericFindings) != 1 {
		t.Fatalf("DetectedFinding() returned %d findings, want 1", len(declared.GenericFindings))
	}
	if declared.GenericFindings[0].Target != nil {
		t.Errorf("DetectedFinding().Target = %+v, want nil", declared.GenericFindings[0].Target)
	}

	px, err := packageindex.New([]*extractor.Package{
		npmPackage("vite", "7.3.7", "app1/node_modules/vite/package.json"),
		npmPackage("vite", "6.4.5", "app2/node_modules/vite/package.json"),
	})
	if err != nil {
		t.Fatalf("packageindex.New() failed: %v", err)
	}
	scanRoot := writeTestRoot(t, map[string]string{
		"app1/vite.config.ts": `export default { server: { host: true } };`,
		"app2/package.json":   `{"scripts": {"dev": "vite --host"}}`,
	})
	got, err := det.Scan(t.Context(), scanRoot, px)
	if err != nil {
		t.Fatalf("Scan() failed: %v", err)
	}
	if len(got.GenericFindings) != 2 {
		t.Fatalf("Scan() returned %d findings, want 2", len(got.GenericFindings))
	}
	for i, f := range got.GenericFindings {
		if diff := cmp.Diff(declared.GenericFindings[0].Adv, f.Adv); diff != "" {
			t.Errorf("Scan() finding[%d].Adv differs from DetectedFinding().Adv (-want +got):\n%s", i, diff)
		}
	}
}

func TestScanRootSymlinkConfinement(t *testing.T) {
	// Disable Blaze ConfinedDirFS fallback so real os.Root confinement is exercised.
	t.Setenv("TEST_SRCDIR", "")

	outsideDir := t.TempDir()
	outsideCfg := filepath.Join(outsideDir, "secret.ts")
	if err := os.WriteFile(outsideCfg, []byte(`export default { server: { host: true } };`), 0o600); err != nil {
		t.Fatalf("WriteFile(outsideCfg) failed: %v", err)
	}

	scanRootDir := t.TempDir()
	appDir := filepath.Join(scanRootDir, "app")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("MkdirAll(appDir) failed: %v", err)
	}
	if err := os.Symlink(outsideCfg, filepath.Join(appDir, "vite.config.ts")); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("os.Symlink requires elevated privileges on Windows: %v", err)
		}
		t.Fatalf("Symlink() failed: %v", err)
	}

	px, err := packageindex.New([]*extractor.Package{
		npmPackage("vite", "7.3.7", "app/node_modules/vite/package.json"),
	})
	if err != nil {
		t.Fatalf("packageindex.New() failed: %v", err)
	}
	det, err := cve2026140097.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("New() failed: %v", err)
	}

	got, err := det.Scan(t.Context(), fakefs.ConfinedScanRoot(t, scanRootDir), px)
	if err != nil {
		t.Fatalf("Scan() failed: %v", err)
	}
	if diff := cmp.Diff(inventory.Finding{}, got); diff != "" {
		t.Errorf("Scan() escaped scanRoot via symlink (-want +got):\n%s", diff)
	}
}
