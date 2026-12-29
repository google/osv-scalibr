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

package cve2026145650_test

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/detector"
	"github.com/google/osv-scalibr/detector/cve/cve2026145650"
	"github.com/google/osv-scalibr/detector/detectorrunner"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagejson"
	"github.com/google/osv-scalibr/extractor/filesystem/os/homebrew"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"
	"github.com/google/osv-scalibr/testing/fakefs"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func newTestDetector(t *testing.T) *cve2026145650.Detector {
	t.Helper()
	d, err := cve2026145650.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cve2026145650.New() failed: %v", err)
	}
	return d.(*cve2026145650.Detector)
}

func makePkgIndex(t *testing.T, pkgs ...*extractor.Package) *packageindex.PackageIndex {
	t.Helper()
	px, err := packageindex.New(pkgs)
	if err != nil {
		t.Fatalf("packageindex.New() failed: %v", err)
	}
	return px
}

func npmPkg(name, version, loc string) *extractor.Package {
	return &extractor.Package{
		Name:     name,
		Version:  version,
		PURLType: purl.TypeNPM,
		Location: extractor.LocationFromPath(loc),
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

func TestDetectorMetadata(t *testing.T) {
	det := newTestDetector(t)
	if got := det.Name(); got != cve2026145650.Name {
		t.Errorf("Name() = %q, want %q", got, cve2026145650.Name)
	}
	if diff := cmp.Diff([]string{packagejson.Name}, det.RequiredExtractors()); diff != "" {
		t.Errorf("RequiredExtractors() diff (-want +got):\n%s", diff)
	}
	if got := det.DetectedFinding().GenericFindings; len(got) != 1 || got[0].Target != nil {
		t.Errorf("DetectedFinding().GenericFindings = %+v, want 1 finding with Target == nil", got)
	}
}

func TestScanMatrix(t *testing.T) {
	globalVulnPnpm := npmPkg("pnpm", "12.9.0", "usr/local/lib/node_modules/pnpm/package.json")
	globalPatchedPnpm := npmPkg("pnpm", "12.10.0", "usr/local/lib/node_modules/pnpm/package.json")
	globalOldPnpm := npmPkg("pnpm", "11.9.0", "usr/local/lib/node_modules/pnpm/package.json")

	tests := []struct {
		name    string
		files   fstest.MapFS
		pkgs    []*extractor.Package
		wantHit bool
		wantSub string
	}{
		{
			name: "vuln_workspace_inherited_from_parent",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml":       {Data: []byte("packages:\n  - packages/*\nenableGlobalVirtualStore: true\n")},
				"srv/ws/packages/app/package.json": {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("app", "1.0.0", "srv/ws/packages/app/package.json")},
			wantHit: true,
			wantSub: "enableGlobalVirtualStore=true",
		},
		{
			name: "vuln_virtual_store_type_global",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("virtualStoreType: global\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("app", "1.0.0", "srv/ws/package.json")},
			wantHit: true,
			wantSub: "virtualStoreType=global",
		},
		{
			name: "vuln_virtual_store_type_overrides_gvs_false",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: false\nvirtualStoreType: global\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("app", "1.0.0", "srv/ws/package.json")},
			wantHit: true,
			wantSub: "virtualStoreType=global",
		},
		{
			name: "safe_virtual_store_type_project_overrides_gvs_true",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\nvirtualStoreType: project\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("app", "1.0.0", "srv/ws/package.json")},
			wantHit: false,
		},
		{
			name: "safe_patched_12_10_0",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs:    []*extractor.Package{globalPatchedPnpm, npmPkg("app", "1.0.0", "srv/ws/package.json")},
			wantHit: false,
		},
		{
			name: "safe_patched_global_beats_dormant_local_vuln_pnpm",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalPatchedPnpm,
				npmPkg("pnpm", "12.9.0", "opt/legacy/node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: false,
		},
		{
			name: "safe_pre_v12_11_9_0",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs:    []*extractor.Package{globalOldPnpm, npmPkg("app", "1.0.0", "srv/ws/package.json")},
			wantHit: false,
		},
		{
			name: "safe_package_manager_pin_overrides_vuln_global",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0","packageManager":"pnpm@12.10.0+sha512.deadbeef"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("app", "1.0.0", "srv/ws/package.json")},
			wantHit: false,
		},
		{
			name: "safe_non_pnpm_package_manager_pin_ignored",
			files: fstest.MapFS{
				"srv/yarnapp/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/yarnapp/package.json":        {Data: []byte(`{"name":"yarnapp","version":"1.0.0","packageManager":"yarn@4.5.0"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("yarnapp", "1.0.0", "srv/yarnapp/package.json")},
			wantHit: false,
		},
		{
			name: "vuln_standalone_user_gvs_not_suppressed_by_unrelated_yarn_project",
			files: fstest.MapFS{
				"home/dev/.config/pnpm/config.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"home/dev/yarnapp/package.json":     {Data: []byte(`{"name":"yarnapp","version":"1.0.0","packageManager":"yarn@4.5.0"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("yarnapp", "1.0.0", "home/dev/yarnapp/package.json")},
			wantHit: true,
			wantSub: "project=home/dev; pnpm_version=12.9.0",
		},
		{
			name: "vuln_package_manager_pin_overrides_patched_global",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0","packageManager":"pnpm@12.9.0"}`)},
			},
			pkgs:    []*extractor.Package{globalPatchedPnpm, npmPkg("app", "1.0.0", "srv/ws/package.json")},
			wantHit: true,
			wantSub: "pnpm_version=12.9.0",
		},
		{
			name: "safe_legacy_npmrc_kebab_yaml_and_comments_ignored_by_v12",
			files: fstest.MapFS{
				"srv/app/.npmrc":                {Data: []byte("enable-global-virtual-store=true\n")},
				"srv/app/package.json":          {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
				"srv/kebab/pnpm-workspace.yaml": {Data: []byte("enable-global-virtual-store: true\n# enableGlobalVirtualStore: true\n")},
				"srv/kebab/package.json":        {Data: []byte(`{"name":"kebab","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("app", "1.0.0", "srv/app/package.json"),
				npmPkg("kebab", "1.0.0", "srv/kebab/package.json"),
			},
			wantHit: false,
		},
		{
			name: "vuln_user_config_yaml_with_project_outside_home",
			files: fstest.MapFS{
				"home/dev/.config/pnpm/config.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"workspace/proj/package.json":       {Data: []byte(`{"name":"proj","version":"1.0.0"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("proj", "1.0.0", "workspace/proj/package.json")},
			wantHit: true,
			wantSub: "home/dev/.config/pnpm/config.yaml",
		},
		{
			name: "vuln_standalone_user_config_yaml_without_projects",
			files: fstest.MapFS{
				"home/dev/.config/pnpm/config.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm},
			wantHit: true,
			wantSub: "project=home/dev; pnpm_version=12.9.0",
		},
		{
			name: "safe_workspace_false_overrides_user_config_yaml",
			files: fstest.MapFS{
				"home/dev/.config/pnpm/config.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"home/dev/proj/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: false\n")},
				"home/dev/proj/package.json":        {Data: []byte(`{"name":"proj","version":"1.0.0"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("proj", "1.0.0", "home/dev/proj/package.json")},
			wantHit: false,
		},
		{
			name: "safe_testdata_ignored",
			files: fstest.MapFS{
				"repo/testdata/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"repo/testdata/ws/package.json":        {Data: []byte(`{"name":"fixture","version":"1.0.0"}`)},
			},
			pkgs:    []*extractor.Package{globalVulnPnpm, npmPkg("fixture", "1.0.0", "repo/testdata/ws/package.json")},
			wantHit: false,
		},
		{
			name: "vuln_older_nvm_pnpm_v10_does_not_suppress_v12_9_0",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				npmPkg("pnpm", "10.28.0", "home/dev/.nvm/versions/node/v20/lib/node_modules/pnpm/package.json"),
				npmPkg("pnpm", "12.9.0", "home/dev/.nvm/versions/node/v22/lib/node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: true,
			wantSub: "pnpm_version=12.9.0",
		},
		{
			name: "vuln_custom_non_home_dir_via_package_ancestor",
			files: fstest.MapFS{
				"var/workstations/alice/.config/pnpm/config.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"var/workstations/alice/repo/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("app", "1.0.0", "var/workstations/alice/repo/package.json"),
			},
			wantHit: true,
			wantSub: "var/workstations/alice/.config/pnpm/config.yaml",
		},
		{
			name: "vuln_custom_home_via_etc_passwd_and_user_nvm",
			files: fstest.MapFS{
				"etc/passwd": {Data: []byte("alice:x:1000:1000::/var/home/alice:/bin/bash\n")},
				"var/home/alice/.config/pnpm/config.yaml": {Data: []byte("virtualStoreType: global\n")},
			},
			pkgs: []*extractor.Package{
				npmPkg("pnpm", "12.9.0", "var/home/alice/.nvm/versions/node/v22/lib/node_modules/pnpm/package.json"),
			},
			wantHit: true,
			wantSub: "pnpm_version=12.9.0",
		},
		{
			name: "safe_stale_corepack_cache_not_promoted_to_global",
			files: fstest.MapFS{
				"etc/passwd": {Data: []byte("alice:x:1000:1000::/var/home/alice:/bin/bash\n")},
				"var/home/alice/.config/pnpm/config.yaml":                    {Data: []byte("virtualStoreType: global\n")},
				"var/home/alice/.cache/node/corepack/v1/pnpm/12.9.0/pnpm.js": {Data: []byte("// cached\n")},
			},
			pkgs: []*extractor.Package{
				globalOldPnpm,
				npmPkg("pnpm", "12.9.0", "var/home/alice/.cache/node/corepack/v1/pnpm/12.9.0/package.json"),
			},
			wantHit: false,
		},
		{
			name: "vuln_other_user_patched_nvm_does_not_blind_system_global",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("pnpm", "12.10.0", "home/alice/.nvm/versions/node/v22/lib/node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: true,
			wantSub: "pnpm_version=12.9.0",
		},
		{
			name: "safe_local_patched_pnpm_overrides_vuln_global",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("pnpm", "12.10.0", "srv/ws/node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: false,
		},
		{
			name: "safe_transitive_nested_vuln_pnpm_ignored",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalPatchedPnpm,
				npmPkg("pnpm", "12.9.0", "srv/ws/node_modules/some-tool/node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: false,
		},
		{
			name: "vuln_workspace_enable_gvs_true_overrides_user_virtual_store_project",
			files: fstest.MapFS{
				"home/dev/.config/pnpm/config.yaml": {Data: []byte("virtualStoreType: project\n")},
				"home/dev/ws/pnpm-workspace.yaml":   {Data: []byte("enableGlobalVirtualStore: true\n")},
				"home/dev/ws/package.json":          {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("app", "1.0.0", "home/dev/ws/package.json"),
			},
			wantHit: true,
			wantSub: "enableGlobalVirtualStore=true",
		},
		{
			name: "safe_empty_nested_workspace_yaml_stops_parent_gvs_inheritance",
			files: fstest.MapFS{
				"srv/outer/pnpm-workspace.yaml":       {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/outer/sub/pnpm-workspace.yaml":   {Data: []byte("")},
				"srv/outer/sub/apps/web/package.json": {Data: []byte(`{"name":"web","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("web", "1.0.0", "srv/outer/sub/apps/web/package.json"),
			},
			wantHit: false,
		},
		{
			name: "safe_homebrew_cellar_keeps_highest_patched_keg",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				{Name: "pnpm", Version: "12.9.0", PURLType: purl.TypeBrew, Location: extractor.LocationFromPath("opt/homebrew/Cellar/pnpm/12.9.0/INSTALL_RECEIPT.json")},
				{Name: "pnpm", Version: "12.10.0", PURLType: purl.TypeBrew, Location: extractor.LocationFromPath("opt/homebrew/Cellar/pnpm/12.10.0/INSTALL_RECEIPT.json")},
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: false,
		},
		{
			name: "vuln_standalone_self_managed_pnpm_and_windows_nvm",
			files: fstest.MapFS{
				"Users/dev/AppData/Local/pnpm/config/config.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"Users/dev/src/app/package.json":                  {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				npmPkg("pnpm", "12.9.0", "Users/dev/AppData/Roaming/nvm/v22.14.0/node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "Users/dev/src/app/package.json"),
			},
			wantHit: true,
			wantSub: "pnpm_version=12.9.0",
		},
		{
			name: "safe_nested_workspace_boundary_stops_parent_gvs_inheritance",
			files: fstest.MapFS{
				"srv/outer/pnpm-workspace.yaml":       {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/outer/sub/pnpm-workspace.yaml":   {Data: []byte("packages:\n  - apps/*\n")},
				"srv/outer/sub/apps/web/package.json": {Data: []byte(`{"name":"web","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("web", "1.0.0", "srv/outer/sub/apps/web/package.json"),
			},
			wantHit: false,
		},
		{
			name: "vuln_homebrew_cellar_npm_package_json",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				npmPkg("pnpm", "12.9.0", "opt/homebrew/Cellar/pnpm/12.9.0/libexec/lib/node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: true,
			wantSub: "pnpm_version=12.9.0",
		},
		{
			name: "safe_homebrew_cellar_npm_package_json_keeps_highest_patched_keg",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				npmPkg("pnpm", "12.9.0", "opt/homebrew/Cellar/pnpm/12.9.0/libexec/lib/node_modules/pnpm/package.json"),
				npmPkg("pnpm", "12.10.0", "opt/homebrew/Cellar/pnpm/12.10.0/libexec/lib/node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: false,
		},
		{
			name: "safe_root_level_local_patched_pnpm_overrides_vuln_global",
			files: fstest.MapFS{
				"pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("pnpm", "12.10.0", "node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "package.json"),
			},
			wantHit: false,
		},
		{
			name: "vuln_root_level_local_pnpm_overrides_patched_global",
			files: fstest.MapFS{
				"pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalPatchedPnpm,
				npmPkg("pnpm", "12.9.0", "node_modules/pnpm/package.json"),
				npmPkg("app", "1.0.0", "package.json"),
			},
			wantHit: true,
			wantSub: "project=.; pnpm_version=12.9.0",
		},
		{
			name: "safe_corepack_and_pnpm_tools_cache_not_promoted_to_project_root",
			files: fstest.MapFS{
				"home/dev/.config/pnpm/config.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"home/dev/proj/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: false\n")},
				"home/dev/proj/package.json":        {Data: []byte(`{"name":"proj","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("proj", "1.0.0", "home/dev/proj/package.json"),
				npmPkg("pnpm", "12.9.0", "home/dev/.cache/node/corepack/v1/pnpm/12.9.0/package.json"),
				npmPkg("pnpm", "12.9.0", "home/dev/.local/share/pnpm/.tools/pnpm/12.9.0/package.json"),
			},
			wantHit: false,
		},
		{
			name: "safe_testdata_user_config_fixture_not_promoted_to_home",
			files: fstest.MapFS{
				"repo/testdata/home/alice/.config/pnpm/config.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"repo/testdata/home/alice/app/package.json":         {Data: []byte(`{"name":"fixture","version":"1.0.0"}`)},
				"srv/real/package.json":                             {Data: []byte(`{"name":"real","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				globalVulnPnpm,
				npmPkg("fixture", "1.0.0", "repo/testdata/home/alice/app/package.json"),
				npmPkg("real", "1.0.0", "srv/real/package.json"),
			},
			wantHit: false,
		},
		{
			name: "safe_homebrew_bottle_revision_12_10_0_1",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				{Name: "pnpm", Version: "12.10.0_1", PURLType: purl.TypeBrew, Location: extractor.LocationFromPath("opt/homebrew/Cellar/pnpm/12.10.0_1/INSTALL_RECEIPT.json")},
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: false,
		},
		{
			name: "vuln_homebrew_bottle_revision_12_9_0_1",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				{Name: "pnpm", Version: "12.9.0_1", PURLType: purl.TypeBrew, Location: extractor.LocationFromPath("opt/homebrew/Cellar/pnpm/12.9.0_1/INSTALL_RECEIPT.json")},
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: true,
			wantSub: "pnpm_version=12.9.0_1",
		},
		{
			name: "safe_homebrew_cellar_bottle_revision_beats_older_keg",
			files: fstest.MapFS{
				"srv/ws/pnpm-workspace.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
				"srv/ws/package.json":        {Data: []byte(`{"name":"app","version":"1.0.0"}`)},
			},
			pkgs: []*extractor.Package{
				{Name: "pnpm", Version: "12.9.0", PURLType: purl.TypeBrew, Location: extractor.LocationFromPath("opt/homebrew/Cellar/pnpm/12.9.0/INSTALL_RECEIPT.json")},
				{Name: "pnpm", Version: "12.10.0_1", PURLType: purl.TypeBrew, Location: extractor.LocationFromPath("opt/homebrew/Cellar/pnpm/12.10.0_1/INSTALL_RECEIPT.json")},
				npmPkg("app", "1.0.0", "srv/ws/package.json"),
			},
			wantHit: false,
		},
	}

	det := newTestDetector(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: tc.files}, makePkgIndex(t, tc.pkgs...))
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

// TestScanVersionlessWorkspaceRootWithRealPackageJSONExtractor verifies that a
// real pnpm monorepo root package.json lacking "version" (which SCALIBR's
// javascript/packagejson extractor skips) is still detected via its node_modules.
func TestScanVersionlessWorkspaceRootWithRealPackageJSONExtractor(t *testing.T) {
	t.Setenv("TEST_SRCDIR", "")
	root := t.TempDir()
	writeTestFile(t, root, "srv/mono/package.json", []byte(`{"private":true,"packageManager":"pnpm@12.9.0"}`))
	writeTestFile(t, root, "srv/mono/pnpm-workspace.yaml", []byte("enableGlobalVirtualStore: true\n"))
	writeTestFile(t, root, "srv/mono/node_modules/left-pad/package.json", []byte(`{"name":"left-pad","version":"1.3.0"}`))

	ext, err := packagejson.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("packagejson.New() failed: %v", err)
	}
	scanRoot := fakefs.ConfinedScanRoot(t, root)
	inv, _, err := filesystem.Run(t.Context(), &filesystem.Config{
		Stats:      stats.NoopCollector{},
		Extractors: []filesystem.Extractor{ext},
		ScanRoots:  []*scalibrfs.ScanRoot{scanRoot},
	})
	if err != nil {
		t.Fatalf("filesystem.Run() failed: %v", err)
	}
	px := makePkgIndex(t, inv.Packages...)
	det := newTestDetector(t)
	got, _, err := detectorrunner.Run(t.Context(), stats.NoopCollector{}, []detector.Detector{det}, scanRoot, px)
	if err != nil {
		t.Fatalf("detectorrunner.Run() failed: %v", err)
	}
	if len(got.GenericFindings) != 1 {
		t.Fatalf("detectorrunner.Run() returned %d findings, want 1", len(got.GenericFindings))
	}
	if !strings.Contains(got.GenericFindings[0].Target.Extra, "project=srv/mono; pnpm_version=12.9.0") {
		t.Errorf("Target.Extra = %q, want srv/mono pnpm@12.9.0 hit", got.GenericFindings[0].Target.Extra)
	}
}

func TestScanMultiInstanceViaDetectorRunner(t *testing.T) {
	det := newTestDetector(t)
	files := fstest.MapFS{
		"srv/ws1/pnpm-workspace.yaml":         {Data: []byte("enableGlobalVirtualStore: true\n")},
		"srv/ws1/package.json":                {Data: []byte(`{"name":"a","version":"1.0.0"}`)},
		"srv/ws2/pnpm-workspace.yaml":         {Data: []byte("virtualStoreType: global\n")},
		"srv/ws2/package.json":                {Data: []byte(`{"name":"b","version":"1.0.0"}`)},
		"home/alice/.config/pnpm/config.yaml": {Data: []byte("enableGlobalVirtualStore: true\n")},
	}
	px := makePkgIndex(t,
		npmPkg("pnpm", "12.9.0", "usr/local/lib/node_modules/pnpm/package.json"),
		npmPkg("a", "1.0.0", "srv/ws1/package.json"),
		npmPkg("b", "1.0.0", "srv/ws2/package.json"),
	)
	got, _, err := detectorrunner.Run(t.Context(), stats.NoopCollector{}, []detector.Detector{det}, &scalibrfs.ScanRoot{FS: files}, px)
	if err != nil {
		t.Fatalf("detectorrunner.Run() error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 1 {
		t.Fatalf("detectorrunner.Run() returned %d findings, want 1", len(got.GenericFindings))
	}
	if diff := cmp.Diff(det.DetectedFinding().GenericFindings[0].Adv, got.GenericFindings[0].Adv); diff != "" {
		t.Errorf("detectorrunner.Run() advisory diff (-want +got):\n%s", diff)
	}
	if lines := strings.Split(got.GenericFindings[0].Target.Extra, "\n"); len(lines) != 3 {
		t.Errorf("detectorrunner.Run() Target.Extra has %d lines (%q), want 3 (ws1 + ws2 + home/alice)", len(lines), got.GenericFindings[0].Target.Extra)
	}
}

func TestScanConfinedDirFSSymlinkEscapeRejected(t *testing.T) {
	t.Setenv("TEST_SRCDIR", "")

	outside := t.TempDir()
	outsideCfg := filepath.Join(outside, "evil.yaml")
	if err := os.WriteFile(outsideCfg, []byte("enableGlobalVirtualStore: true\n"), 0o644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", outsideCfg, err)
	}

	root := t.TempDir()
	writeTestFile(t, root, "srv/ws/package.json", []byte(`{"name":"app","version":"1.0.0"}`))
	symlinkOrSkipWindows(t, outsideCfg, filepath.Join(root, "srv/ws/pnpm-workspace.yaml"))

	px := makePkgIndex(t,
		npmPkg("pnpm", "12.9.0", "usr/local/lib/node_modules/pnpm/package.json"),
		npmPkg("app", "1.0.0", "srv/ws/package.json"),
	)
	det := newTestDetector(t)
	got, err := det.Scan(t.Context(), fakefs.ConfinedScanRoot(t, root), px)
	if err != nil {
		t.Fatalf("Scan(escaped symlink) error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 0 {
		t.Errorf("Scan(escaped symlink) returned %+v, want 0 findings", got.GenericFindings)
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

func TestScanRealExtractorPipeline(t *testing.T) {
	tests := []struct {
		name    string
		fixture string
		wantHit bool
		wantSub string
	}{
		{
			name:    "gvs_workspace_with_coexisting_pnpm_v10",
			fixture: "testdata/gvs_workspace_vuln",
			wantHit: true,
			wantSub: "pnpm_version=12.9.0",
		},
		{
			name:    "homebrew_macos_pnpm_and_user_config",
			fixture: "testdata/homebrew_macos_vuln",
			wantHit: true,
			wantSub: "virtualStoreType=global",
		},
		{
			name:    "nested_workspace_boundary_safe",
			fixture: "testdata/nested_workspace_safe",
			wantHit: false,
		},
	}

	pkgExt, err := packagejson.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("packagejson.New() failed: %v", err)
	}
	brewExt, err := homebrew.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("homebrew.New() failed: %v", err)
	}
	det := newTestDetector(t)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := copyFixtureToTempDir(t, tc.fixture)
			scanRoot := fakefs.ConfinedScanRoot(t, root)
			inv, _, err := filesystem.Run(t.Context(), &filesystem.Config{
				Stats:      stats.NoopCollector{},
				Extractors: []filesystem.Extractor{pkgExt, brewExt},
				ScanRoots:  []*scalibrfs.ScanRoot{scanRoot},
			})
			if err != nil {
				t.Fatalf("filesystem.Run(%q) failed: %v", tc.fixture, err)
			}
			if len(inv.Packages) == 0 {
				t.Fatalf("filesystem.Run(%q) extracted 0 packages, want >= 1", tc.fixture)
			}
			px := makePkgIndex(t, inv.Packages...)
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

func TestScanConfigReadBudgetBounded(t *testing.T) {
	files := fstest.MapFS{}
	pkgs := []*extractor.Package{npmPkg("pnpm", "12.9.0", "usr/local/lib/node_modules/pnpm/package.json")}
	bigPad := strings.Repeat("# padding\n", 10000) // ~100 KiB each; 300 projects > 16 MiB total cap.
	for i := range 300 {
		dir := fmt.Sprintf("srv/proj%03d", i)
		files[dir+"/package.json"] = &fstest.MapFile{Data: []byte(`{"name":"p","version":"1.0.0"}`)}
		files[dir+"/pnpm-workspace.yaml"] = &fstest.MapFile{Data: []byte(bigPad)}
		pkgs = append(pkgs, npmPkg(fmt.Sprintf("p%d", i), "1.0.0", dir+"/package.json"))
	}
	det := newTestDetector(t)
	got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: files}, makePkgIndex(t, pkgs...))
	if err != nil {
		t.Fatalf("Scan(large monorepo budget) error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 0 {
		t.Errorf("Scan(large monorepo budget) returned %+v, want 0 findings", got.GenericFindings)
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
