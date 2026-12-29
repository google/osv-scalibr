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

package cve202438474_test

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/detector"
	"github.com/google/osv-scalibr/detector/cve/cve202438474"
	"github.com/google/osv-scalibr/detector/detectorrunner"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/os/apk"
	apkmeta "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/os/dpkg"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	rpmmeta "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"
	"github.com/google/osv-scalibr/testing/fakefs"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func newTestDetector(t *testing.T) *cve202438474.Detector {
	t.Helper()
	d, err := cve202438474.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("cve202438474.New() failed: %v", err)
	}
	return d.(*cve202438474.Detector)
}

func makePkgIndex(t *testing.T, pkgs ...*extractor.Package) *packageindex.PackageIndex {
	t.Helper()
	px, err := packageindex.New(pkgs)
	if err != nil {
		t.Fatalf("packageindex.New() failed: %v", err)
	}
	return px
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
	if got := det.Name(); got != cve202438474.Name {
		t.Errorf("Name() = %q, want %q", got, cve202438474.Name)
	}
	if got := det.Version(); got != 0 {
		t.Errorf("Version() = %d, want 0", got)
	}
	if got := det.RequiredExtractors(); len(got) != 0 {
		t.Errorf("RequiredExtractors() = %v, want empty slice for single-OS ExplicitPlugins", got)
	}
	if got := det.OptionalExtractors(); len(got) != 3 {
		t.Errorf("OptionalExtractors() = %v, want 3 OS extractors", got)
	}
	if got := det.DetectedFinding().GenericFindings; len(got) != 1 || got[0].Target != nil {
		t.Errorf("DetectedFinding().GenericFindings = %+v, want 1 finding with Target == nil", got)
	}
}

func TestScanMatrix(t *testing.T) {
	// Place the Apache/2.4.59 banner right across the 64 KiB streaming chunk
	// boundary to exercise chunk-overlap scanning without loading the whole file.
	boundaryBinary := append(bytes.Repeat([]byte("A"), 65532), []byte("Apache/2.4.59 (Unix)\x00")...)
	patchedBinary := []byte("ELF...Apache/2.4.60 (Unix)\x00")
	ubuntuOldBanner := []byte("ELF...Apache/2.4.58 (Ubuntu)\x00")

	baseVulnHTTPDConf := strings.Join([]string{
		`ServerRoot "/usr/local/apache2"`,
		`LoadModule rewrite_module modules/mod_rewrite.so`,
		`Include conf/extra/app.conf`,
	}, "\n")

	ubuntuApacheConf := strings.Join([]string{
		`IncludeOptional mods-enabled/*.load`,
		`IncludeOptional sites-enabled/*.conf`,
	}, "\n")
	ubuntuRewriteLoad := "LoadModule rewrite_module /usr/lib/apache2/modules/mod_rewrite.so\n"
	ubuntuVulnSite := "<VirtualHost *:80>\n  RewriteEngine On\n  RewriteRule ^/app/(.*)$ /usr/lib/cgi-bin/$1.sh [L]\n</VirtualHost>\n"

	tests := []struct {
		name    string
		files   fstest.MapFS
		pkgs    []*extractor.Package
		wantHit bool
		wantSub string
	}{
		{
			name: "vuln_source_binary_chunk_boundary_include",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":           {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf":     {Data: []byte(baseVulnHTTPDConf)},
				"usr/local/apache2/conf/extra/app.conf": {Data: []byte("RewriteEngine On\nRewriteRule ^/app/(.*)$ /usr/local/apache2/cgi-bin/$1.sh [L,E=SECRET:topsecret123]\n")},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/extra/app.conf:2",
		},
		{
			name: "safe_upstream_2460",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":           {Data: patchedBinary},
				"usr/local/apache2/conf/httpd.conf":     {Data: []byte(baseVulnHTTPDConf)},
				"usr/local/apache2/conf/extra/app.conf": {Data: []byte("RewriteEngine On\nRewriteRule ^/app/(.*)$ /usr/local/apache2/cgi-bin/$1.sh [L]\n")},
			},
			wantHit: false,
		},
		{
			name: "safe_ubuntu_noble_backport_beats_raw_binary_banner",
			files: fstest.MapFS{
				"etc/os-release":                         {Data: []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n")},
				"usr/sbin/apache2":                       {Data: ubuntuOldBanner},
				"etc/apache2/apache2.conf":               {Data: []byte(ubuntuApacheConf)},
				"etc/apache2/mods-enabled/rewrite.load":  {Data: []byte(ubuntuRewriteLoad)},
				"etc/apache2/sites-enabled/000-def.conf": {Data: []byte(ubuntuVulnSite)},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2",
				Version:  "2.4.58-1ubuntu8.21",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmeta.Metadata{PackageName: "apache2", OSID: "ubuntu", OSVersionID: "24.04", OSVersionCodename: "noble"},
			}},
			wantHit: false,
		},
		{
			name: "safe_system_install_missing_pkgdb_fails_closed",
			files: fstest.MapFS{
				"etc/os-release":                         {Data: []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n")},
				"usr/sbin/apache2":                       {Data: ubuntuOldBanner},
				"etc/apache2/apache2.conf":               {Data: []byte(ubuntuApacheConf)},
				"etc/apache2/mods-enabled/rewrite.load":  {Data: []byte(ubuntuRewriteLoad)},
				"etc/apache2/sites-enabled/000-def.conf": {Data: []byte(ubuntuVulnSite)},
			},
			wantHit: false,
		},
		{
			name: "vuln_ubuntu_noble_before_backport",
			files: fstest.MapFS{
				"etc/os-release":                         {Data: []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n")},
				"etc/apache2/apache2.conf":               {Data: []byte(ubuntuApacheConf)},
				"etc/apache2/mods-enabled/rewrite.load":  {Data: []byte(ubuntuRewriteLoad)},
				"etc/apache2/sites-enabled/000-def.conf": {Data: []byte(ubuntuVulnSite)},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2-bin",
				Version:  "2.4.58-1ubuntu8.2",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmeta.Metadata{PackageName: "apache2-bin", OSID: "ubuntu", OSVersionID: "24.04", OSVersionCodename: "noble"},
			}},
			wantHit: true,
			wantSub: "2.4.58-1ubuntu8.2",
		},
		{
			name: "safe_ubuntu_noble_usn6885_first_fix_and_intermediate_revisions",
			files: fstest.MapFS{
				"etc/os-release":                         {Data: []byte("ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION_CODENAME=noble\n")},
				"etc/apache2/apache2.conf":               {Data: []byte(ubuntuApacheConf)},
				"etc/apache2/mods-enabled/rewrite.load":  {Data: []byte(ubuntuRewriteLoad)},
				"etc/apache2/sites-enabled/000-def.conf": {Data: []byte(ubuntuVulnSite)},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2-bin",
				Version:  "2.4.58-1ubuntu8.3",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmeta.Metadata{PackageName: "apache2-bin", OSID: "ubuntu", OSVersionID: "24.04", OSVersionCodename: "noble"},
			}},
			wantHit: false,
		},
		{
			name: "safe_ubuntu_jammy_and_focal_backports",
			files: fstest.MapFS{
				"etc/apache2/apache2.conf":               {Data: []byte(ubuntuApacheConf)},
				"etc/apache2/mods-enabled/rewrite.load":  {Data: []byte(ubuntuRewriteLoad)},
				"etc/apache2/sites-enabled/000-def.conf": {Data: []byte(ubuntuVulnSite)},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2-bin",
				Version:  "2.4.52-1ubuntu4.10",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmeta.Metadata{PackageName: "apache2-bin", OSID: "ubuntu", OSVersionID: "22.04", OSVersionCodename: "jammy"},
			}},
			wantHit: false,
		},
		{
			name: "safe_debian_bookworm_backport",
			files: fstest.MapFS{
				"etc/apache2/apache2.conf":               {Data: []byte(ubuntuApacheConf)},
				"etc/apache2/mods-enabled/rewrite.load":  {Data: []byte(ubuntuRewriteLoad)},
				"etc/apache2/sites-enabled/000-def.conf": {Data: []byte(ubuntuVulnSite)},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2",
				Version:  "2.4.61-1~deb12u1",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmeta.Metadata{PackageName: "apache2", OSID: "debian", OSVersionID: "12", OSVersionCodename: "bookworm"},
			}},
			wantHit: false,
		},
		{
			name: "vuln_debian_bullseye_before_backport",
			files: fstest.MapFS{
				"etc/apache2/apache2.conf":               {Data: []byte(ubuntuApacheConf)},
				"etc/apache2/mods-enabled/rewrite.load":  {Data: []byte(ubuntuRewriteLoad)},
				"etc/apache2/sites-enabled/000-def.conf": {Data: []byte(ubuntuVulnSite)},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2",
				Version:  "2.4.59-1~deb11u1",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmeta.Metadata{PackageName: "apache2", OSID: "debian", OSVersionID: "11", OSVersionCodename: "bullseye"},
			}},
			wantHit: true,
			wantSub: "2.4.59-1~deb11u1",
		},
		{
			name: "safe_alpine_apk_patched_and_wolfi_fails_closed",
			files: fstest.MapFS{
				"etc/apache2/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2",
				Version:  "2.4.59-r0",
				PURLType: purl.TypeApk,
				Metadata: &apkmeta.Metadata{PackageName: "apache2", OSID: "wolfi"},
			}},
			wantHit: false,
		},
		{
			name: "vuln_alpine_apk_unpatched",
			files: fstest.MapFS{
				"etc/apache2/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2",
				Version:  "2.4.59-r0",
				PURLType: purl.TypeApk,
				Metadata: &apkmeta.Metadata{PackageName: "apache2", OSID: "alpine", OSVersionID: "3.20"},
			}},
			wantHit: true,
			wantSub: "2.4.59-r0",
		},
		{
			name: "safe_rhel8_backport",
			files: fstest.MapFS{
				"etc/httpd/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			pkgs: []*extractor.Package{{
				Name:     "httpd",
				Version:  "2.4.37-65.module+el8.10.0+22069+b47f5c72.1",
				PURLType: purl.TypeRPM,
				Metadata: &rpmmeta.Metadata{OSID: "rhel", OSVersionID: "8.10"},
			}},
			wantHit: false,
		},
		{
			name: "vuln_rhel9_unpatched",
			files: fstest.MapFS{
				"etc/httpd/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			pkgs: []*extractor.Package{{
				Name:     "httpd-core",
				Version:  "2.4.57-10.el9",
				PURLType: purl.TypeRPM,
				Metadata: &rpmmeta.Metadata{OSID: "rhel", OSVersionID: "9.4"},
			}},
			wantHit: true,
			wantSub: "2.4.57-10.el9",
		},
		{
			name: "safe_rhel9_patched_with_epoch_handling",
			files: fstest.MapFS{
				"etc/httpd/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			pkgs: []*extractor.Package{{
				Name:     "httpd-core",
				Version:  "2.4.57-11.el9_4",
				PURLType: purl.TypeRPM,
				Metadata: &rpmmeta.Metadata{OSID: "rhel", OSVersionID: "9.4", Epoch: 1},
			}},
			wantHit: false,
		},
		{
			name: "safe_sles_apache2_rpm_fails_closed",
			files: fstest.MapFS{
				"etc/apache2/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
				"usr/sbin/httpd":         {Data: []byte("ELF...Apache/2.4.51 (Linux/SUSE)\x00")},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2",
				Version:  "2.4.51-150400.6.14.1",
				PURLType: purl.TypeRPM,
				Metadata: &rpmmeta.Metadata{OSID: "sles", OSVersionID: "15.4"},
			}},
			wantHit: false,
		},
		{
			name: "vuln_bnp_and_b_eq_x_bnp_do_not_mitigate",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [B=x,BNP,L]\n")},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/httpd.conf:3",
		},
		{
			name: "vuln_b_with_bne_question_mark_does_not_mitigate",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [B,BNE=?,L]\n")},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/httpd.conf:3",
		},
		{
			name: "vuln_dollar_zero_and_rewrite_engine_after_rule",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteRule ^/app/.*$ /var/www/$0.php [L]\nRewriteEngine On\n")},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/httpd.conf:2",
		},
		{
			name: "safe_later_rewrite_engine_off_disables_scope",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\nRewriteEngine Off\n")},
			},
			wantHit: false,
		},
		{
			name: "vuln_ifmodule_persists_rewrite_engine_to_enclosing_scope",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd": {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte(strings.Join([]string{
					"LoadModule rewrite_module modules/mod_rewrite.so",
					"<IfModule mod_rewrite.c>",
					"  RewriteEngine On",
					"</IfModule>",
					"RewriteRule ^/app/(.*)$ /var/www/$1.php [L]",
				}, "\n"))},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/httpd.conf:5",
		},
		{
			name: "safe_ifdefine_blocks_included_config",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":            {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf":      {Data: []byte("ServerRoot /usr/local/apache2\nLoadModule rewrite_module modules/mod_rewrite.so\n<IfDefine NEVER>\nInclude conf/extra/evil.conf\n</IfDefine>\n")},
				"usr/local/apache2/conf/extra/evil.conf": {Data: []byte("RewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			wantHit: false,
		},
		{
			name: "safe_rewritecond_percent1_cannot_match_qmark",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd": {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte(strings.Join([]string{
					"LoadModule rewrite_module modules/mod_rewrite.so",
					"RewriteEngine On",
					`RewriteCond %{HTTP_HOST} ^([a-z0-9-]+)\.example\.com$`,
					"RewriteRule ^/static$ /var/www/%1/index.html [L]",
				}, "\n"))},
			},
			wantHit: false,
		},
		{
			name: "vuln_rewritecond_percent1_matches_qmark",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd": {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte(strings.Join([]string{
					"LoadModule rewrite_module modules/mod_rewrite.so",
					"RewriteEngine On",
					"RewriteCond %{REQUEST_URI} ^/app/(.*)$",
					"RewriteRule ^/app/ /var/www/%1.php [L]",
				}, "\n"))},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/httpd.conf:4",
		},
		{
			name: "vuln_rewritecond_regex_followed_by_non_regex_file_test",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd": {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte(strings.Join([]string{
					"LoadModule rewrite_module modules/mod_rewrite.so",
					"RewriteEngine On",
					`RewriteCond %{THE_REQUEST} \s/app/([^\s]+)`,
					"RewriteCond %{REQUEST_FILENAME} !-f",
					"RewriteRule ^ /cgi-bin/%1.sh [L]",
				}, "\n"))},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/httpd.conf:5",
		},
		{
			name: "vuln_multilevel_include_glob",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":               {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf":         {Data: []byte("ServerRoot /usr/local/apache2\nLoadModule rewrite_module modules/mod_rewrite.so\nIncludeOptional conf/vhosts/*/*.conf\n")},
				"usr/local/apache2/conf/vhosts/team/a.conf": {Data: []byte("RewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/vhosts/team/a.conf:2",
		},
		{
			name: "safe_mitigated_with_b_flag_and_redirects",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd": {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte(strings.Join([]string{
					"LoadModule rewrite_module modules/mod_rewrite.so",
					"RewriteEngine On",
					"RewriteRule ^/b/(.*)$ /var/www/$1.php [B,L]",
					"RewriteRule ^/r/(.*)$ /target/$1 [R=301,L]",
					"RewriteRule ^/p/(.*)$ /proxy/$1 [P,L]",
					"RewriteRule ^/g/(.*)$ /gone/$1 [G]",
					"RewriteRule ^/ext/(.*)$ https://example.com/$1 [L]",
					"RewriteRule ^/q/(.*)$ /index.php?path=$1 [L]",
					"RewriteRule ^/users/([a-zA-Z0-9_-]+)$ /var/www/users/$1.php [L]",
				}, "\n"))},
			},
			wantHit: false,
		},
		{
			name: "safe_no_loadmodule_fails_closed",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("RewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			wantHit: false,
		},
		{
			name: "safe_vhost_does_not_inherit_without_rewriteoptions",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\n<VirtualHost *:80>\n  RewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n</VirtualHost>\n")},
			},
			wantHit: false,
		},
		{
			name: "vuln_vhost_inherits_with_rewriteoptions_inherit",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\n<VirtualHost *:80>\n  RewriteOptions Inherit\n  RewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n</VirtualHost>\n")},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/httpd.conf:5",
		},
		{
			name: "safe_quoted_regex_preserves_escaped_dot",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule \"^/static/([a-z0-9]+\\.png)$\" \"/var/www/$1.bak\" [L]\n")},
			},
			wantHit: false,
		},
		{
			name: "vuln_quoted_regex_preserves_backslash_S",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule \"^/files/(\\S+)$\" \"/var/www/$1.php\" [L]\n")},
			},
			wantHit: true,
			wantSub: "config=usr/local/apache2/conf/httpd.conf:3",
		},
		{
			name: "safe_percent20_url_escape_without_rewritecond",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/old$ /var/www/my%20page.html [L]\n")},
			},
			wantHit: false,
		},
		{
			name: "safe_prefix_only_rewrite_without_trailing_suffix",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/old/(.*)$ /new/$1 [L]\n")},
			},
			wantHit: false,
		},
		{
			name: "safe_dpkg_deinstall_config_files_ignored",
			files: fstest.MapFS{
				"etc/apache2/apache2.conf":               {Data: []byte(ubuntuApacheConf)},
				"etc/apache2/mods-enabled/rewrite.load":  {Data: []byte(ubuntuRewriteLoad)},
				"etc/apache2/sites-enabled/000-def.conf": {Data: []byte(ubuntuVulnSite)},
			},
			pkgs: []*extractor.Package{{
				Name:     "apache2-bin",
				Version:  "2.4.58-1ubuntu8.2",
				PURLType: purl.TypeDebian,
				Metadata: &dpkgmeta.Metadata{PackageName: "apache2-bin", Status: "deinstall ok config-files", OSID: "ubuntu", OSVersionID: "24.04", OSVersionCodename: "noble"},
			}},
			wantHit: false,
		},
		{
			name: "safe_rhel88_eus_backport_with_major_only_os_version_id",
			files: fstest.MapFS{
				"etc/httpd/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			pkgs: []*extractor.Package{{
				Name:     "httpd",
				Version:  "2.4.37-56.module+el8.8.0+22164+f083b079.7",
				PURLType: purl.TypeRPM,
				Metadata: &rpmmeta.Metadata{OSID: "rhel", OSVersionID: "8"},
			}},
			wantHit: false,
		},
		{
			name: "safe_rhel92_eus_backport_not_compared_to_94",
			files: fstest.MapFS{
				"etc/httpd/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			pkgs: []*extractor.Package{{
				Name:     "httpd-core",
				Version:  "2.4.53-11.el9_2.11",
				PURLType: purl.TypeRPM,
				Metadata: &rpmmeta.Metadata{OSID: "rhel", OSVersionID: "9.2"},
			}},
			wantHit: false,
		},
		{
			name: "vuln_rhel9_unpatched_with_epoch1_not_suppressed",
			files: fstest.MapFS{
				"etc/httpd/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			pkgs: []*extractor.Package{{
				Name:     "httpd-core",
				Version:  "2.4.57-10.el9",
				PURLType: purl.TypeRPM,
				Metadata: &rpmmeta.Metadata{OSID: "rhel", OSVersionID: "9.4", Epoch: 1},
			}},
			wantHit: true,
			wantSub: "2.4.57-10.el9",
		},
		{
			name: "vuln_homebrew_httpd",
			files: fstest.MapFS{
				"opt/homebrew/etc/httpd/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/app/(.*)$ /var/www/$1.php [L]\n")},
			},
			pkgs: []*extractor.Package{{
				Name:     "httpd",
				Version:  "2.4.59",
				PURLType: purl.TypeBrew,
			}},
			wantHit: true,
			wantSub: "source=brew:httpd",
		},
		{
			name: "vuln_htaccess_when_allowoverride_all",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nDocumentRoot /var/www/html\n<Directory /var/www/html>\n  AllowOverride All\n</Directory>\n")},
				"var/www/html/.htaccess":            {Data: []byte("RewriteEngine On\nRewriteRule ^/app/(.*)$ /cgi-bin/$1.sh [L]\n")},
			},
			wantHit: true,
			wantSub: "config=var/www/html/.htaccess:2",
		},
		{
			name: "safe_htaccess_when_allowoverride_none",
			files: fstest.MapFS{
				"usr/local/apache2/bin/httpd":       {Data: boundaryBinary},
				"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nDocumentRoot /var/www/html\n<Directory /var/www/html>\n  AllowOverride None\n</Directory>\n")},
				"var/www/html/.htaccess":            {Data: []byte("RewriteEngine On\nRewriteRule ^/app/(.*)$ /cgi-bin/$1.sh [L]\n")},
			},
			wantHit: false,
		},
	}

	det := newTestDetector(t)
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			px := makePkgIndex(t, tc.pkgs...)
			got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: tc.files}, px)
			if err != nil {
				t.Fatalf("Scan(%s) error = %v, want nil", tc.name, err)
			}
			if !tc.wantHit {
				if len(got.GenericFindings) != 0 {
					t.Errorf("Scan(%s) returned %d findings (%+v), want 0", tc.name, len(got.GenericFindings), got.GenericFindings)
				}
				return
			}
			if len(got.GenericFindings) != 1 {
				t.Fatalf("Scan(%s) returned %d findings, want 1", tc.name, len(got.GenericFindings))
			}
			wantAdv := det.DetectedFinding().GenericFindings[0].Adv
			if diff := cmp.Diff(wantAdv, got.GenericFindings[0].Adv); diff != "" {
				t.Errorf("Scan(%s) advisory diff (-want +got):\n%s", tc.name, diff)
			}
			extra := got.GenericFindings[0].Target.Extra
			if !strings.Contains(extra, tc.wantSub) {
				t.Errorf("Scan(%s) Target.Extra = %q, want substring %q", tc.name, extra, tc.wantSub)
			}
			if strings.Contains(extra, "topsecret123") {
				t.Errorf("Scan(%s) Target.Extra leaked RewriteRule [E=...] secret: %q", tc.name, extra)
			}
		})
	}
}

func TestScanMultiInstanceViaDetectorRunner(t *testing.T) {
	det := newTestDetector(t)
	files := fstest.MapFS{
		"usr/local/apache2/bin/httpd": {Data: []byte("ELF...Apache/2.4.59 (Unix)\x00")},
		"usr/local/apache2/conf/httpd.conf": {Data: []byte(strings.Join([]string{
			"LoadModule rewrite_module modules/mod_rewrite.so",
			"RewriteEngine On",
			"RewriteRule ^/app1/(.*)$ /srv/cgi/$1.sh [L]",
			"RewriteRule ^/app2/([^/]+)$ /srv/scripts/$1.php [L]",
		}, "\n"))},
	}
	got, _, err := detectorrunner.Run(t.Context(), stats.NoopCollector{}, []detector.Detector{det}, &scalibrfs.ScanRoot{FS: files}, makePkgIndex(t))
	if err != nil {
		t.Fatalf("detectorrunner.Run() error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 1 {
		t.Fatalf("detectorrunner.Run() returned %d GenericFindings, want 1", len(got.GenericFindings))
	}
	if lines := strings.Split(got.GenericFindings[0].Target.Extra, "\n"); len(lines) != 2 {
		t.Errorf("detectorrunner.Run() Target.Extra has %d lines (%q), want 2", len(lines), got.GenericFindings[0].Target.Extra)
	}
	if diff := cmp.Diff(det.DetectedFinding().GenericFindings[0].Adv, got.GenericFindings[0].Adv); diff != "" {
		t.Errorf("detectorrunner.Run() advisory diff (-want +got):\n%s", diff)
	}
}

func TestScanConfinedDirFSSymlinkEscapeRejected(t *testing.T) {
	t.Setenv("TEST_SRCDIR", "")

	outside := t.TempDir()
	escapeConf := filepath.Join(outside, "evil.conf")
	if err := os.WriteFile(escapeConf, []byte("RewriteEngine On\nRewriteRule ^/x/(.*)$ /cgi/$1.sh [L]\n"), 0o644); err != nil {
		t.Fatalf("os.WriteFile(%q) failed: %v", escapeConf, err)
	}

	root := t.TempDir()
	writeTestFile(t, root, "usr/local/apache2/bin/httpd", []byte("ELF...Apache/2.4.59 (Unix)\x00"))
	writeTestFile(t, root, "usr/local/apache2/conf/httpd.conf", []byte("ServerRoot /usr/local/apache2\nLoadModule rewrite_module modules/mod_rewrite.so\nInclude conf/extra/link.conf\n"))
	if err := os.MkdirAll(filepath.Join(root, "usr/local/apache2/conf/extra"), 0o755); err != nil {
		t.Fatalf("os.MkdirAll() failed: %v", err)
	}
	symlinkOrSkipWindows(t, escapeConf, filepath.Join(root, "usr/local/apache2/conf/extra/link.conf"))

	det := newTestDetector(t)
	got, err := det.Scan(t.Context(), fakefs.ConfinedScanRoot(t, root), makePkgIndex(t))
	if err != nil {
		t.Fatalf("Scan(escaped symlink) error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 0 {
		t.Errorf("Scan(escaped symlink) returned %+v, want 0 findings", got.GenericFindings)
	}

	// Verify an intra-root absolute symlink (like Debian/Ubuntu sites-enabled) still works.
	writeTestFile(t, root, "usr/local/apache2/conf/avail.conf", []byte("RewriteEngine On\nRewriteRule ^/in/(.*)$ /cgi/$1.sh [L]\n"))
	if err := os.Remove(filepath.Join(root, "usr/local/apache2/conf/extra/link.conf")); err != nil {
		t.Fatalf("os.Remove() failed: %v", err)
	}
	symlinkOrSkipWindows(t, "/usr/local/apache2/conf/avail.conf", filepath.Join(root, "usr/local/apache2/conf/extra/link.conf"))
	gotIntra, err := det.Scan(t.Context(), fakefs.ConfinedScanRoot(t, root), makePkgIndex(t))
	if err != nil {
		t.Fatalf("Scan(intra-root symlink) error = %v, want nil", err)
	}
	if len(gotIntra.GenericFindings) != 1 {
		t.Errorf("Scan(intra-root symlink) returned %d findings, want 1", len(gotIntra.GenericFindings))
	}
}

func TestScanOversizedConfigIgnored(t *testing.T) {
	det := newTestDetector(t)
	oversized := append(bytes.Repeat([]byte("#\n"), (2<<20)/2+16), []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/a/(.*)$ /cgi/$1.sh [L]\n")...)
	files := fstest.MapFS{
		"usr/local/apache2/bin/httpd":       {Data: []byte("ELF...Apache/2.4.59 (Unix)\x00")},
		"usr/local/apache2/conf/httpd.conf": {Data: oversized},
	}
	got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: files}, makePkgIndex(t))
	if err != nil {
		t.Fatalf("Scan(oversized) error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 0 {
		t.Errorf("Scan(oversized) returned %+v, want 0 findings", got.GenericFindings)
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
		t.Errorf("Scan(canceled) finding diff (-want +got):\n%s", diff)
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
		if filepath.Base(rel) == "dot_htaccess" {
			rel = filepath.Join(filepath.Dir(rel), ".htaccess")
		}
		target := filepath.Join(dst, rel)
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
			name:    "debian_vuln_with_htaccess",
			fixture: "testdata/debian_vuln",
			wantHit: true,
			wantSub: "config=var/www/html/.htaccess:2",
		},
		{
			name:    "ubuntu_backport_patched",
			fixture: "testdata/ubuntu_backport",
			wantHit: false,
		},
		{
			name:    "alpine_vuln_quoted_regex",
			fixture: "testdata/alpine_vuln",
			wantHit: true,
			wantSub: "version=2.4.59-r0",
		},
		{
			name:    "debian_deinstalled_rc_drydock_mode",
			fixture: "testdata/debian_deinstalled",
			wantHit: false,
		},
	}

	dpkgExt, err := dpkg.New(&cpb.PluginConfig{
		PluginSpecific: []*cpb.PluginSpecificConfig{{
			Config: &cpb.PluginSpecificConfig_Dpkg{
				Dpkg: &cpb.DpkgConfig{IncludeNotInstalled: true},
			},
		}},
	})
	if err != nil {
		t.Fatalf("dpkg.New() failed: %v", err)
	}
	apkExt, err := apk.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("apk.New() failed: %v", err)
	}
	det := newTestDetector(t)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			root := copyFixtureToTempDir(t, tc.fixture)
			scanRoot := fakefs.ConfinedScanRoot(t, root)
			inv, _, err := filesystem.Run(t.Context(), &filesystem.Config{
				Stats:      stats.NoopCollector{},
				Extractors: []filesystem.Extractor{dpkgExt, apkExt},
				ScanRoots:  []*scalibrfs.ScanRoot{scanRoot},
			})
			if err != nil {
				t.Fatalf("filesystem.Run(%q) failed: %v", tc.fixture, err)
			}
			if len(inv.Packages) == 0 {
				t.Fatalf("filesystem.Run(%q) extracted 0 packages, want >= 1", tc.fixture)
			}
			px, err := packageindex.New(inv.Packages)
			if err != nil {
				t.Fatalf("packageindex.New(%q) failed: %v", tc.fixture, err)
			}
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
				t.Fatalf("detectorrunner.Run(%q) returned %d findings (packages=%d), want 1", tc.fixture, len(got.GenericFindings), len(inv.Packages))
			}
			if extra := got.GenericFindings[0].Target.Extra; !strings.Contains(extra, tc.wantSub) {
				t.Errorf("detectorrunner.Run(%q) Target.Extra = %q, want substring %q", tc.fixture, extra, tc.wantSub)
			}
		})
	}
}

type zeroReadFS struct {
	fstest.MapFS

	zeroPath string
}

func (z zeroReadFS) Open(name string) (fs.File, error) {
	f, err := z.MapFS.Open(name)
	if err != nil || name != z.zeroPath {
		return f, err
	}
	return &zeroReadFile{File: f}, nil
}

type zeroReadFile struct {
	fs.File
}

func (*zeroReadFile) Read([]byte) (int, error) {
	return 0, nil
}

func TestScanZeroReadLoopTerminates(t *testing.T) {
	det := newTestDetector(t)
	fsys := zeroReadFS{
		MapFS: fstest.MapFS{
			"usr/local/apache2/bin/httpd":       {Data: []byte("Apache/2.4.59")},
			"usr/local/apache2/conf/httpd.conf": {Data: []byte("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nRewriteRule ^/a/(.*)$ /cgi/$1.sh [L]\n")},
		},
		zeroPath: "usr/local/apache2/bin/httpd",
	}
	got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: fsys}, makePkgIndex(t))
	if err != nil {
		t.Fatalf("Scan(zeroReadFS) error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 0 {
		t.Errorf("Scan(zeroReadFS) returned %+v, want 0 findings", got.GenericFindings)
	}
}

func TestScanDeepNestingIncludeFanoutAndRepeatedBackrefsBounded(t *testing.T) {
	det := newTestDetector(t)
	var conf strings.Builder
	conf.WriteString("ServerRoot /usr/local/apache2\nLoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\n")
	for range 600 {
		conf.WriteString("IncludeOptional conf/vhosts/*/*.conf\n")
	}
	for range 5000 {
		conf.WriteString("<If \"true\">\n")
	}
	conf.WriteString("RewriteRule ^/safe/([a-z]+)$ /var/www/" + strings.Repeat("$1", 20000) + ".html [L]\n")
	files := fstest.MapFS{
		"usr/local/apache2/bin/httpd":               {Data: []byte("ELF...Apache/2.4.59 (Unix)\x00")},
		"usr/local/apache2/conf/httpd.conf":         {Data: []byte(conf.String())},
		"usr/local/apache2/conf/vhosts/a/empty.txt": {Data: []byte("x")},
	}
	start := time.Now()
	got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: files}, makePkgIndex(t))
	if err != nil {
		t.Fatalf("Scan(adversarial DoS config) error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 0 {
		t.Errorf("Scan(adversarial DoS config) returned %+v, want 0 findings", got.GenericFindings)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Scan(adversarial DoS config) took %v, want < 2s", elapsed)
	}
}

func TestScanScopeAndCondOverflowPreservesEnclosingState(t *testing.T) {
	det := newTestDetector(t)
	vulnBin := []byte("ELF...Apache/2.4.59 (Unix)\x00")

	t.Run("max_total_scopes_does_not_pop_enclosing_vhost", func(t *testing.T) {
		var conf strings.Builder
		conf.WriteString("LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\n")
		// Exhaust maxTotalScopes (root=1 + 4094 directories + 1 vhost = 4096) so the
		// nested <Directory> inside the vhost is skipped without popping <VirtualHost>.
		for range 4094 {
			conf.WriteString("<Directory /d>\n</Directory>\n")
		}
		conf.WriteString("<VirtualHost *:80>\n")
		conf.WriteString("  <Directory /overflow>\n")
		conf.WriteString("    RewriteEngine On\n")
		conf.WriteString("    RewriteRule ^/inner/(.*)$ /cgi/$1.sh [L]\n")
		conf.WriteString("  </Directory>\n")
		conf.WriteString("  RewriteRule ^/after/(.*)$ /cgi/$1.sh [L]\n")
		conf.WriteString("</VirtualHost>\n")

		files := fstest.MapFS{
			"usr/local/apache2/bin/httpd":       {Data: vulnBin},
			"usr/local/apache2/conf/httpd.conf": {Data: []byte(conf.String())},
		}
		got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: files}, makePkgIndex(t))
		if err != nil {
			t.Fatalf("Scan(max_total_scopes) error = %v, want nil", err)
		}
		if len(got.GenericFindings) != 0 {
			t.Errorf("Scan(max_total_scopes) returned %+v, want 0 findings", got.GenericFindings)
		}
	})

	t.Run("max_total_scopes_keeps_enabled_vhost_active_after_skipped_child", func(t *testing.T) {
		var conf strings.Builder
		conf.WriteString("LoadModule rewrite_module modules/mod_rewrite.so\n")
		for range 4094 {
			conf.WriteString("<Directory /d>\n</Directory>\n")
		}
		conf.WriteString("<VirtualHost *:80>\n")
		conf.WriteString("  RewriteEngine On\n")
		conf.WriteString("  <Directory /overflow>\n")
		conf.WriteString("    RewriteRule ^/inner/(.*)$ /cgi/$1.sh [L]\n")
		conf.WriteString("  </Directory>\n")
		conf.WriteString("  RewriteRule ^/after/(.*)$ /cgi/$1.sh [L]\n")
		conf.WriteString("</VirtualHost>\n")

		files := fstest.MapFS{
			"usr/local/apache2/bin/httpd":       {Data: vulnBin},
			"usr/local/apache2/conf/httpd.conf": {Data: []byte(conf.String())},
		}
		got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: files}, makePkgIndex(t))
		if err != nil {
			t.Fatalf("Scan(max_total_scopes_enabled_vhost) error = %v, want nil", err)
		}
		if len(got.GenericFindings) != 1 {
			t.Fatalf("Scan(max_total_scopes_enabled_vhost) returned %d findings, want 1", len(got.GenericFindings))
		}
		// Only the rule after </Directory> should fire, not the skipped inner rule.
		if lines := strings.Split(got.GenericFindings[0].Target.Extra, "\n"); len(lines) != 1 {
			t.Errorf("Scan(max_total_scopes_enabled_vhost) Target.Extra = %q, want 1 instance", got.GenericFindings[0].Target.Extra)
		}
	})

	t.Run("cond_depth_overflow_fails_closed_in_loader_and_htaccess", func(t *testing.T) {
		var mainConf strings.Builder
		mainConf.WriteString("ServerRoot /usr/local/apache2\nLoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\n")
		mainConf.WriteString("DocumentRoot /var/www/html\n<Directory /var/www/html>\n  AllowOverride All\n</Directory>\n")
		// 63 nested <IfModule> blocks fill condStack to maxScopeDepth (1 root + 63 = 64).
		for range 63 {
			mainConf.WriteString("<IfModule mod_rewrite.c>\n")
		}
		mainConf.WriteString("<IfDefine NEVER>\n")
		mainConf.WriteString("  Include conf/extra/overflow.conf\n")
		mainConf.WriteString("  RewriteRule ^/overflow/(.*)$ /cgi/$1.sh [L]\n")
		mainConf.WriteString("</IfDefine>\n")
		for range 63 {
			mainConf.WriteString("</IfModule>\n")
		}

		// Also verify evaluateDirectives fails closed on .htaccess conditional overflow.
		var htaccess strings.Builder
		htaccess.WriteString("RewriteEngine On\n")
		for range 63 {
			htaccess.WriteString("<IfModule mod_rewrite.c>\n")
		}
		htaccess.WriteString("<IfDefine NEVER>\n")
		htaccess.WriteString("  RewriteRule ^/htoverflow/(.*)$ /cgi/$1.sh [L]\n")
		htaccess.WriteString("</IfDefine>\n")
		for range 63 {
			htaccess.WriteString("</IfModule>\n")
		}

		files := fstest.MapFS{
			"usr/local/apache2/bin/httpd":                {Data: vulnBin},
			"usr/local/apache2/conf/httpd.conf":          {Data: []byte(mainConf.String())},
			"usr/local/apache2/conf/extra/overflow.conf": {Data: []byte("RewriteRule ^/inc/(.*)$ /cgi/$1.sh [L]\n")},
			"var/www/html/.htaccess":                     {Data: []byte(htaccess.String())},
		}
		got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: files}, makePkgIndex(t))
		if err != nil {
			t.Fatalf("Scan(cond_depth_overflow) error = %v, want nil", err)
		}
		if len(got.GenericFindings) != 0 {
			t.Errorf("Scan(cond_depth_overflow) returned %+v, want 0 findings", got.GenericFindings)
		}
	})

	t.Run("cond_depth_overflow_closing_tag_does_not_pop_enclosing_ifdefine", func(t *testing.T) {
		buildNestedIfDefine := func(prefix string) string {
			var b strings.Builder
			b.WriteString(prefix)
			// Outer inactive <IfDefine NEVER> + 62 <IfModule> fills condStack to 64.
			b.WriteString("<IfDefine NEVER>\n")
			for range 62 {
				b.WriteString("<IfModule mod_rewrite.c>\n")
			}
			// 64th conditional overflows; its </IfModule> must not pop an enclosing frame.
			b.WriteString("<IfModule mod_rewrite.c>\n</IfModule>\n")
			for range 62 {
				b.WriteString("</IfModule>\n")
			}
			// Still inside <IfDefine NEVER> if stack was not desynced.
			b.WriteString("RewriteRule ^/still_inactive/(.*)$ /cgi/$1.sh [L]\n")
			b.WriteString("</IfDefine>\n")
			return b.String()
		}

		mainPrefix := "LoadModule rewrite_module modules/mod_rewrite.so\nRewriteEngine On\nDocumentRoot /var/www/html\n<Directory /var/www/html>\n  AllowOverride All\n</Directory>\n"
		files := fstest.MapFS{
			"usr/local/apache2/bin/httpd":       {Data: vulnBin},
			"usr/local/apache2/conf/httpd.conf": {Data: []byte(buildNestedIfDefine(mainPrefix))},
			"var/www/html/.htaccess":            {Data: []byte(buildNestedIfDefine("RewriteEngine On\n"))},
		}
		got, err := det.Scan(t.Context(), &scalibrfs.ScanRoot{FS: files}, makePkgIndex(t))
		if err != nil {
			t.Fatalf("Scan(cond_depth_overflow_enclosing_ifdefine) error = %v, want nil", err)
		}
		if len(got.GenericFindings) != 0 {
			t.Errorf("Scan(cond_depth_overflow_enclosing_ifdefine) returned %+v, want 0 findings", got.GenericFindings)
		}
	})
}
