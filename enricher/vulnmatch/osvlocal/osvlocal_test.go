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

package osvlocal

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvlocal/internal/fakeserver"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/internal/osvtest"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/vex"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/plugin/config"
	"github.com/google/osv-scalibr/purl"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/testing/protocmp"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestRequirements(t *testing.T) {
	var e enricher.Enricher
	var err error

	// we should be online by default
	e, err = New(config.DefaultPluginConfig())

	if err != nil {
		t.Errorf("New() = %v, want nil", err)
	}

	if e.Requirements().Network != plugin.NetworkOnline {
		t.Errorf("requirements.Network = %v, want %v", e.Requirements().Network, plugin.NetworkOnline)
	}

	// we should not be online
	e, err = New(&config.PluginConfig{
		ProtoConfig: &cpb.PluginConfig{
			PluginSpecific: []*cpb.PluginSpecificConfig{
				{Config: &cpb.PluginSpecificConfig_Osvlocal{
					Osvlocal: &cpb.OSVLocalConfig{Download: false},
				}},
			},
		},
		ClientFactories: config.NewDefaultClientFactories(""),
	})

	if err != nil {
		t.Errorf("New() = %v, want nil", err)
	}

	if e.Requirements().Network != plugin.NetworkAny {
		t.Errorf("requirements.Network = %v, want %v", e.Requirements().Network, plugin.NetworkAny)
	}
}

func TestEnrichVersionlessPackageWithoutCache(t *testing.T) {
	e := &Enricher{localPath: t.TempDir(), download: false, httpClient: http.DefaultClient}
	pkg := &extractor.Package{Name: "Refit", PURLType: purl.TypeNuget}
	inv := &inventory.Inventory{Packages: []*extractor.Package{pkg}}

	if err := e.Enrich(t.Context(), nil, inv); err != nil {
		t.Fatalf("Enrich() with no version: %v", err)
	}
	if len(inv.PackageVulns) != 0 || len(inv.Packages) != 1 || inv.Packages[0] != pkg {
		t.Errorf("Enrich() should preserve the versionless package without findings, got %+v", inv)
	}

	// With a version, the same package requires the missing database.
	pkg.Version = "1.0.0"
	if err := e.Enrich(t.Context(), nil, inv); !errors.Is(err, errOfflineDatabaseNotFound) {
		t.Errorf("Enrich() with a version: got %v, want %v", err, errOfflineDatabaseNotFound)
	}
}

func TestEnrich(t *testing.T) {
	cancelledContext, cancel := context.WithCancel(context.Background())
	cancel()

	var (
		rustPkg    = &extractor.Package{Name: "serde", Version: "1.0.0", PURLType: purl.TypeCargo} // missing db
		versionPkg = &extractor.Package{Version: "1.0.0"}
		gitPkg     = &extractor.Package{
			Name:     "some-git-dep",
			Version:  "",
			PURLType: purl.TypeGit,
			SourceCode: &extractor.SourceCodeIdentifier{
				Repo:   "https://github.com/some/repo",
				Commit: "1234567890abcdef1234567890abcdef12345678",
			},
		}
		gitPkgWithTag = &extractor.Package{
			Name:     "some-git-dep",
			Version:  "1.0.0",
			PURLType: purl.TypeGit,
			SourceCode: &extractor.SourceCodeIdentifier{
				Repo:   "https://github.com/some/repo",
				Commit: "1234567890abcdef1234567890abcdef12345678",
			},
		}
		gitPkgWithVTag = &extractor.Package{
			Name:     "some-git-dep",
			Version:  "v1.0.0",
			PURLType: purl.TypeGit,
			SourceCode: &extractor.SourceCodeIdentifier{
				Repo:   "https://github.com/some/repo",
				Commit: "1234567890abcdef1234567890abcdef12345678",
			},
		}
		goPkgWithCommit = &extractor.Package{
			Name:     "github.com/gin-gonic/gin",
			Version:  "1.8.1",
			PURLType: purl.TypeGolang,
			SourceCode: &extractor.SourceCodeIdentifier{
				Commit: "1234567890abcdef1234567890abcdef12345678",
			},
		}

		gitVuln1 = osvpb.Vulnerability{
			Id: "GHSA-git-test-vuln-1",
			Affected: []*osvpb.Affected{
				{
					Ranges: []*osvpb.Range{
						{
							Type: osvpb.Range_GIT,
							Repo: "https://github.com/some/repo",
						},
					},
					Versions: []string{"v1.0.0"},
				},
			},
		}

		// would match osvtest.JsPkg if it were not withdrawn, so should never be reported
		withdrawnVuln = &osvpb.Vulnerability{
			Id:        "GHSA-withdrawn-test-vuln",
			Withdrawn: timestamppb.New(time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC)),
			Affected: []*osvpb.Affected{
				{
					Package: &osvpb.Package{Ecosystem: "npm", Name: osvtest.JsPkg.Name},
					Ranges: []*osvpb.Range{
						{Type: osvpb.Range_SEMVER, Events: []*osvpb.Event{{Introduced: "0"}}},
					},
				},
			},
		}
	)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "Go/all.zip") {
			_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
				osvtest.GoVuln1.Id + ".json": osvtest.GoVuln1,
				osvtest.GoVuln2.Id + ".json": osvtest.GoVuln2,
				osvtest.GoVuln3.Id + ".json": osvtest.GoVuln3,
			})

			return
		}

		if strings.HasSuffix(r.URL.Path, "npm/all.zip") {
			_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
				osvtest.JsVuln1.Id + ".json": osvtest.JsVuln1,
				osvtest.JsVuln2.Id + ".json": osvtest.JsVuln2,
				withdrawnVuln.Id + ".json":   withdrawnVuln,
			})

			return
		}

		if strings.HasSuffix(r.URL.Path, "PyPI/all.zip") {
			_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
				osvtest.PyPkgSameVulnAsFzf.Id + ".json": osvtest.PyPkgSameVulnAsFzf,
			})

			return
		}

		if strings.HasSuffix(r.URL.Path, "GIT/all.zip") {
			_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
				gitVuln1.Id + ".json": &gitVuln1,
			})

			return
		}

		// Intentionally return 404 for crates.io to be a missing/unavailable database.
		if strings.HasSuffix(r.URL.Path, "crates.io/all.zip") {
			w.WriteHeader(http.StatusNotFound)

			return
		}

		t.Fatalf("unexpected call to %s", r.URL.Path)
	})

	tests := []struct {
		name         string
		packageVulns []*inventory.PackageVuln
		packages     []*extractor.Package
		//nolint:containedctx
		ctx              context.Context
		wantErr          error
		wantPackageVulns []*inventory.PackageVuln
	}{
		{
			name:             "ctx_cancelled",
			ctx:              cancelledContext,
			packages:         []*extractor.Package{osvtest.JsPkg, osvtest.GoPkg},
			wantPackageVulns: []*inventory.PackageVuln{},
			wantErr:          cmpopts.AnyError,
		},
		{
			name:     "simple_test",
			packages: []*extractor.Package{osvtest.GoPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.GoVuln1, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln2, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln3, Package: osvtest.GoPkg, Plugins: []string{Name}},
			},
		},
		{
			name:             "not_covered_purl_type",
			packages:         []*extractor.Package{osvtest.FzfPkg},
			wantPackageVulns: []*inventory.PackageVuln{},
		},
		{
			name:             "unknown_package",
			packages:         []*extractor.Package{osvtest.UnknownPkg},
			wantPackageVulns: []*inventory.PackageVuln{},
		},
		{
			name:             "local_npm_package_skipped",
			packages:         []*extractor.Package{osvtest.LocalJsPkg},
			wantPackageVulns: []*inventory.PackageVuln{},
		},
		{
			name:     "interleaving_covered_not_covered",
			packages: []*extractor.Package{osvtest.GoPkg, osvtest.FzfPkg, osvtest.JsPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.GoVuln1, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln2, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln3, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.JsVuln1, Package: osvtest.JsPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.JsVuln2, Package: osvtest.JsPkg, Plugins: []string{Name}},
			},
		},
		{
			name: "not_empty_local_inventory_vulns",
			packageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.FzfVulnLocal, Package: osvtest.FzfPkg, Plugins: []string{"mock/plugin"}},
			},
			packages: []*extractor.Package{osvtest.FzfPkg, osvtest.JsPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.FzfVulnLocal, Package: osvtest.FzfPkg, Plugins: []string{"mock/plugin"}},
				{Vulnerability: osvtest.JsVuln1, Package: osvtest.JsPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.JsVuln2, Package: osvtest.JsPkg, Plugins: []string{Name}},
			},
		},
		{
			name: "one_local_one_remote__same_pkg_same_cve",
			packageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.JsVuln1Local, Package: osvtest.JsPkg, Plugins: []string{"mock/plugin"}},
			},
			packages: []*extractor.Package{osvtest.JsPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.JsVuln1, Package: osvtest.JsPkg, Plugins: []string{Name, "mock/plugin"}},
				{Vulnerability: osvtest.JsVuln2, Package: osvtest.JsPkg, Plugins: []string{Name}},
			},
		},
		{
			name: "one_local_one_remote__different_pkg_same_cve",
			packageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.FzfVulnLocal, Package: osvtest.FzfPkg, Plugins: []string{"mock/plugin"}},
			},
			packages: []*extractor.Package{osvtest.FzfPkg, osvtest.PyPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.FzfVulnLocal, Package: osvtest.FzfPkg, Plugins: []string{"mock/plugin"}},
				{Vulnerability: osvtest.PyPkgSameVulnAsFzf, Package: osvtest.PyPkg, Plugins: []string{Name}},
			},
		},
		{
			name:     "exploitability_signals",
			packages: []*extractor.Package{osvtest.GoPkgWithSignals},
			wantPackageVulns: []*inventory.PackageVuln{
				{
					Vulnerability:         osvtest.GoVuln1,
					Package:               osvtest.GoPkgWithSignals,
					Plugins:               []string{Name},
					ExploitabilitySignals: []*vex.FindingExploitabilitySignal{{Plugin: "annotator/example", Justification: vex.Unspecified}},
				},
				{Vulnerability: osvtest.GoVuln2, Package: osvtest.GoPkgWithSignals, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln3, Package: osvtest.GoPkgWithSignals, Plugins: []string{Name}},
			}},
		{
			name:             "git_commit_package_skipped",
			packages:         []*extractor.Package{gitPkg},
			wantPackageVulns: []*inventory.PackageVuln{},
		},
		{
			name:     "git_package_with_tag_matches_local_db",
			packages: []*extractor.Package{gitPkgWithTag, versionPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &gitVuln1, Package: gitPkgWithTag, Plugins: []string{Name}},
			},
		},
		{
			name:     "git_package_with_v_tag_matches_local_db",
			packages: []*extractor.Package{gitPkgWithVTag},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &gitVuln1, Package: gitPkgWithVTag, Plugins: []string{Name}},
			},
		},
		{
			name:     "interleaving_git_commit_and_covered",
			packages: []*extractor.Package{gitPkg, osvtest.GoPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.GoVuln1, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln2, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln3, Package: osvtest.GoPkg, Plugins: []string{Name}},
			},
		},
		{
			name:     "non_git_package_with_commit_not_skipped",
			packages: []*extractor.Package{goPkgWithCommit},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.GoVuln1, Package: goPkgWithCommit, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln2, Package: goPkgWithCommit, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln3, Package: goPkgWithCommit, Plugins: []string{Name}},
			},
		},
		{
			name:     "missing_db_continues_matching_other_ecosystems",
			packages: []*extractor.Package{rustPkg, osvtest.GoPkg, osvtest.JsPkg},
			wantErr:  cmpopts.AnyError,
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.GoVuln1, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln2, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.GoVuln3, Package: osvtest.GoPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.JsVuln1, Package: osvtest.JsPkg, Plugins: []string{Name}},
				{Vulnerability: osvtest.JsVuln2, Package: osvtest.JsPkg, Plugins: []string{Name}},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.ctx == nil {
				tt.ctx = context.Background()
			}

			e := newForTesting(ts.URL)

			var input *enricher.ScanInput

			if tt.packageVulns == nil {
				tt.packageVulns = []*inventory.PackageVuln{}
			}

			inv := &inventory.Inventory{
				PackageVulns: tt.packageVulns,
				Packages:     tt.packages,
			}

			err := e.Enrich(tt.ctx, input, inv)
			if !cmp.Equal(tt.wantErr, err, cmpopts.EquateErrors()) {
				t.Fatalf("Enrich(%v) error: %v, want %v", tt.packages, err, tt.wantErr)
			}

			want := &inventory.Inventory{
				PackageVulns: tt.wantPackageVulns,
				Packages:     tt.packages,
			}

			sortPkgVulns := cmpopts.SortSlices(func(a, b *inventory.PackageVuln) bool {
				if a.Vulnerability.Id != b.Vulnerability.Id {
					return a.Vulnerability.Id < b.Vulnerability.Id
				}
				return a.Package.Name < b.Package.Name
			})

			diff := cmp.Diff(
				want, inv,
				sortPkgVulns,
				protocmp.Transform(),
				cmpopts.SortSlices(func(a, b string) bool { return a < b }),
			)

			if diff != "" {
				t.Errorf("Enrich(%v): unexpected diff (-want +got): %v", tt.packages, diff)
			}
		})
	}
}
