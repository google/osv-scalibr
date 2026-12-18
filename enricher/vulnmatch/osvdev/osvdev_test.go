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

package osvdev_test

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvdev"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvdev/fakeclient"
	"github.com/google/osv-scalibr/extractor"
	apkmeta "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	rpmmeta "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	"github.com/google/osv-scalibr/internal/osvtest"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/vex"
	"github.com/google/osv-scalibr/purl"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/testing/protocmp"
)

func TestEnrich(t *testing.T) {
	cancelledContext, cancel := context.WithCancel(context.Background())
	cancel()

	var (
		goStdlibPkg = &extractor.Package{Name: "go", Version: "1.18", PURLType: purl.TypeGolang}
		gitPkg      = &extractor.Package{
			Name:     "some-git-pkg",
			Version:  "1.0.0",
			PURLType: "git",
			SourceCode: &extractor.SourceCodeIdentifier{
				Repo: "github.com/Some/Repo",
			},
		}
		gitCommitPkg = &extractor.Package{
			Name:     "pinned-git-pkg",
			Version:  "1.0.0",
			PURLType: purl.TypeGit,
			SourceCode: &extractor.SourceCodeIdentifier{
				Repo:   "https://github.com/some/repo",
				Commit: "68593b1bb80b302c2e552685dc8a029797ec832e",
			},
		}
		npmWithCommitPkg = &extractor.Package{
			Name:     "express",
			Version:  "4.17.1",
			PURLType: purl.TypeNPM,
			SourceCode: &extractor.SourceCodeIdentifier{
				Commit: "68593b1bb80b302c2e552685dc8a029797ec832e",
			},
		}
		dpkgSrcPkg = &extractor.Package{
			Name:     "bash",
			Version:  "5.1-6",
			PURLType: purl.TypeDebian,
			Metadata: &dpkgmeta.Metadata{
				OSID:              "debian",
				OSVersionID:       "11",
				OSVersionCodename: "bullseye",
				SourceName:        "bash-source",
			},
		}
		dpkgSrcVersionPkg = &extractor.Package{
			Name:     "telnet",
			Version:  "0.17+2.5-3ubuntu4.2",
			PURLType: purl.TypeDebian,
			Metadata: &dpkgmeta.Metadata{
				OSID:          "ubuntu",
				OSVersionID:   "24.04",
				SourceName:    "inetutils",
				SourceVersion: "2:2.5-3ubuntu4.2",
			},
		}
		apkOriginPkg = &extractor.Package{
			Name:     "busybox",
			Version:  "1.35.0",
			PURLType: purl.TypeApk,
			Metadata: &apkmeta.Metadata{
				OSID:        "alpine",
				OSVersionID: "3.16",
				OriginName:  "busybox-origin",
			},
		}
		rpmPkgWithEpoch = &extractor.Package{
			Name:     "bash-epoch",
			Version:  "5.1-6",
			PURLType: purl.TypeRPM,
			Metadata: &rpmmeta.Metadata{
				OSID:      "rhel",
				OSCPEName: "cpe:/o:redhat:enterprise_linux:9::baseos",
				Epoch:     1,
			},
		}
		rpmPkgWithoutEpoch = &extractor.Package{
			Name:     "bash-no-epoch",
			Version:  "5.1-6",
			PURLType: purl.TypeRPM,
			Metadata: &rpmmeta.Metadata{
				OSID:      "rhel",
				OSCPEName: "cpe:/o:redhat:enterprise_linux:9::baseos",
				Epoch:     0,
			},
		}
		rpmPkgOtherDistroWithEpoch = &extractor.Package{
			Name:     "bash-other-distro",
			Version:  "5.1-6",
			PURLType: purl.TypeRPM,
			Metadata: &rpmmeta.Metadata{
				OSID:  "openEuler",
				Epoch: 1,
			},
		}
	)

	var (
		goStdlibVuln        = osvpb.Vulnerability{Id: "GO-STDLIB-VULN"}
		gitVuln             = osvpb.Vulnerability{Id: "GIT-VULN"}
		gitCommitVuln       = osvpb.Vulnerability{Id: "GIT-COMMIT-VULN"}
		dpkgSrcVuln         = osvpb.Vulnerability{Id: "DPKG-SRC-VULN"}
		dpkgSrcVersionVuln  = osvpb.Vulnerability{Id: "DPKG-SRC-VERSION-VULN"}
		apkOriginVuln       = osvpb.Vulnerability{Id: "APK-ORIGIN-VULN"}
		rpmVulnWithEpoch    = osvpb.Vulnerability{Id: "RPM-EPOCH-VULN"}
		rpmVulnWithoutEpoch = osvpb.Vulnerability{Id: "RPM-NO-EPOCH-VULN"}
		rpmVulnOtherDistro  = osvpb.Vulnerability{Id: "RPM-OTHER-DISTRO-VULN"}
	)

	client := fakeclient.New(map[string][]*osvpb.Vulnerability{
		fmt.Sprintf("%s:%s:", osvtest.GoPkg.Name, osvtest.GoPkg.Version): {osvtest.GoVuln1, osvtest.GoVuln2, osvtest.GoVuln3},
		fmt.Sprintf("%s:%s:", osvtest.JsPkg.Name, osvtest.JsPkg.Version): {osvtest.JsVuln1, osvtest.JsVuln2},
		fmt.Sprintf("%s:%s:", osvtest.PyPkg.Name, osvtest.PyPkg.Version): {osvtest.PyPkgSameVulnAsFzf},
		"stdlib:1.18.99:":                            {&goStdlibVuln},
		"github.com/some/repo:1.0.0:":                {&gitVuln},
		"::68593b1bb80b302c2e552685dc8a029797ec832e": {&gitCommitVuln},
		"bash-source:5.1-6:":                         {&dpkgSrcVuln},
		"inetutils:2:2.5-3ubuntu4.2:":                {&dpkgSrcVersionVuln},
		"busybox-origin:1.35.0:":                     {&apkOriginVuln},
		"bash-epoch:1:5.1-6:":                        {&rpmVulnWithEpoch},
		"bash-no-epoch:5.1-6:":                       {&rpmVulnWithoutEpoch},
		"bash-other-distro:5.1-6:":                   {&rpmVulnOtherDistro},
	})

	tests := []struct {
		name         string
		packageVulns []*inventory.PackageVuln
		packages     []*extractor.Package
		//nolint:containedctx
		ctx                 context.Context
		wantErr             error
		initialQueryTimeout time.Duration
		wantPackageVulns    []*inventory.PackageVuln
	}{
		{
			name:             "ctx_cancelled",
			ctx:              cancelledContext,
			packages:         []*extractor.Package{osvtest.JsPkg, osvtest.GoPkg},
			wantPackageVulns: []*inventory.PackageVuln{},
			wantErr:          cmpopts.AnyError,
		},
		{
			name:                "initial_query_timeout",
			initialQueryTimeout: -1 * time.Second,
			packages:            []*extractor.Package{osvtest.JsPkg, osvtest.GoPkg},
			wantPackageVulns:    []*inventory.PackageVuln{},
			wantErr:             osvdev.ErrInitialQueryTimeout,
		},
		{
			name:     "simple_test",
			packages: []*extractor.Package{osvtest.GoPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.GoVuln1, Package: osvtest.GoPkg, Plugins: []string{osvdev.Name}},
				{Vulnerability: osvtest.GoVuln2, Package: osvtest.GoPkg, Plugins: []string{osvdev.Name}},
				{Vulnerability: osvtest.GoVuln3, Package: osvtest.GoPkg, Plugins: []string{osvdev.Name}},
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
			name:     "interleaving_covered_not_covered",
			packages: []*extractor.Package{osvtest.GoPkg, osvtest.FzfPkg, osvtest.JsPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.GoVuln1, Package: osvtest.GoPkg, Plugins: []string{osvdev.Name}},
				{Vulnerability: osvtest.GoVuln2, Package: osvtest.GoPkg, Plugins: []string{osvdev.Name}},
				{Vulnerability: osvtest.GoVuln3, Package: osvtest.GoPkg, Plugins: []string{osvdev.Name}},
				{Vulnerability: osvtest.JsVuln1, Package: osvtest.JsPkg, Plugins: []string{osvdev.Name}},
				{Vulnerability: osvtest.JsVuln2, Package: osvtest.JsPkg, Plugins: []string{osvdev.Name}},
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
				{Vulnerability: osvtest.JsVuln1, Package: osvtest.JsPkg, Plugins: []string{osvdev.Name}},
				{Vulnerability: osvtest.JsVuln2, Package: osvtest.JsPkg, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name: "one_local_one_remote__same_pkg_same_cve",
			packageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.JsVuln1Local, Package: osvtest.JsPkg, Plugins: []string{"mock/plugin"}},
			},
			packages: []*extractor.Package{osvtest.JsPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.JsVuln1, Package: osvtest.JsPkg, Plugins: []string{osvdev.Name, "mock/plugin"}},
				{Vulnerability: osvtest.JsVuln2, Package: osvtest.JsPkg, Plugins: []string{osvdev.Name}},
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
				{Vulnerability: osvtest.PyPkgSameVulnAsFzf, Package: osvtest.PyPkg, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "exploitability_signals",
			packages: []*extractor.Package{osvtest.GoPkgWithSignals},
			wantPackageVulns: []*inventory.PackageVuln{
				{
					Vulnerability:         osvtest.GoVuln1,
					Package:               osvtest.GoPkgWithSignals,
					Plugins:               []string{osvdev.Name},
					ExploitabilitySignals: []*vex.FindingExploitabilitySignal{{Plugin: "annotator/example", Justification: vex.Unspecified}},
				},
				{Vulnerability: osvtest.GoVuln2, Package: osvtest.GoPkgWithSignals, Plugins: []string{osvdev.Name}},
				{Vulnerability: osvtest.GoVuln3, Package: osvtest.GoPkgWithSignals, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "go_stdlib_mapping",
			packages: []*extractor.Package{goStdlibPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &goStdlibVuln, Package: goStdlibPkg, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "git_repo_mapping",
			packages: []*extractor.Package{gitPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &gitVuln, Package: gitPkg, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "git_commit_mapping",
			packages: []*extractor.Package{gitCommitPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &gitCommitVuln, Package: gitCommitPkg, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "npm_with_commit_uses_version_not_commit",
			packages: []*extractor.Package{npmWithCommitPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: osvtest.JsVuln1, Package: npmWithCommitPkg, Plugins: []string{osvdev.Name}},
				{Vulnerability: osvtest.JsVuln2, Package: npmWithCommitPkg, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "dpkg_source_name_mapping",
			packages: []*extractor.Package{dpkgSrcPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &dpkgSrcVuln, Package: dpkgSrcPkg, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "dpkg_source_name_and_version_mapping",
			packages: []*extractor.Package{dpkgSrcVersionPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &dpkgSrcVersionVuln, Package: dpkgSrcVersionPkg, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "apk_origin_name_mapping",
			packages: []*extractor.Package{apkOriginPkg},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &apkOriginVuln, Package: apkOriginPkg, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "rpm_with_epoch_mapping",
			packages: []*extractor.Package{rpmPkgWithEpoch},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &rpmVulnWithEpoch, Package: rpmPkgWithEpoch, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "rpm_without_epoch_mapping",
			packages: []*extractor.Package{rpmPkgWithoutEpoch},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &rpmVulnWithoutEpoch, Package: rpmPkgWithoutEpoch, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:     "rpm_other_distro_with_epoch_mapping",
			packages: []*extractor.Package{rpmPkgOtherDistroWithEpoch},
			wantPackageVulns: []*inventory.PackageVuln{
				{Vulnerability: &rpmVulnOtherDistro, Package: rpmPkgOtherDistroWithEpoch, Plugins: []string{osvdev.Name}},
			},
		},
		{
			name:             "local_npm_package_skipped",
			packages:         []*extractor.Package{osvtest.LocalJsPkg},
			wantPackageVulns: []*inventory.PackageVuln{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.ctx == nil {
				tt.ctx = context.Background()
			}

			e := osvdev.NewWithClient(client, tt.initialQueryTimeout)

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
