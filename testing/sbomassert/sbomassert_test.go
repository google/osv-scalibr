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

package sbomassert_test

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	spdxjson "github.com/spdx/tools-golang/json"
	spdxcommon "github.com/spdx/tools-golang/spdx/v2/common"
	spdx23 "github.com/spdx/tools-golang/spdx/v2/v2_3"

	"github.com/google/osv-scalibr/converter"
	"github.com/google/osv-scalibr/converter/spdx"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/vex"
	"github.com/google/osv-scalibr/testing/sbomassert"

	spb "github.com/google/osv-scalibr/binary/proto/scan_result_go_proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

func sampleScanResult() *spb.ScanResult {
	start := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	end := start.Add(250 * time.Millisecond)
	return &spb.ScanResult{
		Version:   "0.4.0",
		StartTime: timestamppb.New(start),
		EndTime:   timestamppb.New(end),
		Status:    &spb.ScanStatus{Status: spb.ScanStatus_SUCCEEDED},
		PluginStatus: []*spb.PluginStatus{
			{Name: "os/dpkg", Status: &spb.ScanStatus{Status: spb.ScanStatus_SUCCEEDED}},
			{Name: "python/wheelegg", Status: &spb.ScanStatus{Status: spb.ScanStatus_SUCCEEDED}},
			{Name: "vex/os-duplicate/dpkg", Status: &spb.ScanStatus{Status: spb.ScanStatus_SUCCEEDED}},
		},
		Inventory: &spb.Inventory{
			Packages: []*spb.Package{
				{
					Id:      "pkg-1",
					Name:    "openssl",
					Version: "3.0.11-1~deb12u2",
					Purl: &spb.Purl{
						Purl:      "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64",
						Type:      "deb",
						Namespace: "debian",
						Name:      "openssl",
						Version:   "3.0.11-1~deb12u2",
					},
					Plugins: []string{"os/dpkg"},
					Location: &spb.PackageLocation{
						Desc: &spb.Location{File: &spb.File{Path: "var/lib/dpkg/status"}},
					},
				},
				{
					Id:      "pkg-2",
					Name:    "urllib3",
					Version: "1.26.18",
					Purl: &spb.Purl{
						Purl:    "pkg:pypi/urllib3@1.26.18",
						Type:    "pypi",
						Name:    "urllib3",
						Version: "1.26.18",
					},
					Plugins: []string{"python/wheelegg"},
					Location: &spb.PackageLocation{
						Desc: &spb.Location{File: &spb.File{Path: "usr/lib/python3/dist-packages/urllib3-1.26.18.dist-info/METADATA"}},
					},
					ExploitabilitySignals: []*spb.PackageExploitabilitySignal{
						{
							Plugin:        "vex/os-duplicate/dpkg",
							Justification: spb.VexJustification_COMPONENT_NOT_PRESENT,
							VulnFilter:    &spb.PackageExploitabilitySignal_MatchesAllVulns{MatchesAllVulns: true},
						},
					},
				},
				{
					Id:      "pkg-3",
					Name:    "thirdparty",
					Version: "2.0.0",
					Purl: &spb.Purl{
						Purl:    "pkg:pypi/thirdparty@2.0.0",
						Type:    "pypi",
						Name:    "thirdparty",
						Version: "2.0.0",
					},
					Plugins: []string{"python/wheelegg"},
					Location: &spb.PackageLocation{
						Desc: &spb.Location{File: &spb.File{Path: "usr/lib/python3/dist-packages/thirdparty-2.0.0.dist-info/METADATA"}},
					},
				},
			},
		},
	}
}

func renderSampleSBOMs(t *testing.T, created time.Time) ([]byte, []byte) {
	t.Helper()
	inv := inventory.Inventory{
		Packages: []*extractor.Package{
			{
				Name:     "openssl",
				Version:  "3.0.11-1~deb12u2",
				PURLType: "deb",
				Plugins:  []string{"os/dpkg"},
				Location: extractor.LocationFromPath("var/lib/dpkg/status"),
			},
			{
				Name:     "urllib3",
				Version:  "1.26.18",
				PURLType: "pypi",
				Plugins:  []string{"python/wheelegg"},
				Location: extractor.LocationFromPath("usr/lib/python3/dist-packages/urllib3-1.26.18.dist-info/METADATA"),
				ExploitabilitySignals: []*vex.PackageExploitabilitySignal{
					{
						Plugin:          "vex/os-duplicate/dpkg",
						Justification:   vex.ComponentNotPresent,
						MatchesAllVulns: true,
					},
				},
			},
			{
				Name:     "thirdparty",
				Version:  "2.0.0",
				PURLType: "pypi",
				Plugins:  []string{"python/wheelegg"},
				Location: extractor.LocationFromPath("usr/lib/python3/dist-packages/thirdparty-2.0.0.dist-info/METADATA"),
			},
		},
	}
	spdxDoc := converter.ToSPDX23(inv, spdx.Config{
		DocumentName:      "test-spdx",
		DocumentNamespace: "https://example.com/spdx/test",
		Created:           created,
	})
	var spdxBuf bytes.Buffer
	if err := spdxjson.Write(spdxDoc, &spdxBuf, spdxjson.Indent("  ")); err != nil {
		t.Fatalf("spdxjson.Write failed: %v", err)
	}
	cdxBOM := converter.ToCDX(inv, converter.CDXConfig{
		ComponentName: "test-image",
		Timestamp:     created,
	})
	var cdxBuf bytes.Buffer
	if err := cyclonedx.NewBOMEncoder(&cdxBuf, cyclonedx.BOMFileFormatJSON).SetPretty(true).Encode(cdxBOM); err != nil {
		t.Fatalf("cyclonedx Encode failed: %v", err)
	}
	return spdxBuf.Bytes(), cdxBuf.Bytes()
}

func scanResultMatchingRenderedSBOMs() *spb.ScanResult {
	res := sampleScanResult()
	// Align openssl PURL with default extractor.Package{PURLType: "deb"} output ("pkg:deb/openssl@3.0.11-1~deb12u2").
	res.Inventory.Packages[0].Purl = &spb.Purl{
		Purl:    "pkg:deb/openssl@3.0.11-1~deb12u2",
		Type:    "deb",
		Name:    "openssl",
		Version: "3.0.11-1~deb12u2",
	}
	return res
}

func TestCheckExpectations(t *testing.T) {
	matchesAll := true
	tests := []struct {
		name    string
		res     *spb.ScanResult
		exp     sbomassert.Expectations
		wantErr bool
	}{
		{
			name: "all_invariants_pass",
			res:  sampleScanResult(),
			exp: sbomassert.Expectations{
				RequireScanSucceeded: true,
				RequiredPlugins:      []string{"os/dpkg", "python/wheelegg", "vex/os-duplicate/dpkg"},
				MustContain: []sbomassert.PackageMatcher{
					{Name: "openssl", VersionPrefix: "3.0.", PURLType: "deb", Plugin: "os/dpkg"},
					{Name: "urllib3", Version: "1.26.18", PURLPrefix: "pkg:pypi/urllib3@"},
					{Name: "thirdparty", LocationSuffix: "thirdparty-2.0.0.dist-info/METADATA"},
				},
				MustNotContain: []sbomassert.PackageMatcher{
					{Name: "deleted-pkg"},
				},
				MustHaveVEXSignal: []sbomassert.VEXExpectation{
					{
						Package:         sbomassert.PackageMatcher{Name: "urllib3", PURLType: "pypi"},
						Plugin:          "vex/os-duplicate/dpkg",
						Justification:   spb.VexJustification_COMPONENT_NOT_PRESENT,
						MatchesAllVulns: &matchesAll,
					},
				},
				MustNotHaveVEXSignal: []sbomassert.VEXExpectation{
					{
						Package: sbomassert.PackageMatcher{Name: "thirdparty", PURLType: "pypi"},
						Plugin:  "vex/os-duplicate/dpkg",
					},
				},
				MinPackages:       3,
				MaxPackages:       5,
				MaxScanDurationMs: 1000,
			},
			wantErr: false,
		},
		{
			name:    "nil_scan_result",
			res:     nil,
			exp:     sbomassert.Expectations{},
			wantErr: true,
		},
		{
			name: "must_contain_missing",
			res:  sampleScanResult(),
			exp: sbomassert.Expectations{
				MustContain: []sbomassert.PackageMatcher{{Name: "nonexistent"}},
			},
			wantErr: true,
		},
		{
			name: "must_not_contain_present",
			res:  sampleScanResult(),
			exp: sbomassert.Expectations{
				MustNotContain: []sbomassert.PackageMatcher{{Name: "openssl"}},
			},
			wantErr: true,
		},
		{
			name: "must_have_vex_signal_missing",
			res:  sampleScanResult(),
			exp: sbomassert.Expectations{
				MustHaveVEXSignal: []sbomassert.VEXExpectation{
					{
						Package: sbomassert.PackageMatcher{Name: "thirdparty"},
						Plugin:  "vex/os-duplicate/dpkg",
					},
				},
			},
			wantErr: true,
		},
		{
			name: "must_not_have_vex_signal_violated",
			res:  sampleScanResult(),
			exp: sbomassert.Expectations{
				MustNotHaveVEXSignal: []sbomassert.VEXExpectation{
					{
						Package: sbomassert.PackageMatcher{Name: "urllib3"},
						Plugin:  "vex/os-duplicate/dpkg",
					},
				},
			},
			wantErr: true,
		},
		{
			name: "must_not_have_vex_signal_unknown_package_fails",
			res:  sampleScanResult(),
			exp: sbomassert.Expectations{
				MustNotHaveVEXSignal: []sbomassert.VEXExpectation{
					{
						Package: sbomassert.PackageMatcher{Name: "typo-package"},
						Plugin:  "vex/os-duplicate/dpkg",
					},
				},
			},
			wantErr: true,
		},
		{
			name:    "min_packages_violated",
			res:     sampleScanResult(),
			exp:     sbomassert.Expectations{MinPackages: 10},
			wantErr: true,
		},
		{
			name:    "max_packages_violated",
			res:     sampleScanResult(),
			exp:     sbomassert.Expectations{MaxPackages: 2},
			wantErr: true,
		},
		{
			name:    "max_scan_duration_violated",
			res:     sampleScanResult(),
			exp:     sbomassert.Expectations{MaxScanDurationMs: 100},
			wantErr: true,
		},
		{
			name: "empty_matcher_rejected",
			res:  sampleScanResult(),
			exp: sbomassert.Expectations{
				MustContain: []sbomassert.PackageMatcher{{}},
			},
			wantErr: true,
		},
		{
			name: "required_plugin_failed",
			res: func() *spb.ScanResult {
				r := sampleScanResult()
				r.PluginStatus[0].Status.Status = spb.ScanStatus_FAILED
				return r
			}(),
			exp: sbomassert.Expectations{
				RequireScanSucceeded: true,
				RequiredPlugins:      []string{"os/dpkg"},
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := sbomassert.CheckExpectations(tc.res, tc.exp)
			if (err != nil) != tc.wantErr {
				t.Errorf("CheckExpectations(%s) err = %v, wantErr = %v", tc.name, err, tc.wantErr)
			}
		})
	}
}

func TestAssertCrossModeParity(t *testing.T) {
	live := sampleScanResult()
	// Simulate live mode leading slash & different volatile IDs/timestamps.
	live.Inventory.Packages[0].Id = "live-id-1"
	live.Inventory.Packages[0].Location.Desc.GetFile().Path = "/var/lib/dpkg/status"

	tarball := sampleScanResult()
	// Reverse package order and add container layer metadata only present in tarball scans.
	tarball.Inventory.Packages[0], tarball.Inventory.Packages[2] = tarball.Inventory.Packages[2], tarball.Inventory.Packages[0]
	tarball.Inventory.Packages[2].Id = "tarball-id-99"
	tarball.Inventory.Packages[2].ContainerImageMetadataIndexes = &spb.Package_ContainerImageMetadataIndexes{
		ContainerImageIndex: 0,
		LayerIndex:          1,
	}

	if err := sbomassert.AssertCrossModeParity(live, tarball, sbomassert.CrossModeParityOptions{}); err != nil {
		t.Errorf("AssertCrossModeParity(equivalent) = %v, want nil", err)
	}

	// Dropping a package in tarball mode must fail parity.
	tarballMissing := sampleScanResult()
	tarballMissing.Inventory.Packages = tarballMissing.Inventory.Packages[:2]
	if err := sbomassert.AssertCrossModeParity(live, tarballMissing, sbomassert.CrossModeParityOptions{}); err == nil {
		t.Errorf("AssertCrossModeParity(missing_package) = nil, want error")
	}

	// Divergent VEX signal must fail unless IgnoreVEX is set.
	tarballNoVEX := sampleScanResult()
	tarballNoVEX.Inventory.Packages[1].ExploitabilitySignals = nil
	if err := sbomassert.AssertCrossModeParity(live, tarballNoVEX, sbomassert.CrossModeParityOptions{}); err == nil {
		t.Errorf("AssertCrossModeParity(missing_vex) = nil, want error")
	}
	if err := sbomassert.AssertCrossModeParity(live, tarballNoVEX, sbomassert.CrossModeParityOptions{IgnoreVEX: true}); err != nil {
		t.Errorf("AssertCrossModeParity(missing_vex, IgnoreVEX=true) = %v, want nil", err)
	}
}

func mutateSPDXWithExternalDoc(t *testing.T, raw []byte, mutate func(*testing.T, *spdx23.Document)) []byte {
	t.Helper()
	doc, err := spdxjson.Read(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("spdxjson.Read failed: %v", err)
	}
	doc.ExternalDocumentReferences = append(doc.ExternalDocumentReferences, spdx23.ExternalDocumentRef{
		DocumentRefID: "ext",
		URI:           "https://example.com/ext.spdx.json",
		Checksum:      spdxcommon.Checksum{Algorithm: spdxcommon.SHA1, Value: "0000000000000000000000000000000000000000"},
	})
	mutate(t, doc)
	var buf bytes.Buffer
	if err := spdxjson.Write(doc, &buf, spdxjson.Indent("  ")); err != nil {
		t.Fatalf("spdxjson.Write failed: %v", err)
	}
	return buf.Bytes()
}

func TestCheckSBOMFormats(t *testing.T) {
	created := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	validSPDX, validCDX := renderSampleSBOMs(t, created)
	validRes := scanResultMatchingRenderedSBOMs()

	tests := []struct {
		name          string
		res           *spb.ScanResult
		spdxJSON      []byte
		mutateSPDX    func(*testing.T, *spdx23.Document)
		cdxJSON       []byte
		wantErr       bool
		wantErrSubstr string
	}{
		{
			name:     "valid_spdx_and_cdx",
			res:      validRes,
			spdxJSON: validSPDX,
			cdxJSON:  validCDX,
			wantErr:  false,
		},
		{
			name:     "valid_spdx_only",
			res:      validRes,
			spdxJSON: validSPDX,
			wantErr:  false,
		},
		{
			name:    "valid_cdx_only",
			res:     validRes,
			cdxJSON: validCDX,
			wantErr: false,
		},
		{
			name:    "neither_sbom_provided",
			res:     validRes,
			wantErr: true,
		},
		{
			name:     "malformed_spdx_purl",
			res:      validRes,
			spdxJSON: bytes.Replace(validSPDX, []byte("pkg:pypi/urllib3@1.26.18"), []byte("not-a-valid-purl"), 1),
			cdxJSON:  validCDX,
			wantErr:  true,
		},
		{
			name:     "dangling_spdx_relationship_ref",
			res:      validRes,
			spdxJSON: bytes.Replace(validSPDX, []byte(`"relationshipType": "DESCRIBES"`), []byte(`"relatedSpdxElement": "SPDXRef-DoesNotExist", "relationshipType": "DESCRIBES"`), 1),
			cdxJSON:  validCDX,
			wantErr:  true,
		},
		{
			name:     "malformed_cdx_purl",
			res:      validRes,
			spdxJSON: validSPDX,
			cdxJSON:  bytes.Replace(validCDX, []byte("pkg:pypi/urllib3@1.26.18"), []byte("bad://purl"), 1),
			wantErr:  true,
		},
		{
			name: "scanresult_spdx_cdx_mismatch_extra_package",
			res: func() *spb.ScanResult {
				r := scanResultMatchingRenderedSBOMs()
				r.Inventory.Packages = append(r.Inventory.Packages, &spb.Package{
					Name:    "ghost",
					Version: "1.0.0",
					Purl:    &spb.Purl{Purl: "pkg:pypi/ghost@1.0.0", Type: "pypi", Name: "ghost", Version: "1.0.0"},
				})
				return r
			}(),
			spdxJSON: validSPDX,
			cdxJSON:  validCDX,
			wantErr:  true,
		},
		{
			name:     "invalid_spdx_json",
			res:      validRes,
			spdxJSON: []byte(`{"spdxVersion": "SPDX-2.3", broken`),
			wantErr:  true,
		},
		{
			name:     "wrong_spdx_version",
			res:      validRes,
			spdxJSON: bytes.Replace(validSPDX, []byte("SPDX-2.3"), []byte("SPDX-2.2"), 1),
			wantErr:  true,
		},
		{
			name: "external_doc_ref_does_not_satisfy_describes",
			res:  validRes,
			mutateSPDX: func(t *testing.T, doc *spdx23.Document) {
				t.Helper()
				rewritten := false
				for _, rel := range doc.Relationships {
					if rel != nil && rel.Relationship == "DESCRIBES" {
						rel.RefA.DocumentRefID = "ext"
						rewritten = true
					}
				}
				if !rewritten {
					t.Fatalf("sample SPDX missing DESCRIBES relationship")
				}
			},
			wantErr:       true,
			wantErrSubstr: "missing DESCRIBES relationship from SPDXRef-DOCUMENT",
		},
		{
			name: "external_doc_ref_does_not_collide_with_local_target",
			res:  validRes,
			mutateSPDX: func(t *testing.T, doc *spdx23.Document) {
				t.Helper()
				var urllib3ID spdxcommon.ElementID
				for _, pkg := range doc.Packages {
					if pkg != nil && pkg.PackageName == "urllib3" {
						urllib3ID = pkg.PackageSPDXIdentifier
						break
					}
				}
				if urllib3ID == "" {
					t.Fatalf("sample SPDX missing urllib3 package")
				}
				// Drop CONTAINS targeting local urllib3ID so an unguarded external DESCENDANT_OF
				// referencing DocumentRef-ext:<urllib3ID> would falsely mark urllib3 as a source ancestor.
				var filtered []*spdx23.Relationship
				for _, rel := range doc.Relationships {
					if rel != nil && rel.Relationship == "CONTAINS" && rel.RefB.ElementRefID == urllib3ID {
						continue
					}
					filtered = append(filtered, rel)
				}
				filtered = append(filtered, &spdx23.Relationship{
					RefA:         spdxcommon.MakeDocElementID("", string(urllib3ID)),
					RefB:         spdxcommon.MakeDocElementID("ext", string(urllib3ID)),
					Relationship: "DESCENDANT_OF",
				})
				doc.Relationships = filtered
			},
			cdxJSON: validCDX,
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spdxJSON := tc.spdxJSON
			if tc.mutateSPDX != nil {
				spdxJSON = mutateSPDXWithExternalDoc(t, validSPDX, tc.mutateSPDX)
			}
			err := sbomassert.CheckSBOMFormats(tc.res, spdxJSON, tc.cdxJSON)
			if (err != nil) != tc.wantErr {
				t.Errorf("CheckSBOMFormats(%s) err = %v, wantErr = %v", tc.name, err, tc.wantErr)
			}
			if tc.wantErrSubstr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErrSubstr)) {
				t.Errorf("CheckSBOMFormats(%s) err = %v, want substring %q", tc.name, err, tc.wantErrSubstr)
			}
		})
	}
}
