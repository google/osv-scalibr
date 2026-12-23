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
	"testing"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	spdxjson "github.com/spdx/tools-golang/json"

	"github.com/google/osv-scalibr/converter"
	"github.com/google/osv-scalibr/converter/spdx"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/testing/sbomassert"

	"google.golang.org/protobuf/types/known/timestamppb"
)

func TestStripSequentialID(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "sequential_package_id",
			in:   "pkg-0123456789abcdef0123456789abcdef-42",
			want: "pkg-0123456789abcdef0123456789abcdef",
		},
		{
			name: "spdx_ref_with_sequential_counter",
			in:   "SPDXRef-Package-urllib3-pkg-0123456789abcdef0123456789abcdef-7",
			want: "SPDXRef-Package-urllib3-pkg-0123456789abcdef0123456789abcdef",
		},
		{
			name: "uuid_stripped",
			in:   "SPDXRef-Package-main-550e8400-e29b-41d4-a716-446655440000",
			want: "SPDXRef-Package-main",
		},
		{
			name: "stable_document_id_unchanged",
			in:   "SPDXRef-DOCUMENT",
			want: "SPDXRef-DOCUMENT",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sbomassert.StripSequentialID(tc.in); got != tc.want {
				t.Errorf("StripSequentialID(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestCanonicalizeDeterminismAcrossRunsAndReordering(t *testing.T) {
	// Run 1: SequentialIDGenerator at initial counter, timestamp T1, order [openssl, urllib3, thirdparty].
	prevGen := extractor.GetIDGenerator()
	t.Cleanup(func() { extractor.SetIDGenerator(prevGen) })
	extractor.SetIDGenerator(&extractor.SequentialIDGenerator{})

	t1 := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	spdx1, cdx1 := renderSampleSBOMs(t, t1)
	res1 := scanResultMatchingRenderedSBOMs()

	// Run 2: Advance sequential counter, use a different timestamp T2, different scanner version,
	// different documentNamespace, and reversed package order.
	if _, err := extractor.GetIDGenerator().GenerateID("advance-counter-1"); err != nil {
		t.Fatalf("GenerateID(advance-counter-1) failed: %v", err)
	}
	if _, err := extractor.GetIDGenerator().GenerateID("advance-counter-2"); err != nil {
		t.Fatalf("GenerateID(advance-counter-2) failed: %v", err)
	}
	t2 := time.Date(2026, 12, 11, 23, 59, 59, 0, time.UTC)

	inv2 := inventory.Inventory{
		Packages: []*extractor.Package{
			{
				Name:     "thirdparty",
				Version:  "2.0.0",
				PURLType: "pypi",
				Plugins:  []string{"python/wheelegg"},
				Location: extractor.LocationFromPath("usr/lib/python3/dist-packages/thirdparty-2.0.0.dist-info/METADATA"),
			},
			{
				Name:     "urllib3",
				Version:  "1.26.18",
				PURLType: "pypi",
				Plugins:  []string{"python/wheelegg"},
				Location: extractor.LocationFromPath("usr/lib/python3/dist-packages/urllib3-1.26.18.dist-info/METADATA"),
			},
			{
				Name:     "openssl",
				Version:  "3.0.11-1~deb12u2",
				PURLType: "deb",
				Plugins:  []string{"os/dpkg"},
				Location: extractor.LocationFromPath("var/lib/dpkg/status"),
			},
		},
	}
	spdxDoc2 := converter.ToSPDX23(inv2, spdx.Config{
		DocumentName:      "test-spdx",
		DocumentNamespace: "https://example.com/spdx/other-namespace-999",
		Created:           t2,
	})
	var spdxBuf2 bytes.Buffer
	if err := spdxjson.Write(spdxDoc2, &spdxBuf2, spdxjson.Indent("  ")); err != nil {
		t.Fatalf("spdxjson.Write(run2) failed: %v", err)
	}
	cdxBOM2 := converter.ToCDX(inv2, converter.CDXConfig{
		ComponentName: "test-image",
		Timestamp:     t2,
	})
	var cdxBuf2 bytes.Buffer
	if err := cyclonedx.NewBOMEncoder(&cdxBuf2, cyclonedx.BOMFileFormatJSON).SetPretty(true).Encode(cdxBOM2); err != nil {
		t.Fatalf("cyclonedx Encode(run2) failed: %v", err)
	}

	res2 := scanResultMatchingRenderedSBOMs()
	res2.Version = "9.9.9-dev"
	res2.StartTime = timestamppb.New(t2)
	res2.EndTime = timestamppb.New(t2.Add(5 * time.Second))
	res2.Inventory.Packages[0], res2.Inventory.Packages[2] = res2.Inventory.Packages[2], res2.Inventory.Packages[0]

	c1, err := sbomassert.Canonicalize(res1, spdx1, cdx1, sbomassert.CanonicalOptions{})
	if err != nil {
		t.Fatalf("Canonicalize(run1) failed: %v", err)
	}
	c2, err := sbomassert.Canonicalize(res2, spdxBuf2.Bytes(), cdxBuf2.Bytes(), sbomassert.CanonicalOptions{})
	if err != nil {
		t.Fatalf("Canonicalize(run2) failed: %v", err)
	}

	if diff := sbomassert.DiffCanonical(c1, c2); diff != "" {
		t.Errorf("DiffCanonical(run1, run2) unexpected diff (-want +got):\n%s", diff)
	}

	j1, err := sbomassert.MarshalCanonicalJSON(c1)
	if err != nil {
		t.Fatalf("MarshalCanonicalJSON(c1) failed: %v", err)
	}
	j2, err := sbomassert.MarshalCanonicalJSON(c2)
	if err != nil {
		t.Fatalf("MarshalCanonicalJSON(c2) failed: %v", err)
	}
	if !bytes.Equal(j1, j2) {
		t.Errorf("MarshalCanonicalJSON produced different bytes across reordered runs:\nrun1:\n%s\nrun2:\n%s", j1, j2)
	}

	// Verify EmptyFileDigest was normalized out and SPDXRef counters do not leak into canonical JSON.
	if bytes.Contains(j1, []byte(spdx.EmptyFileDigest)) {
		t.Errorf("MarshalCanonicalJSON retained EmptyFileDigest %q", spdx.EmptyFileDigest)
	}
	if bytes.Contains(j1, []byte("SPDXRef-")) {
		t.Errorf("MarshalCanonicalJSON leaked raw SPDXRef- identifier:\n%s", j1)
	}

	// Verify semantic SPDX relationship triples were rewritten to PURL/file triples.
	wantRel := sbomassert.CanonicalRelationship{
		From: "file:var/lib/dpkg/status",
		Type: "DEPENDENCY_MANIFEST_OF",
		To:   "pkg:deb/openssl@3.0.11-1~deb12u2",
	}
	foundRel := false
	for _, r := range c1.SPDX.Relationships {
		if r == wantRel {
			foundRel = true
			break
		}
	}
	if !foundRel {
		t.Errorf("Canonicalize(run1) SPDX.Relationships = %+v, want entry %+v", c1.SPDX.Relationships, wantRel)
	}
}

func TestCanonicalizeIgnoreFileChecksumsForLiveVsTarball(t *testing.T) {
	created := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	tarballSPDX, cdxJSON := renderSampleSBOMs(t, created)
	// Simulate live mode computing a real non-empty SHA256 for var/lib/dpkg/status.
	liveSPDX := bytes.ReplaceAll(
		tarballSPDX,
		[]byte(spdx.EmptyFileDigest),
		[]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
	)
	res := scanResultMatchingRenderedSBOMs()

	cLive, err := sbomassert.Canonicalize(res, liveSPDX, cdxJSON, sbomassert.CanonicalOptions{IgnoreFileChecksums: true})
	if err != nil {
		t.Fatalf("Canonicalize(live) failed: %v", err)
	}
	cTarball, err := sbomassert.Canonicalize(res, tarballSPDX, cdxJSON, sbomassert.CanonicalOptions{IgnoreFileChecksums: true})
	if err != nil {
		t.Fatalf("Canonicalize(tarball) failed: %v", err)
	}
	if diff := sbomassert.DiffCanonical(cLive, cTarball); diff != "" {
		t.Errorf("DiffCanonical(live, tarball) with IgnoreFileChecksums=true diff (-want +got):\n%s", diff)
	}
}
