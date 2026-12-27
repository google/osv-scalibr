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

package packagelockjson_test

import (
	"context"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagelockjson"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/testing/extracttest"
)

// A lockfile's "version" field is free text, while "resolved" names the tarball
// npm installs. When the two disagree, npm installs the tarball, so the
// extractor has to report that version as well: reporting only the claimed one
// makes every vulnerability that affects the installed version disappear from
// the scan.
func TestExtractor_Extract_VersionFromResolved(t *testing.T) {
	si := extracttest.GenerateScanInputMock(t, extracttest.ScanInputMockConfig{
		Path: "testdata/version-mismatch/package-lock.json",
	})
	defer extracttest.CloseTestScanInput(t, si)

	e := packagelockjson.Extractor{}
	got, err := e.Extract(context.Background(), &si)
	if err != nil {
		t.Fatalf("Extract(%s): %v", si.Path, err)
	}

	// The lockfile claims 4.17.21 and resolves to lodash-4.17.15.tgz.
	want := inventory.Inventory{Packages: []*extractor.Package{
		{
			Name:       "lodash",
			Version:    "4.17.15",
			SourceCode: &extractor.SourceCodeIdentifier{},
			Location:   extractor.LocationFromPathAndLine(si.Path, 14),
			PURLType:   purl.TypeNPM,
			Metadata: &metadata.JavascriptPackageMetadata{
				Source:       metadata.PublicRegistry,
				DepGroupVals: []string{},
			},
		},
		{
			Name:       "lodash",
			Version:    "4.17.21",
			SourceCode: &extractor.SourceCodeIdentifier{},
			Location:   extractor.LocationFromPathAndLine(si.Path, 14),
			PURLType:   purl.TypeNPM,
			Metadata: &metadata.JavascriptPackageMetadata{
				Source:       metadata.PublicRegistry,
				DepGroupVals: []string{},
			},
		},
	}}

	if diff := cmp.Diff(want, got, cmp.AllowUnexported(inventory.Inventory{})); diff != "" {
		t.Errorf("Extract(%s) diff (-want +got):\n%s", si.Path, diff)
	}
}
