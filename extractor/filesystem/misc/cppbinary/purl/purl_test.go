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

package purl_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	cppbinarymeta "github.com/google/osv-scalibr/extractor/filesystem/misc/cppbinary/metadata"
	cppbinarypurl "github.com/google/osv-scalibr/extractor/filesystem/misc/cppbinary/purl"
	"github.com/google/osv-scalibr/purl"
)

func TestMakePackageURL(t *testing.T) {
	testCases := []struct {
		desc    string
		name    string
		version string
		meta    *cppbinarymeta.Metadata
		want    *purl.PackageURL
		wantStr string
	}{
		{
			desc:    "nil_metadata",
			name:    "pkg-name",
			version: "1.2.3",
			meta:    nil,
			want:    nil,
		},
		{
			desc:    "neither_vendor_nor_product_set",
			name:    "pkg-name",
			version: "1.2.3",
			meta:    &cppbinarymeta.Metadata{},
			want: &purl.PackageURL{
				Type:      purl.TypeGeneric,
				Namespace: "",
				Name:      "pkg-name",
				Version:   "1.2.3",
			},
			wantStr: "pkg:generic/pkg-name@1.2.3",
		},
		{
			desc:    "vendor_only_set",
			name:    "pkg-name",
			version: "1.2.3",
			meta: &cppbinarymeta.Metadata{
				Vendor: "vendor",
			},
			want: &purl.PackageURL{
				Type:      purl.TypeGeneric,
				Namespace: "vendor",
				Name:      "pkg-name",
				Version:   "1.2.3",
			},
			wantStr: "pkg:generic/vendor/pkg-name@1.2.3",
		},
		{
			desc:    "product_only_set",
			name:    "pkg-name",
			version: "1.2.3",
			meta: &cppbinarymeta.Metadata{
				Product: "product",
			},
			want: &purl.PackageURL{
				Type:      purl.TypeGeneric,
				Namespace: "",
				Name:      "product",
				Version:   "1.2.3",
			},
			wantStr: "pkg:generic/product@1.2.3",
		},
		{
			desc:    "both_vendor_and_product_set",
			name:    "pkg-name",
			version: "1.2.3",
			meta: &cppbinarymeta.Metadata{
				Vendor:  "vendor",
				Product: "product",
			},
			want: &purl.PackageURL{
				Type:      purl.TypeGeneric,
				Namespace: "vendor",
				Name:      "product",
				Version:   "1.2.3",
			},
			wantStr: "pkg:generic/vendor/product@1.2.3",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			got := cppbinarypurl.MakePackageURL(tc.name, tc.version, tc.meta)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("MakePackageURL(%q, %q, %+v) diff (-want +got):\n%s", tc.name, tc.version, tc.meta, diff)
			}
			if tc.wantStr != "" && got != nil && got.String() != tc.wantStr {
				t.Errorf("MakePackageURL(%q, %q, %+v).String() = %q, want %q", tc.name, tc.version, tc.meta, got.String(), tc.wantStr)
			}
		})
	}
}
