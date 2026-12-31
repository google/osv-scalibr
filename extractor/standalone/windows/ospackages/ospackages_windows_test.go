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

//go:build windows

package ospackages

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/testing/mockregistry"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name    string
		reg     *mockregistry.Registry
		want    []*extractor.Package
		wantErr bool
	}{
		{
			name: "reports_system_software_and_wow64",
			reg: mockregistry.New(map[string]mockregistry.Key{
				// User-related installs.
				`HKU\User00\` + regUninstallRelativeUsers: {},
				`HKU\User01`: {},
				// System-related installs.
				`HKLM\` + regUninstallRootDefault + `\SomeSoftware`: {
					Values: map[string]mockregistry.Value{
						"DisplayName":    {DataString: "Some software install"},
						"DisplayVersion": {DataString: "1.0.0"},
					},
				},
				`HKLM\` + regUninstallRootWow64 + `\SomeSoftwareWow64`: {
					Values: map[string]mockregistry.Value{
						"DisplayName":    {DataString: "Some software install wow64"},
						"DisplayVersion": {DataString: "1.4.0"},
					},
				},
			}),
			want: []*extractor.Package{
				{Name: "Some software install", Version: "1.0.0", PURLType: "windows"},
				{Name: "Some software install wow64", Version: "1.4.0", PURLType: "windows"},
			},
		},
		{
			name: "reports_user_software",
			reg: mockregistry.New(map[string]mockregistry.Key{
				// User-related installs.
				`HKU\User00\` + regUninstallRelativeUsers + `\SomeSoftwareUser00`: {
					Values: map[string]mockregistry.Value{
						"DisplayName":    {DataString: "Some software install for user00"},
						"DisplayVersion": {DataString: "1.00.1"},
					},
				},
				`HKU\User01\` + regUninstallRelativeUsers + `\SomeSoftwareUser01`: {
					Values: map[string]mockregistry.Value{
						"DisplayName":    {DataString: "GooGet - Some software install for user01"},
						"DisplayVersion": {DataString: "1.01.1"},
					},
				},
				// System-related installs.
				`HKLM\` + regUninstallRootDefault: {},
				`HKLM\` + regUninstallRootWow64:   {},
			}),
			want: []*extractor.Package{
				{Name: "Some software install for user00", Version: "1.00.1", PURLType: "windows"},
				{Name: "GooGet - Some software install for user01", Version: "1.01.1", PURLType: purl.TypeGooget},
			},
		},
		{
			name:    "empty_registry_returns_error",
			reg:     mockregistry.New(nil),
			want:    []*extractor.Package{},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := &Extractor{Opener: mockregistry.NewOpener(tc.reg)}
			got, err := e.Extract(t.Context(), nil)
			if tc.wantErr != (err != nil) {
				t.Fatalf("Extract() returned an unexpected error: %v", err)
			}

			if tc.wantErr == true {
				return
			}

			if diff := cmp.Diff(inventory.Inventory{Packages: tc.want}, got); diff != "" {
				t.Errorf("Extract() returned an unexpected diff (-want +got): %v", diff)
			}
		})
	}
}
