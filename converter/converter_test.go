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

package converter_test

import (
	"math/rand"
	"testing"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/converter"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/python/wheelegg"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/uuid"
)

func TestToCDX(t *testing.T) {
	// Make UUIDs deterministic
	uuid.SetRand(rand.New(rand.NewSource(1)))
	defaultBOM := cyclonedx.NewBOM()

	testCases := []struct {
		desc   string
		inv    inventory.Inventory
		config converter.CDXConfig
		want   *cyclonedx.BOM
	}{
		{
			desc: "Package_with_custom_config",
			inv: inventory.Inventory{
				Packages: []*extractor.Package{{
					Name:     "software",
					Version:  "1.2.3",
					PURLType: purl.TypePyPi,
					Plugins:  []string{wheelegg.Name},
				}},
			},
			config: converter.CDXConfig{
				ComponentName:    "sbom-1",
				ComponentVersion: "1.0.0",
				Authors:          []string{"author"},
			},
			want: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						Name:    "sbom-1",
						Type:    cyclonedx.ComponentTypeApplication,
						Version: "1.0.0",
						BOMRef:  "52fdfc07-2182-454f-963f-5f0f9a621d72",
					},
					Authors: new([]cyclonedx.OrganizationalContact{{Name: "author"}}),
					Tools: &cyclonedx.ToolsChoice{
						Components: &[]cyclonedx.Component{
							{
								Type: cyclonedx.ComponentTypeApplication,
								Name: "SCALIBR",
								ExternalReferences: new([]cyclonedx.ExternalReference{
									{URL: "https://github.com/google/osv-scalibr", Type: cyclonedx.ERTypeWebsite},
								}),
							},
						},
					},
				},
				Components: new([]cyclonedx.Component{
					{
						BOMRef:     "9566c74d-1003-4c4d-bbbb-0407d1e2c649",
						Type:       "library",
						Name:       "software",
						Version:    "1.2.3",
						PackageURL: "pkg:pypi/software@1.2.3",
					},
				}),
			},
		},
		{
			desc: "Package_with_custom_config_and_cdx-component-type",
			inv: inventory.Inventory{
				Packages: []*extractor.Package{{
					Name:     "software",
					Version:  "1.2.3",
					PURLType: purl.TypePyPi,
					Plugins:  []string{wheelegg.Name},
				}},
			},
			config: converter.CDXConfig{
				ComponentName:    "sbom-2",
				ComponentType:    "library",
				ComponentVersion: "1.0.0",
				Authors:          []string{"author"},
			},
			want: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Component: &cyclonedx.Component{
						Name:    "sbom-2",
						Type:    cyclonedx.ComponentTypeLibrary,
						Version: "1.0.0",
						BOMRef:  "81855ad8-681d-4d86-91e9-1e00167939cb",
					},
					Authors: new([]cyclonedx.OrganizationalContact{{Name: "author"}}),
					Tools: &cyclonedx.ToolsChoice{
						Components: &[]cyclonedx.Component{
							{
								Type: cyclonedx.ComponentTypeApplication,
								Name: "SCALIBR",
								ExternalReferences: new([]cyclonedx.ExternalReference{
									{URL: "https://github.com/google/osv-scalibr", Type: cyclonedx.ERTypeWebsite},
								}),
							},
						},
					},
				},
				Components: new([]cyclonedx.Component{
					{
						BOMRef:     "6694d2c4-22ac-4208-a007-2939487f6999",
						Type:       "library",
						Name:       "software",
						Version:    "1.2.3",
						PackageURL: "pkg:pypi/software@1.2.3",
					},
				}),
			},
		},
		{
			desc: "Package_without_component_name",
			inv: inventory.Inventory{
				Packages: []*extractor.Package{{
					ID:       "pkg-1",
					Name:     "software",
					Version:  "1.2.3",
					PURLType: purl.TypePyPi,
					Plugins:  []string{wheelegg.Name},
				}},
			},
			config: converter.CDXConfig{
				ComponentType:    "library",
				ComponentVersion: "1.0.0",
			},
			want: &cyclonedx.BOM{
				Metadata: &cyclonedx.Metadata{
					Tools: &cyclonedx.ToolsChoice{
						Components: &[]cyclonedx.Component{
							{
								Type: cyclonedx.ComponentTypeApplication,
								Name: "SCALIBR",
								ExternalReferences: new([]cyclonedx.ExternalReference{
									{URL: "https://github.com/google/osv-scalibr", Type: cyclonedx.ERTypeWebsite},
								}),
							},
						},
					},
				},
				Components: new([]cyclonedx.Component{
					{
						BOMRef:     "pkg-1",
						Type:       "library",
						Name:       "software",
						Version:    "1.2.3",
						PackageURL: "pkg:pypi/software@1.2.3",
					},
				}),
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			got := converter.ToCDX(tc.inv, tc.config)
			// Can't mock time.Now() so skip verifying the timestamp.
			tc.want.Metadata.Timestamp = got.Metadata.Timestamp
			// Auto-populated fields
			tc.want.XMLNS = defaultBOM.XMLNS
			tc.want.JSONSchema = defaultBOM.JSONSchema
			tc.want.BOMFormat = defaultBOM.BOMFormat
			tc.want.SpecVersion = defaultBOM.SpecVersion
			tc.want.Version = defaultBOM.Version

			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("converter.ToCDX(%v): unexpected diff (-want +got):\n%s", tc.inv, diff)
			}
		})
	}
}

func TestToCDX_Dependencies(t *testing.T) {
	original := extractor.GetIDGenerator()
	t.Cleanup(func() { extractor.SetIDGenerator(original) })
	extractor.SetIDGenerator(nameIDGenerator{})

	got := converter.ToCDX(inventory.Inventory{Packages: []*extractor.Package{
		{Name: "z", ID: "z", ParentIDs: map[string]bool{"parent": true, "missing": true}},
		{Name: "a", ParentIDs: map[string]bool{"parent": true, "z": true}},
		{Name: "parent", ID: "parent", ParentIDs: map[string]bool{"root": true, "parent": true}},
	}}, converter.CDXConfig{})
	want := []cyclonedx.Dependency{
		{Ref: "z", Dependencies: new([]string{"id-a"})},
		{Ref: "parent", Dependencies: new([]string{"id-a", "z"})},
	}
	if diff := cmp.Diff(&want, got.Dependencies); diff != "" {
		t.Errorf("CycloneDX dependencies (-want +got):\n%s", diff)
	}
}

func TestToCDX_Timestamp(t *testing.T) {
	got := converter.ToCDX(inventory.Inventory{}, converter.CDXConfig{Timestamp: time.Unix(1700000000, 0)})
	if want := "2023-11-14T22:13:20Z"; got.Metadata.Timestamp != want {
		t.Errorf("converter.ToCDX() timestamp = %q, want %q", got.Metadata.Timestamp, want)
	}
}

// nameIDGenerator generates "id-<name>" IDs.
type nameIDGenerator struct{}

func (nameIDGenerator) GenerateID(name string) (string, error) { return "id-" + name, nil }

func TestToCDX_RootBOMRefFromIDGenerator(t *testing.T) {
	orig := extractor.GetIDGenerator()
	t.Cleanup(func() { extractor.SetIDGenerator(orig) })
	extractor.SetIDGenerator(nameIDGenerator{})

	got := converter.ToCDX(inventory.Inventory{}, converter.CDXConfig{ComponentName: "sbom-1"})
	if want := "id-sbom-1"; got.Metadata.Component.BOMRef != want {
		t.Errorf("converter.ToCDX() root bom-ref = %q, want %q", got.Metadata.Component.BOMRef, want)
	}
}
