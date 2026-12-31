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

package cdx

import (
	"strings"
	"testing"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/google/osv-scalibr/purl"
)

func TestGoModulePathFromPURL(t *testing.T) {
	tests := []struct {
		name      string
		component cyclonedx.Component
		want      string
		wantOK    bool
	}{
		{
			name: "no_group_mixed_case",
			component: cyclonedx.Component{
				Name:       "CasaOS-UserService",
				PackageURL: "pkg:golang/github.com/IceWhaleTech/CasaOS-UserService@v0.4.7",
			},
			want:   "github.com/IceWhaleTech/CasaOS-UserService",
			wantOK: true,
		},
		{
			name: "qualifiers_and_subpath",
			component: cyclonedx.Component{
				Name:       "MyModule",
				PackageURL: "pkg:golang/example.com/Org/MyModule@v1.2.3?type=module#sub/dir",
			},
			want:   "example.com/Org/MyModule",
			wantOK: true,
		},
		{
			name: "percent_encoded_namespace",
			component: cyclonedx.Component{
				Name:       "MyModule",
				PackageURL: "pkg:golang/example.com/%4Frg/MyModule@v1.2.3",
			},
			want:   "example.com/Org/MyModule",
			wantOK: true,
		},
		{
			name: "major_version_suffix",
			component: cyclonedx.Component{
				Name:       "v2",
				PackageURL: "pkg:golang/example.com/Org/MyModule/v2@v2.0.1",
			},
			want:   "example.com/Org/MyModule/v2",
			wantOK: true,
		},
		{
			name: "incompatible_version",
			component: cyclonedx.Component{
				Name:       "MyModule",
				PackageURL: "pkg:golang/example.com/Org/MyModule@v3.0.0+incompatible",
			},
			want:   "example.com/Org/MyModule",
			wantOK: true,
		},
		{
			name: "no_version",
			component: cyclonedx.Component{
				Name:       "MyModule",
				PackageURL: "pkg:golang/example.com/Org/MyModule",
			},
			want:   "example.com/Org/MyModule",
			wantOK: true,
		},
		{
			name: "uppercase_scheme_and_slashes",
			component: cyclonedx.Component{
				Name:       "MyModule",
				PackageURL: "PKG://golang/example.com//Org/MyModule@v1.2.3",
			},
			want:   "example.com/Org/MyModule",
			wantOK: true,
		},
		{
			name: "case_only_in_part_of_namespace",
			component: cyclonedx.Component{
				Name:       "mymodule",
				PackageURL: "pkg:golang/example.com/Org/mymodule@v1.2.3",
			},
			want:   "example.com/Org/mymodule",
			wantOK: true,
		},
		{
			name: "uppercase_host",
			component: cyclonedx.Component{
				Name:       "mymodule",
				PackageURL: "pkg:golang/GitHub.com/org/mymodule@v1.2.3",
			},
		},
		{
			name: "kelvin_sign_in_namespace",
			component: cyclonedx.Component{
				Name:       "MyModule",
				PackageURL: "pkg:golang/example.com/\u212Aelvin/MyModule@v1.2.3",
			},
		},
		{
			name: "all_lowercase",
			component: cyclonedx.Component{
				Name:       "mymodule",
				PackageURL: "pkg:golang/example.com/org/mymodule@v1.2.3",
			},
		},
		{
			name: "full_path_in_name",
			component: cyclonedx.Component{
				Name:       "example.com/Org/MyModule",
				PackageURL: "pkg:golang/example.com/Org/MyModule@v1.2.3",
			},
		},
		{
			name: "name_does_not_match_purl",
			component: cyclonedx.Component{
				Name:       "Other",
				PackageURL: "pkg:golang/example.com/Org/MyModule@v1.2.3",
			},
		},
		{
			name: "group_is_set",
			component: cyclonedx.Component{
				Group:      "example.com/Org",
				Name:       "MyModule",
				PackageURL: "pkg:golang/example.com/Org/MyModule@v1.2.3",
			},
		},
		{
			name: "no_namespace",
			component: cyclonedx.Component{
				Name:       "MyModule",
				PackageURL: "pkg:golang/MyModule@v1.2.3",
			},
		},
		{
			name: "not_golang",
			component: cyclonedx.Component{
				Name:       "Package",
				PackageURL: "pkg:composer/Vendor/Package@1.0.0",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := purl.FromString(tt.component.PackageURL)
			if err != nil {
				t.Fatalf("purl.FromString(%q): %v", tt.component.PackageURL, err)
			}
			got, ok := goModulePathFromPURL(tt.component, &p)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("goModulePathFromPURL(%+v) = %q, %v, want %q, %v", tt.component, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestGoModulePathFromPURL_NoPURL(t *testing.T) {
	component := cyclonedx.Component{Name: "MyModule"}
	if got, ok := goModulePathFromPURL(component, nil); got != "" || ok {
		t.Errorf("goModulePathFromPURL(%+v, nil) = %q, %v, want \"\", false", component, got, ok)
	}
}

func TestPURLNamespaceAndName(t *testing.T) {
	tests := []struct {
		purl          string
		wantNamespace string
		wantName      string
		wantOK        bool
	}{
		{
			purl:          "pkg:golang/github.com/IceWhaleTech/CasaOS-UserService@v0.4.7",
			wantNamespace: "github.com/IceWhaleTech",
			wantName:      "CasaOS-UserService",
			wantOK:        true,
		},
		{
			purl:          "pkg:golang/example.com/Org/MyModule@v1.2.3?type=module&x=a@b#sub/dir@x",
			wantNamespace: "example.com/Org",
			wantName:      "MyModule",
			wantOK:        true,
		},
		{
			purl:          "pkg:golang/example.com/O%72g/My%4Dodule@v1.2.3",
			wantNamespace: "example.com/Org",
			wantName:      "MyModule",
			wantOK:        true,
		},
		{
			purl:          "pkg:golang/example.com/Org/My%2FModule@v1.2.3",
			wantNamespace: "example.com/Org",
			wantName:      "My/Module",
			wantOK:        true,
		},
		{
			purl:          "pkg:golang/example.com/Org/MyModule@v1.2.3%2Bincompatible",
			wantNamespace: "example.com/Org",
			wantName:      "MyModule",
			wantOK:        true,
		},
		{
			purl: "pkg:golang/MyModule@v1.2.3",
		},
		{
			purl: "pkg:golang",
		},
		{
			purl: "golang/example.com/Org/MyModule",
		},
		{
			purl: "pkg:golang/example.com/%zz/MyModule",
		},
		{
			purl: "pkg:golang/example.com/Org/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.purl, func(t *testing.T) {
			namespace, name, ok := purlNamespaceAndName(tt.purl)
			if namespace != tt.wantNamespace || name != tt.wantName || ok != tt.wantOK {
				t.Errorf("purlNamespaceAndName(%q) = %q, %q, %v, want %q, %q, %v",
					tt.purl, namespace, name, ok, tt.wantNamespace, tt.wantName, tt.wantOK)
			}
			if !ok {
				return
			}
			// The parts must be the ones that PURL parsing finds, apart from case.
			p, err := purl.FromString(tt.purl)
			if err != nil {
				t.Fatalf("purl.FromString(%q): %v", tt.purl, err)
			}
			if !strings.EqualFold(namespace, p.Namespace) || !strings.EqualFold(name, p.Name) {
				t.Errorf("purlNamespaceAndName(%q) = %q, %q, PURL parsing gives %q, %q", tt.purl, namespace, name, p.Namespace, p.Name)
			}
		})
	}
}
