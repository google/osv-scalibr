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

package packagelockjson

import (
	"maps"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/internal/dependencyfile/packagelockjson"
)

func TestRegistryTarballVersion(t *testing.T) {
	tests := []struct {
		name     string
		resolved string
		want     string
		wantOK   bool
	}{
		{
			name:     "registry tarball",
			resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz",
			want:     "4.17.15",
			wantOK:   true,
		},
		{
			name:     "scoped package",
			resolved: "https://registry.npmjs.org/@babel/core/-/core-7.24.0.tgz",
			want:     "7.24.0",
			wantOK:   true,
		},
		{
			name:     "name with a hyphen",
			resolved: "https://registry.npmjs.org/string-width/-/string-width-4.2.3.tgz",
			want:     "4.2.3",
			wantOK:   true,
		},
		{
			name:     "prerelease",
			resolved: "https://registry.npmjs.org/react/-/react-19.0.0-rc.1.tgz",
			want:     "19.0.0-rc.1",
			wantOK:   true,
		},
		{
			name:     "git url",
			resolved: "git+https://github.com/foo/bar.git#abc123",
		},
		{
			name:     "file path",
			resolved: "../local",
		},
		{
			name:     "tarball without the name separator",
			resolved: "https://example.com/archive.tgz",
		},
		{
			name:     "empty",
			resolved: "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := registryTarballVersion(tt.resolved)
			if ok != tt.wantOK || got != tt.want {
				t.Errorf("registryTarballVersion(%q) = (%q, %v), want (%q, %v)", tt.resolved, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestParseNpmLockPackages_VersionFromResolved(t *testing.T) {
	tests := []struct {
		name     string
		pkg      packagelockjson.Package
		wantKeys []string
	}{
		{
			name:     "consistent lockfile is unchanged",
			pkg:      packagelockjson.Package{Name: "lodash", Version: "4.17.15", Resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
			wantKeys: []string{"lodash@4.17.15"},
		},
		{
			name:     "claimed version differs from the tarball",
			pkg:      packagelockjson.Package{Name: "lodash", Version: "4.17.21", Resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
			wantKeys: []string{"lodash@4.17.15", "lodash@4.17.21"},
		},
		{
			name:     "scoped package",
			pkg:      packagelockjson.Package{Name: "@babel/core", Version: "7.24.0", Resolved: "https://registry.npmjs.org/@babel/core/-/core-7.23.9.tgz"},
			wantKeys: []string{"@babel/core@7.23.9", "@babel/core@7.24.0"},
		},
		{
			name:     "prerelease",
			pkg:      packagelockjson.Package{Name: "react", Version: "19.0.0", Resolved: "https://registry.npmjs.org/react/-/react-19.0.0-rc.1.tgz"},
			wantKeys: []string{"react@19.0.0", "react@19.0.0-rc.1"},
		},
		{
			name:     "git pin with a tarball resolved is left alone",
			pkg:      packagelockjson.Package{Name: "bar", Version: "1.0.0", Resolved: "git+https://github.com/foo/bar.git#abc123"},
			wantKeys: nil,
		},
		{
			name:     "local path is left alone",
			pkg:      packagelockjson.Package{Name: "local", Version: "file:../local", Resolved: ""},
			wantKeys: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseNpmLockPackages(map[string]packagelockjson.Package{"node_modules/x": tt.pkg}, nil)
			if tt.wantKeys == nil {
				if len(got) != 1 {
					t.Fatalf("parseNpmLockPackages() returned %d entries, want 1: %v", len(got), maps.Keys(got))
				}
				return
			}
			gotKeys := slices.Sorted(maps.Keys(got))
			if diff := cmp.Diff(tt.wantKeys, gotKeys); diff != "" {
				t.Errorf("parseNpmLockPackages() keys diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestParseNpmLockDependencies_VersionFromResolved(t *testing.T) {
	tests := []struct {
		name     string
		dep      packagelockjson.Dependency
		wantKeys []string
	}{
		{
			name:     "consistent lockfile is unchanged",
			dep:      packagelockjson.Dependency{Version: "4.17.15", Resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
			wantKeys: []string{"lodash@4.17.15"},
		},
		{
			name:     "claimed version differs from the tarball",
			dep:      packagelockjson.Dependency{Version: "4.17.21", Resolved: "https://registry.npmjs.org/lodash/-/lodash-4.17.15.tgz"},
			wantKeys: []string{"lodash@4.17.15", "lodash@4.17.21"},
		},
		{
			name:     "alias is resolved once",
			dep:      packagelockjson.Dependency{Version: "npm:string-width@4.2.0", Resolved: "https://registry.npmjs.org/string-width/-/string-width-4.2.0.tgz"},
			wantKeys: []string{"string-width@npm:string-width@4.2.0"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := parseNpmLockDependencies(map[string]packagelockjson.Dependency{"lodash": tt.dep}, nil, "dependencies")
			gotKeys := slices.Sorted(maps.Keys(got))
			if diff := cmp.Diff(tt.wantKeys, gotKeys); diff != "" {
				t.Errorf("parseNpmLockDependencies() keys diff (-want +got):\n%s", diff)
			}
		})
	}
}
