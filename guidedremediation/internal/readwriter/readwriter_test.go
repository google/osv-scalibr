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

package readwriter_test

import (
	"testing"

	"deps.dev/util/resolve"
	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/guidedremediation/internal/readwriter"
)

func TestForManifest(t *testing.T) {
	mavenClient, err := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), "")
	if err != nil {
		t.Fatalf("failed creating maven client: %v", err)
	}

	for _, tt := range []struct {
		name        string
		path        string
		mavenClient *datasource.MavenRegistryAPIClient
		wantSystem  resolve.System
		wantErr     bool
	}{
		{
			name:        "pom_xml_with_client",
			path:        "dir/pom.xml",
			mavenClient: mavenClient,
			wantSystem:  resolve.Maven,
		},
		{
			name:    "pom_xml_nil_client",
			path:    "pom.xml",
			wantErr: true,
		},
		{
			name:       "package_json",
			path:       "dir/package.json",
			wantSystem: resolve.NPM,
		},
		{
			name:       "requirements_in",
			path:       "requirements.in",
			wantSystem: resolve.PyPI,
		},
		{
			name:       "requirements_txt",
			path:       "requirements.txt",
			wantSystem: resolve.PyPI,
		},
		{
			name:       "pyproject_toml",
			path:       "pyproject.toml",
			wantSystem: resolve.PyPI,
		},
		{
			name:       "pipfile",
			path:       "Pipfile",
			wantSystem: resolve.PyPI,
		},
		{
			name:       "uppercase_package_json",
			path:       "PACKAGE.JSON",
			wantSystem: resolve.NPM,
		},
		{
			name:    "unsupported_manifest",
			path:    "go.mod",
			wantErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rw, err := readwriter.ForManifest(tt.path, tt.mavenClient, "")
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ForManifest(%q) = %v, nil; want error", tt.path, rw)
				}
				return
			}
			if err != nil {
				t.Fatalf("ForManifest(%q) unexpected error: %v", tt.path, err)
			}
			if rw == nil {
				t.Fatalf("ForManifest(%q) returned nil ReadWriter", tt.path)
			}
			if got := rw.System(); got != tt.wantSystem {
				t.Errorf("ForManifest(%q).System() = %v, want %v", tt.path, got, tt.wantSystem)
			}
		})
	}
}

func TestForLockfile(t *testing.T) {
	for _, tt := range []struct {
		name       string
		path       string
		wantSystem resolve.System
		wantErr    bool
	}{
		{
			name:       "package_lock_json",
			path:       "dir/package-lock.json",
			wantSystem: resolve.NPM,
		},
		{
			name:       "requirements_txt",
			path:       "requirements.txt",
			wantSystem: resolve.PyPI,
		},
		{
			name:    "unsupported_lockfile",
			path:    "yarn.lock",
			wantErr: true,
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rw, err := readwriter.ForLockfile(tt.path, nil)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("ForLockfile(%q) = %v, nil; want error", tt.path, rw)
				}
				return
			}
			if err != nil {
				t.Fatalf("ForLockfile(%q) unexpected error: %v", tt.path, err)
			}
			if rw == nil {
				t.Fatalf("ForLockfile(%q) returned nil ReadWriter", tt.path)
			}
			if got := rw.System(); got != tt.wantSystem {
				t.Errorf("ForLockfile(%q).System() = %v, want %v", tt.path, got, tt.wantSystem)
			}
		})
	}
}
