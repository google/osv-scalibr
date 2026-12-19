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

package spdx_test

import (
	"os"
	"testing"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/sbom/spdx"
	spdxmeta "github.com/google/osv-scalibr/extractor/filesystem/sbom/spdx/metadata"
	scalibrfs "github.com/google/osv-scalibr/fs"
)

func TestExtractGoModulePathCase(t *testing.T) {
	const path = "testdata/go_module_path_case.spdx.json"
	r, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := r.Close(); err != nil {
			t.Errorf("Close(): %v", err)
		}
	}()

	input := &filesystem.ScanInput{FS: scalibrfs.DirFS("."), Path: path, Reader: r}
	got, err := spdx.Extractor{}.Extract(t.Context(), input)
	if err != nil {
		t.Fatalf("Extract(%s): %v", path, err)
	}
	pkgByID := make(map[string]*extractor.Package)
	for _, p := range got.Packages {
		pkgByID[p.Metadata.(*spdxmeta.Metadata).SPDXID] = p
	}

	tests := []struct {
		spdxID      string
		wantName    string
		wantVersion string
	}{
		// The SPDX package name is the PURL path with the original case.
		{spdxID: "casaos", wantName: "github.com/IceWhaleTech/CasaOS-UserService", wantVersion: "v0.4.7"},
		{spdxID: "major-version", wantName: "github.com/Masterminds/semver/v3", wantVersion: "v3.2.1"},
		{spdxID: "incompatible", wantName: "github.com/Azure/go-autorest", wantVersion: "v14.2.0+incompatible"},
		{spdxID: "no-version", wantName: "github.com/BurntSushi/toml", wantVersion: "v1.3.2"},
		// Unchanged: the name is taken from the PURL as before.
		{spdxID: "lowercase", wantName: "uuid", wantVersion: "v1.6.0"},
		{spdxID: "other-name", wantName: "module", wantVersion: "v1.0.0"},
		{spdxID: "short-name", wantName: "casaos-common", wantVersion: "v0.4.8"},
		{spdxID: "uppercase-host", wantName: "bar", wantVersion: "v1.0.0"},
		{spdxID: "kelvin-sign", wantName: "bar", wantVersion: "v1.0.0"},
		{spdxID: "long-s", wantName: "\u017foo", wantVersion: "v1.0.0"},
		{spdxID: "not-go", wantName: "package", wantVersion: "1.0.0"},
		{spdxID: "no-purl", wantName: "github.com/Foo/NoPurl", wantVersion: "v1.0.0"},
	}
	if len(got.Packages) != len(tests) {
		t.Errorf("Extract(%s) returned %d packages, want %d", path, len(got.Packages), len(tests))
	}
	for _, tt := range tests {
		t.Run(tt.spdxID, func(t *testing.T) {
			p, ok := pkgByID[tt.spdxID]
			if !ok {
				t.Fatalf("package %q not found", tt.spdxID)
			}
			if p.Name != tt.wantName || p.Version != tt.wantVersion {
				t.Errorf("package %q = %q %q, want %q %q", tt.spdxID, p.Name, p.Version, tt.wantName, tt.wantVersion)
			}
		})
	}
}
