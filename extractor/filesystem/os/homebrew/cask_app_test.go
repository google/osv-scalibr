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

package homebrew_test

import (
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/os/homebrew"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func TestPathOnlyRequired(t *testing.T) {
	if slices.Contains([]string{"windows"}, runtime.GOOS) {
		t.Skipf("Skipping test for unsupported OS %q", runtime.GOOS)
	}
	tests := []struct {
		name string
		path string
		want bool
	}{
		{
			name: "app directory or symlink",
			path: "opt/homebrew/Caskroom/foo/1.0/foo.app",
			want: true,
		},
		{
			name: "renamed app",
			path: "opt/homebrew/Caskroom/foo/1.0/Example Browser.app",
			want: true,
		},
		{
			name: "app nested under version dir",
			path: "opt/homebrew/Caskroom/foo/1.0/payload/Nested.app",
			want: true,
		},
		{
			name: "helper inside bundle",
			path: "opt/homebrew/Caskroom/foo/1.0/foo.app/Contents/Helper.app",
			want: false,
		},
		{
			name: "wrapper marker",
			path: "opt/homebrew/Caskroom/foo/1.0/foo.wrapper.sh",
			want: false,
		},
		{
			name: "properties marker",
			path: "opt/homebrew/Caskroom/foo/1.0/platform-tools/source.properties",
			want: false,
		},
		{
			name: "unrelated suffix",
			path: "opt/homebrew/Caskroom/foo/1.0/foo.application",
			want: false,
		},
		{
			name: "caskroom is only a substring",
			path: "opt/notcaskroom/foo/1.0/foo.app",
			want: false,
		},
		{
			name: "app outside caskroom",
			path: "Applications/foo.app",
			want: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := homebrew.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("homebrew.New: %v", err)
			}
			p, ok := e.(filesystem.PathOnlyExtractor)
			if !ok {
				t.Fatal("homebrew extractor does not implement filesystem.PathOnlyExtractor")
			}
			got := p.PathOnlyRequired(simplefileapi.New(tt.path, nil))
			if got != tt.want {
				t.Fatalf("PathOnlyRequired(%s) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestWalkCaskAppFixtures(t *testing.T) {
	if slices.Contains([]string{"windows"}, runtime.GOOS) {
		t.Skipf("Skipping test for unsupported OS %q", runtime.GOOS)
	}
	root := t.TempDir()
	writeAppBundle(t, filepath.Join(root, "Caskroom", "foo", "1.0", "foo.app"))
	writeFile(t, filepath.Join(root, "Caskroom", "foo", "1.0", "foo.app", "Contents", "source.properties"), "pkg=inside")
	writeAppBundle(t, filepath.Join(root, "Caskroom", "foo", "1.0", "foo.app", "Contents", "Helper.app"))
	writeFile(t, filepath.Join(root, "Caskroom", "foo", "1.0", "foo.app", "Contents", "Extra.app"), "not a bundle")

	writeAppBundle(t, filepath.Join(root, "Applications", "foo.app"))
	writeFile(t, filepath.Join(root, "Applications", "foo.app", "Contents", "source.properties"), "decoy")
	mustSymlink(t, "../../../Applications/foo.app", filepath.Join(root, "Caskroom", "bar", "1.0", "bar.app"))
	mustSymlink(t, "/no/such/homebrew-cask-target.app", filepath.Join(root, "Caskroom", "dangling", "9.0", "dangling.app"))

	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "Caskroom", "escaped", "1.0", "escaped.wrapper.sh"), "x")
	mustSymlink(t, outside, filepath.Join(root, "Caskroom", "evil", "1.0", "evil.app"))

	writeFile(t, filepath.Join(root, "Caskroom", "reg", "1.0", "reg.app"), "x")
	writeFile(t, filepath.Join(root, "Caskroom", "renamed", "3.0", "Example Browser.app"), "x")
	writeAppBundle(t, filepath.Join(root, "Caskroom", "browser", "3.1", "Example Browser.app"))
	writeAppBundle(t, filepath.Join(root, "Caskroom", "nested", "4.0", "payload", "Z.app"))
	writeAppBundle(t, filepath.Join(root, "Caskroom", "nested", "4.0", "payload", "A.app"))
	writeFile(t, filepath.Join(root, "Caskroom", "wrap", "1.1.1", "testapp.wrapper.sh"), "x")
	writeFile(t, filepath.Join(root, "Caskroom", "props", "35.0.2", "platform-tools", "source.properties"), "x")
	writeAppBundle(t, filepath.Join(root, "Caskroom", "combo", "5.0", "combo.app"))
	writeFile(t, filepath.Join(root, "Caskroom", "combo", "5.0", "combo.wrapper.sh"), "x")
	writeAppBundle(t, filepath.Join(root, "Caskroom", "siblings", "6.0", "Z.app"))
	writeAppBundle(t, filepath.Join(root, "Caskroom", "siblings", "6.0", "A.app"))
	writeFile(t, filepath.Join(root, "Caskroom", "badext", "1.0", "foo.application"), "x")
	writeFile(t, filepath.Join(root, "Caskroom", "badext", "1.0", "foo.app.bak"), "x")
	writeAppBundle(t, filepath.Join(root, "other", "foo", "1.0", "foo.app"))
	writeFile(t, filepath.Join(root, "notcaskroom", "foo", "1.0", "foo.app"), "x")

	want := brewPkgs(root,
		brew("foo", "1.0", "Caskroom/foo/1.0/foo.app"),
		brew("bar", "1.0", "Caskroom/bar/1.0/bar.app"),
		brew("dangling", "9.0", "Caskroom/dangling/9.0/dangling.app"),
		brew("reg", "1.0", "Caskroom/reg/1.0/reg.app"),
		brew("renamed", "3.0", "Caskroom/renamed/3.0/Example Browser.app"),
		brew("browser", "3.1", "Caskroom/browser/3.1/Example Browser.app"),
		brew("nested", "4.0", "Caskroom/nested/4.0/payload/A.app"),
		brew("wrap", "1.1.1", "Caskroom/wrap/1.1.1/testapp.wrapper.sh"),
		brew("props", "35.0.2", "Caskroom/props/35.0.2/platform-tools/source.properties"),
		brew("combo", "5.0", "Caskroom/combo/5.0/combo.app"),
		brew("siblings", "6.0", "Caskroom/siblings/6.0/A.app"),
		brew("evil", "1.0", "Caskroom/evil/1.0/evil.app"),
	)
	wantFollowed := brewPkgs(root,
		brew("foo", "1.0", "Caskroom/foo/1.0/foo.app"),
		brew("bar", "1.0", "Caskroom/bar/1.0/bar.app"),
		brew("reg", "1.0", "Caskroom/reg/1.0/reg.app"),
		brew("renamed", "3.0", "Caskroom/renamed/3.0/Example Browser.app"),
		brew("browser", "3.1", "Caskroom/browser/3.1/Example Browser.app"),
		brew("nested", "4.0", "Caskroom/nested/4.0/payload/A.app"),
		brew("wrap", "1.1.1", "Caskroom/wrap/1.1.1/testapp.wrapper.sh"),
		brew("props", "35.0.2", "Caskroom/props/35.0.2/platform-tools/source.properties"),
		brew("combo", "5.0", "Caskroom/combo/5.0/combo.app"),
		brew("siblings", "6.0", "Caskroom/siblings/6.0/A.app"),
		brew("evil", "1.0", "Caskroom/evil/1.0/evil.app"),
	)

	t.Run("symlinks disabled", func(t *testing.T) {
		got := runBrewScan(t, root, false, true)
		if diff := cmp.Diff(want, got, cmpopts.SortSlices(pkgPathLess)); diff != "" {
			t.Errorf("inventory mismatch (-want +got):\n%s", diff)
		}
	})
	t.Run("symlinks enabled", func(t *testing.T) {
		got := runBrewScan(t, root, true, false)
		if diff := cmp.Diff(wantFollowed, got, cmpopts.SortSlices(pkgPathLess)); diff != "" {
			t.Errorf("inventory mismatch (-want +got):\n%s", diff)
		}
	})
}

func runBrewScan(t *testing.T, root string, readSymlinks, wantSuccess bool) inventory.Inventory {
	t.Helper()
	ex, err := homebrew.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("homebrew.New: %v", err)
	}
	inv, status, err := filesystem.Run(t.Context(), &filesystem.Config{
		Extractors: []filesystem.Extractor{ex},
		ScanRoots: []*scalibrfs.ScanRoot{{
			FS:   scalibrfs.DirFS(root),
			Path: root,
		}},
		ReadSymlinks: readSymlinks,
		Stats:        &stats.NoopCollector{},
	})
	if err != nil {
		t.Fatalf("filesystem.Run(ReadSymlinks=%v): %v", readSymlinks, err)
	}
	if wantSuccess {
		for _, st := range status {
			if st.Status.Status != plugin.ScanStatusSucceeded {
				t.Fatalf("status %s = %+v, want success", st.Name, st.Status)
			}
		}
	}
	return inv
}

func brewPkgs(root string, pkgs ...*extractor.Package) inventory.Inventory {
	for _, pkg := range pkgs {
		pkg.ScanRoot = root
	}
	return inventory.Inventory{Packages: pkgs}
}

func brew(name, version, rel string) *extractor.Package {
	return &extractor.Package{
		Name:     name,
		Version:  version,
		PURLType: purl.TypeBrew,
		Location: extractor.LocationFromPath(path.Clean(rel)),
		Plugins:  []string{homebrew.Name},
	}
}

func pkgPathLess(a, b *extractor.Package) bool {
	if a.Name != b.Name {
		return a.Name < b.Name
	}
	if a.Version != b.Version {
		return a.Version < b.Version
	}
	return a.Location.PathOrEmpty() < b.Location.PathOrEmpty()
}

func writeAppBundle(t *testing.T, appPath string) {
	t.Helper()
	writeFile(t, filepath.Join(appPath, "Contents", "PkgInfo"), "APPL????")
}

func writeFile(t *testing.T, name, data string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", filepath.Dir(name), err)
	}
	if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
		t.Fatalf("WriteFile(%s): %v", name, err)
	}
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatalf("MkdirAll(%s): %v", filepath.Dir(link), err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatalf("Symlink(%s, %s): %v", target, link, err)
	}
}
