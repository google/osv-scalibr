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

package image

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
	"github.com/google/osv-scalibr/artifact/image/whiteout"
)

const (
	sitePackages = "usr/lib/python3.11/site-packages"
	jinjaMeta    = sitePackages + "/jinja2-2.4.1.dist-info/METADATA"
	flaskMeta    = sitePackages + "/flask-0.12.dist-info/METADATA"
	requestsMeta = sitePackages + "/requests-2.19.0.dist-info/METADATA"
	osRelease    = "etc/os-release"

	jinjaBody    = "Metadata-Version: 2.1\nName: jinja2\nVersion: 2.4.1\n\n"
	flaskBody    = "Metadata-Version: 2.1\nName: flask\nVersion: 0.12\n\n"
	requestsBody = "Metadata-Version: 2.1\nName: requests\nVersion: 2.19.0\n\n"
	osBody       = "ID=alpine\n"
)

// chainFSWant is the merged view of one chain layer after opaque whiteouts
// are applied.
type chainFSWant struct {
	// present maps a slash-separated path to the file contents that must be readable.
	present map[string]string
	// absent paths must not be visible. Leading slashes are optional.
	absent []string
}

func jinjaLayer() []*tarEntry {
	return []*tarEntry{
		testDirEntry(sitePackages),
		testFileEntry(jinjaMeta, jinjaBody),
		testFileEntry(osRelease, osBody),
	}
}

func flaskLayer() []*tarEntry {
	return []*tarEntry{
		testDirEntry(sitePackages),
		testFileEntry(flaskMeta, flaskBody),
	}
}

func requestsLayer() []*tarEntry {
	return []*tarEntry{
		testDirEntry(sitePackages),
		testFileEntry(requestsMeta, requestsBody),
	}
}

func concatEntries(groups ...[]*tarEntry) []*tarEntry {
	var out []*tarEntry
	for _, group := range groups {
		out = append(out, group...)
	}
	return out
}

func TestOpaqueWhiteoutHidesLowerLayerFiles(t *testing.T) {
	tests := []struct {
		name   string
		layers [][]*tarEntry
		config *Config
		want   []chainFSWant
	}{
		{
			// Marker before the re-added package, matching o01 in
			// google/osv-scalibr#2591.
			name: "opaque_marker_first_hides_lower_layer_package",
			layers: [][]*tarEntry{
				jinjaLayer(),
				concatEntries([]*tarEntry{testOpaqueEntry(sitePackages)}, flaskLayer()),
			},
			config: DefaultConfig(),
			want: []chainFSWant{
				{
					present: map[string]string{
						jinjaMeta: jinjaBody,
						osRelease: osBody,
					},
					absent: []string{flaskMeta},
				},
				{
					present: map[string]string{
						flaskMeta: flaskBody,
						osRelease: osBody,
					},
					absent: []string{
						jinjaMeta,
						sitePackages + "/" + whiteout.OpaqueWhiteout,
						sitePackages + "/.wh..opq",
					},
				},
			},
		},
		{
			// Marker after the re-added package, matching o02. Position in
			// the tar must not matter.
			name: "opaque_marker_last_hides_lower_layer_package",
			layers: [][]*tarEntry{
				jinjaLayer(),
				concatEntries(flaskLayer(), []*tarEntry{testOpaqueEntry(sitePackages)}),
			},
			config: DefaultConfig(),
			want: []chainFSWant{
				{
					present: map[string]string{
						jinjaMeta: jinjaBody,
						osRelease: osBody,
					},
					absent: []string{flaskMeta},
				},
				{
					present: map[string]string{
						flaskMeta: flaskBody,
						osRelease: osBody,
					},
					absent: []string{jinjaMeta},
				},
			},
		},
		{
			// Explicit file whiteouts already remove a single path. This
			// control must keep working next to the opaque-marker handling.
			name: "explicit_file_whiteout_still_removes_one_path",
			layers: [][]*tarEntry{
				{
					testFileEntry("dir/gone.txt", "gone"),
					testFileEntry("dir/stay.txt", "stay"),
				},
				{
					testWhiteoutEntry("dir/gone.txt"),
				},
			},
			config: DefaultConfig(),
			want: []chainFSWant{
				{
					present: map[string]string{
						"dir/gone.txt": "gone",
						"dir/stay.txt": "stay",
					},
				},
				{
					present: map[string]string{
						"dir/stay.txt": "stay",
					},
					absent: []string{
						"dir/gone.txt",
						"dir/.wh.gone.txt",
					},
				},
			},
		},
		{
			name: "opaque_marker_does_not_hide_sibling_directory",
			layers: [][]*tarEntry{
				{
					testFileEntry("a/hidden.txt", "hidden"),
					testFileEntry("b/kept.txt", "kept"),
				},
				{
					testOpaqueEntry("a"),
				},
			},
			config: DefaultConfig(),
			want: []chainFSWant{
				{
					present: map[string]string{
						"a/hidden.txt": "hidden",
						"b/kept.txt":   "kept",
					},
				},
				{
					present: map[string]string{
						"b/kept.txt": "kept",
					},
					absent: []string{"a/hidden.txt"},
				},
			},
		},
		{
			name: "nested_lower_layer_file_hidden_same_layer_file_kept",
			layers: [][]*tarEntry{
				{
					testFileEntry("app/sub/old.txt", "old"),
				},
				{
					testOpaqueEntry("app"),
					testFileEntry("app/sub/new.txt", "new"),
				},
			},
			config: DefaultConfig(),
			want: []chainFSWant{
				{
					present: map[string]string{"app/sub/old.txt": "old"},
					absent:  []string{"app/sub/new.txt"},
				},
				{
					present: map[string]string{"app/sub/new.txt": "new"},
					absent:  []string{"app/sub/old.txt"},
				},
			},
		},
		{
			// Two successive opaque directories, matching o06. Only the
			// package re-added in the top layer remains there.
			name: "successive_opaque_layers_keep_only_top_layer_package",
			layers: [][]*tarEntry{
				{
					testDirEntry(sitePackages),
					testFileEntry(jinjaMeta, jinjaBody),
				},
				concatEntries([]*tarEntry{testOpaqueEntry(sitePackages)}, flaskLayer()),
				concatEntries([]*tarEntry{testOpaqueEntry(sitePackages)}, requestsLayer()),
			},
			config: DefaultConfig(),
			want: []chainFSWant{
				{
					present: map[string]string{jinjaMeta: jinjaBody},
					absent:  []string{flaskMeta, requestsMeta},
				},
				{
					present: map[string]string{flaskMeta: flaskBody},
					absent:  []string{jinjaMeta, requestsMeta},
				},
				{
					present: map[string]string{requestsMeta: requestsBody},
					absent:  []string{jinjaMeta, flaskMeta},
				},
			},
		},
		{
			name: "file_added_above_opaque_layer_stays_visible",
			layers: [][]*tarEntry{
				{
					testFileEntry("app/old.txt", "old"),
				},
				{
					testOpaqueEntry("app"),
				},
				{
					testFileEntry("app/new.txt", "new"),
				},
			},
			config: DefaultConfig(),
			want: []chainFSWant{
				{
					present: map[string]string{"app/old.txt": "old"},
					absent:  []string{"app/new.txt"},
				},
				{
					absent: []string{"app/old.txt", "app/new.txt"},
				},
				{
					present: map[string]string{"app/new.txt": "new"},
					absent:  []string{"app/old.txt"},
				},
			},
		},
		{
			name: "opaque_marker_at_root_hides_lower_layer_files",
			layers: [][]*tarEntry{
				{
					testFileEntry("a.txt", "old-a"),
					testFileEntry("b.txt", "old-b"),
				},
				{
					testOpaqueEntry(""),
					testFileEntry("b.txt", "new-b"),
				},
			},
			config: DefaultConfig(),
			want: []chainFSWant{
				{
					present: map[string]string{
						"a.txt": "old-a",
						"b.txt": "old-b",
					},
				},
				{
					present: map[string]string{"b.txt": "new-b"},
					absent:  []string{"a.txt", whiteout.OpaqueWhiteout},
				},
			},
		},
		{
			// Some builders prefix entry names with "./".
			name: "opaque_marker_with_dot_slash_prefix",
			layers: [][]*tarEntry{
				{
					testFileEntry("pkg/removed.txt", "removed"),
				},
				{
					testFileEntry("./pkg/"+whiteout.OpaqueWhiteout, ""),
					testFileEntry("./pkg/kept.txt", "kept"),
				},
			},
			config: DefaultConfig(),
			want: []chainFSWant{
				{
					present: map[string]string{"pkg/removed.txt": "removed"},
				},
				{
					present: map[string]string{"pkg/kept.txt": "kept"},
					absent:  []string{"pkg/removed.txt"},
				},
			},
		},
		{
			// The marker name is what matters, even if the entry is larger
			// than the file-read limit and would otherwise be skipped.
			name: "oversized_opaque_marker_still_hides_directory",
			layers: [][]*tarEntry{
				{
					testFileEntry("secret.txt", "s"),
				},
				{
					testFileEntry(whiteout.OpaqueWhiteout, strings.Repeat("x", 32)),
					testFileEntry("kept.txt", "k"),
				},
			},
			config: &Config{
				MaxFileBytes:    4,
				MaxSymlinkDepth: DefaultMaxSymlinkDepth,
			},
			want: []chainFSWant{
				{
					present: map[string]string{"secret.txt": "s"},
				},
				{
					present: map[string]string{"kept.txt": "k"},
					absent:  []string{"secret.txt"},
				},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			img, err := FromV1Image(imageFromLayerEntries(t, tc.layers), tc.config)
			if err != nil {
				t.Fatalf("FromV1Image() returned error: %v", err)
			}
			t.Cleanup(func() {
				if err := img.CleanUp(); err != nil {
					t.Errorf("CleanUp() returned error: %v", err)
				}
			})

			chainLayers, err := img.ChainLayers()
			if err != nil {
				t.Fatalf("ChainLayers() returned error: %v", err)
			}
			if len(chainLayers) != len(tc.want) {
				t.Fatalf("ChainLayers() returned %d layers, want %d", len(chainLayers), len(tc.want))
			}
			for i, want := range tc.want {
				assertChainLayerFS(t, chainLayers[i].FS(), i, want)
			}
		})
	}
}

func assertChainLayerFS(t *testing.T, fsys fs.FS, layerIndex int, want chainFSWant) {
	t.Helper()

	for name, content := range want.present {
		got, err := fs.ReadFile(fsys, name)
		if err != nil {
			t.Errorf("layer %d: ReadFile(%s): %v", layerIndex, name, err)
			continue
		}
		if diff := cmp.Diff(content, string(got)); diff != "" {
			t.Errorf("layer %d: ReadFile(%s) content mismatch (-want +got):\n%s", layerIndex, name, diff)
		}
	}

	for _, name := range want.absent {
		_, err := fs.Stat(fsys, name)
		if err == nil {
			t.Errorf("layer %d: Stat(%s) succeeded, want path hidden", layerIndex, name)
			continue
		}
		if !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("layer %d: Stat(%s) = %v, want fs.ErrNotExist", layerIndex, name, err)
		}
	}

	err := fs.WalkDir(fsys, "/", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		base := path.Base(p)
		if base == whiteout.OpaqueWhiteout || strings.HasPrefix(base, whiteout.WhiteoutPrefix) {
			t.Errorf("layer %d: whiteout marker %s is visible in the merged filesystem", layerIndex, p)
		}
		for _, name := range want.absent {
			if sameVirtualPath(p, name) {
				t.Errorf("layer %d: WalkDir listed hidden path %s", layerIndex, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("layer %d: WalkDir: %v", layerIndex, err)
	}
}

func sameVirtualPath(a, b string) bool {
	return path.Clean("/"+strings.TrimPrefix(a, "/")) == path.Clean("/"+strings.TrimPrefix(b, "/"))
}

func imageFromLayerEntries(t *testing.T, layers [][]*tarEntry) v1.Image {
	t.Helper()

	img := empty.Image
	for i, entries := range layers {
		layer := tarLayerFromEntries(t, entries)
		var err error
		img, err = mutate.AppendLayers(img, layer)
		if err != nil {
			t.Fatalf("AppendLayers(layer %d): %v", i, err)
		}
	}
	return img
}

func tarLayerFromEntries(t *testing.T, entries []*tarEntry) v1.Layer {
	t.Helper()

	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, entry := range entries {
		if err := w.WriteHeader(entry.Header); err != nil {
			t.Fatalf("WriteHeader(%s): %v", entry.Header.Name, err)
		}
		if entry.Data != nil {
			if _, err := io.Copy(w, entry.Data); err != nil {
				t.Fatalf("Write(%s): %v", entry.Header.Name, err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close tar writer: %v", err)
	}

	payload := append([]byte(nil), buf.Bytes()...)
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(payload)), nil
	})
	if err != nil {
		t.Fatalf("LayerFromOpener: %v", err)
	}
	return layer
}

func testFileEntry(name, content string) *tarEntry {
	return &tarEntry{
		Header: &tar.Header{
			Name:     name,
			Mode:     0644,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		},
		Data: strings.NewReader(content),
	}
}

func testDirEntry(name string) *tarEntry {
	name = strings.TrimSuffix(name, "/") + "/"
	return &tarEntry{
		Header: &tar.Header{
			Name:     name,
			Mode:     0755,
			Typeflag: tar.TypeDir,
		},
	}
}

func testOpaqueEntry(dir string) *tarEntry {
	name := whiteout.OpaqueWhiteout
	if dir != "" {
		name = path.Join(dir, whiteout.OpaqueWhiteout)
	}
	return testFileEntry(name, "")
}

func testWhiteoutEntry(name string) *tarEntry {
	return testFileEntry(whiteout.ToWhiteout(name), "")
}
