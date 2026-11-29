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
	"bytes"
	"errors"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"archive/tar"

	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/tarball"
)

const (
	// jinjaMetadata is the package metadata used by the hard link regression
	// cases. google/osv-scalibr#2592: this file is omitted from image inventory
	// when the layer stores it as a tar hard link (typeflag '1').
	jinjaMetadata     = "Metadata-Version: 2.1\nName: jinja2\nVersion: 2.4.1\n\n"
	jinjaMetadataPath = "usr/lib/python3.11/site-packages/jinja2-2.4.1.dist-info/METADATA"
	metadataStorePath = "store/md"
)

func TestHardLinkTarget(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr bool
	}{
		{name: "root relative", in: "store/md", want: "/store/md"},
		{name: "absolute", in: "/store/md", want: "/store/md"},
		{name: "dot slash", in: "./store/md", want: "/store/md"},
		{name: "parent segments stay inside root", in: "../store/md", want: "/store/md"},
		{name: "empty", in: "", wantErr: true},
		{name: "dot", in: ".", wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := hardLinkTarget(tc.in)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("hardLinkTarget(%q) error = nil, want error", tc.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("hardLinkTarget(%q) error = %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("hardLinkTarget(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestHardLinkedMetadataFromImageTar(t *testing.T) {
	const replaced = "Metadata-Version: 2.1\nName: jinja2\nVersion: 9.9.9\n\n"
	const oldMetadata = "Metadata-Version: 2.1\nName: jinja2\nVersion: 0.0.1\n\n"

	tests := []struct {
		name   string
		layers [][]*tarEntry
		final  layerWant
		chains []layerWant
	}{
		{
			name: "same layer root-relative target",
			layers: [][]*tarEntry{{
				regFile(metadataStorePath, jinjaMetadata),
				hardLinkEntry(jinjaMetadataPath, metadataStorePath),
			}},
			final: layerWant{
				files: map[string]string{
					metadataStorePath: jinjaMetadata,
					jinjaMetadataPath: jinjaMetadata,
				},
			},
		},
		{
			name: "same layer absolute target",
			layers: [][]*tarEntry{{
				regFile(metadataStorePath, jinjaMetadata),
				hardLinkEntry(jinjaMetadataPath, "/"+metadataStorePath),
			}},
			final: layerWant{
				files: map[string]string{
					jinjaMetadataPath: jinjaMetadata,
				},
			},
		},
		{
			name: "same layer dot-slash target",
			layers: [][]*tarEntry{{
				regFile(metadataStorePath, jinjaMetadata),
				hardLinkEntry(jinjaMetadataPath, "./"+metadataStorePath),
			}},
			final: layerWant{
				files: map[string]string{
					jinjaMetadataPath: jinjaMetadata,
				},
			},
		},
		{
			// Control: METADATA is a regular file and the extra name is the link.
			// The package path must stay a regular file and be present once.
			name: "regular metadata with hard link alias",
			layers: [][]*tarEntry{{
				regFile(jinjaMetadataPath, jinjaMetadata),
				hardLinkEntry(metadataStorePath, jinjaMetadataPath),
			}},
			final: layerWant{
				files: map[string]string{
					jinjaMetadataPath: jinjaMetadata,
					metadataStorePath: jinjaMetadata,
				},
			},
		},
		{
			name: "target in a lower layer",
			layers: [][]*tarEntry{
				{regFile(metadataStorePath, jinjaMetadata)},
				{regFile("etc/os-release", "ID=alpine\n")},
				{hardLinkEntry(jinjaMetadataPath, metadataStorePath)},
			},
			final: layerWant{
				files: map[string]string{
					metadataStorePath: jinjaMetadata,
					jinjaMetadataPath: jinjaMetadata,
					"etc/os-release":  "ID=alpine\n",
				},
			},
		},
		{
			// A newer layer may replace the target. The link keeps the bytes
			// from the layer where it was created.
			name: "later layer replaces target",
			layers: [][]*tarEntry{
				{regFile(metadataStorePath, jinjaMetadata)},
				{hardLinkEntry(jinjaMetadataPath, metadataStorePath)},
				{regFile(metadataStorePath, replaced)},
			},
			final: layerWant{
				files: map[string]string{
					metadataStorePath: replaced,
					jinjaMetadataPath: jinjaMetadata,
				},
			},
			chains: []layerWant{
				{files: map[string]string{metadataStorePath: jinjaMetadata}, absent: []string{jinjaMetadataPath}},
				{files: map[string]string{metadataStorePath: jinjaMetadata, jinjaMetadataPath: jinjaMetadata}},
				{files: map[string]string{metadataStorePath: replaced, jinjaMetadataPath: jinjaMetadata}},
			},
		},
		{
			// Whiteout of the target in a newer layer removes that path only.
			name: "later whiteout of target keeps link",
			layers: [][]*tarEntry{
				{regFile(metadataStorePath, jinjaMetadata)},
				{hardLinkEntry(jinjaMetadataPath, metadataStorePath)},
				{whiteoutFile(metadataStorePath)},
			},
			final: layerWant{
				files:  map[string]string{jinjaMetadataPath: jinjaMetadata},
				absent: []string{metadataStorePath},
			},
			chains: []layerWant{
				{files: map[string]string{metadataStorePath: jinjaMetadata}, absent: []string{jinjaMetadataPath}},
				{files: map[string]string{metadataStorePath: jinjaMetadata, jinjaMetadataPath: jinjaMetadata}},
				{files: map[string]string{jinjaMetadataPath: jinjaMetadata}, absent: []string{metadataStorePath}},
			},
		},
		{
			// Whiteout of the target before the link must not resurrect the file.
			// A lower-layer file at the link path stays visible.
			name: "earlier whiteout of target keeps previous link path",
			layers: [][]*tarEntry{
				{
					regFile(metadataStorePath, jinjaMetadata),
					regFile(jinjaMetadataPath, oldMetadata),
				},
				{whiteoutFile(metadataStorePath)},
				{hardLinkEntry(jinjaMetadataPath, metadataStorePath)},
			},
			final: layerWant{
				files:  map[string]string{jinjaMetadataPath: oldMetadata},
				absent: []string{metadataStorePath},
			},
		},
		{
			name: "same layer whiteout of target before link",
			layers: [][]*tarEntry{
				{
					regFile(metadataStorePath, jinjaMetadata),
					regFile(jinjaMetadataPath, oldMetadata),
				},
				{
					whiteoutFile(metadataStorePath),
					hardLinkEntry(jinjaMetadataPath, metadataStorePath),
				},
			},
			final: layerWant{
				files:  map[string]string{jinjaMetadataPath: oldMetadata},
				absent: []string{metadataStorePath},
			},
		},
		{
			name: "later whiteout of link path",
			layers: [][]*tarEntry{
				{regFile(metadataStorePath, jinjaMetadata)},
				{hardLinkEntry(jinjaMetadataPath, metadataStorePath)},
				{whiteoutFile(jinjaMetadataPath)},
			},
			final: layerWant{
				files:  map[string]string{metadataStorePath: jinjaMetadata},
				absent: []string{jinjaMetadataPath},
			},
		},
		{
			name: "later layer replaces link path",
			layers: [][]*tarEntry{
				{regFile(metadataStorePath, jinjaMetadata)},
				{hardLinkEntry(jinjaMetadataPath, metadataStorePath)},
				{regFile(jinjaMetadataPath, replaced)},
			},
			final: layerWant{
				files: map[string]string{
					metadataStorePath: jinjaMetadata,
					jinjaMetadataPath: replaced,
				},
			},
			chains: []layerWant{
				{files: map[string]string{metadataStorePath: jinjaMetadata}, absent: []string{jinjaMetadataPath}},
				{files: map[string]string{metadataStorePath: jinjaMetadata, jinjaMetadataPath: jinjaMetadata}},
				{files: map[string]string{metadataStorePath: jinjaMetadata, jinjaMetadataPath: replaced}},
			},
		},
		{
			// The target entry appears after the link in the same tar, so the
			// link cannot see it. The regular file itself is still readable.
			name: "target later in the same layer is not visible to the link",
			layers: [][]*tarEntry{{
				hardLinkEntry(jinjaMetadataPath, metadataStorePath),
				regFile(metadataStorePath, jinjaMetadata),
			}},
			final: layerWant{
				files:  map[string]string{metadataStorePath: jinjaMetadata},
				absent: []string{jinjaMetadataPath},
			},
		},
		{
			name: "chain of hard links to a lower-layer file",
			layers: [][]*tarEntry{
				{regFile(metadataStorePath, jinjaMetadata)},
				{hardLinkEntry("store/alias", metadataStorePath)},
				{hardLinkEntry(jinjaMetadataPath, "store/alias")},
			},
			final: layerWant{
				files: map[string]string{
					metadataStorePath: jinjaMetadata,
					"store/alias":     jinjaMetadata,
					jinjaMetadataPath: jinjaMetadata,
				},
			},
		},
		{
			name: "chain of hard links in one layer",
			layers: [][]*tarEntry{{
				regFile(metadataStorePath, jinjaMetadata),
				hardLinkEntry("store/alias", metadataStorePath),
				hardLinkEntry(jinjaMetadataPath, "store/alias"),
			}},
			final: layerWant{
				files: map[string]string{
					metadataStorePath: jinjaMetadata,
					"store/alias":     jinjaMetadata,
					jinjaMetadataPath: jinjaMetadata,
				},
			},
		},
		{
			name: "empty link target does not fail the image",
			layers: [][]*tarEntry{{
				regFile(metadataStorePath, jinjaMetadata),
				hardLinkEntry(jinjaMetadataPath, ""),
			}},
			final: layerWant{
				files:  map[string]string{metadataStorePath: jinjaMetadata},
				absent: []string{jinjaMetadataPath},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			img := loadImageTar(t, tc.layers...)
			assertLayerWant(t, img.FS(), tc.final)

			if tc.chains == nil {
				return
			}
			chainLayers, err := img.ChainLayers()
			if err != nil {
				t.Fatalf("ChainLayers() error = %v", err)
			}
			if len(chainLayers) != len(tc.chains) {
				t.Fatalf("ChainLayers() returned %d layers, want %d", len(chainLayers), len(tc.chains))
			}
			for i, want := range tc.chains {
				assertLayerWant(t, chainLayers[i].FS(), want)
			}
		})
	}
}

// TestHardLinkReadersAreIndependent checks that reading the link path does not
// move the cursor of the target. Both names must return the full metadata.
func TestHardLinkReadersAreIndependent(t *testing.T) {
	img := loadImageTar(t, []*tarEntry{
		regFile(metadataStorePath, jinjaMetadata),
		hardLinkEntry(jinjaMetadataPath, metadataStorePath),
	})
	fsys := img.FS()

	target, err := fsys.Open(metadataStorePath)
	if err != nil {
		t.Fatalf("Open(%s) error = %v", metadataStorePath, err)
	}
	defer target.Close()
	link, err := fsys.Open(jinjaMetadataPath)
	if err != nil {
		t.Fatalf("Open(%s) error = %v", jinjaMetadataPath, err)
	}
	defer link.Close()

	if _, err := target.Read(make([]byte, 1)); err != nil {
		t.Fatalf("Read(target) error = %v", err)
	}
	got, err := io.ReadAll(link)
	if err != nil {
		t.Fatalf("ReadAll(link) error = %v", err)
	}
	if string(got) != jinjaMetadata {
		t.Fatalf("link content = %q, want %q", got, jinjaMetadata)
	}

	rest, err := io.ReadAll(target)
	if err != nil {
		t.Fatalf("ReadAll(target) error = %v", err)
	}
	if string(rest) != jinjaMetadata[1:] {
		t.Fatalf("target remainder = %q, want %q", rest, jinjaMetadata[1:])
	}
}

type layerWant struct {
	files  map[string]string
	absent []string
}

func regFile(name, data string) *tarEntry {
	return &tarEntry{
		Header: &tar.Header{
			Name:     name,
			Mode:     0o644,
			Size:     int64(len(data)),
			Typeflag: tar.TypeReg,
		},
		Data: strings.NewReader(data),
	}
}

func hardLinkEntry(name, linkname string) *tarEntry {
	return &tarEntry{
		Header: &tar.Header{
			Name:     name,
			Mode:     0o644,
			Typeflag: tar.TypeLink,
			Linkname: linkname,
		},
	}
}

func whiteoutFile(name string) *tarEntry {
	return regFile(path.Join(path.Dir(name), ".wh."+path.Base(name)), "")
}

func loadImageTar(t *testing.T, layerEntries ...[]*tarEntry) *Image {
	t.Helper()

	layers := make([]v1.Layer, 0, len(layerEntries))
	for _, entries := range layerEntries {
		layers = append(layers, layerFromTarEntries(t, entries))
	}
	v1Image, err := mutate.AppendLayers(empty.Image, layers...)
	if err != nil {
		t.Fatalf("AppendLayers() error = %v", err)
	}
	tarPath := filepath.Join(t.TempDir(), "image.tar")
	if err := tarball.WriteToFile(tarPath, nil, v1Image); err != nil {
		t.Fatalf("WriteToFile() error = %v", err)
	}
	img, err := FromTarball(tarPath, DefaultConfig())
	if err != nil {
		t.Fatalf("FromTarball() error = %v", err)
	}
	t.Cleanup(func() {
		if err := img.CleanUp(); err != nil {
			t.Errorf("CleanUp() error = %v", err)
		}
	})
	return img
}

func layerFromTarEntries(t *testing.T, entries []*tarEntry) v1.Layer {
	t.Helper()

	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, entry := range entries {
		if err := w.WriteHeader(entry.Header); err != nil {
			t.Fatalf("WriteHeader(%s) error = %v", entry.Header.Name, err)
		}
		if entry.Data != nil {
			if _, err := io.Copy(w, entry.Data); err != nil {
				t.Fatalf("Write(%s) error = %v", entry.Header.Name, err)
			}
		}
	}
	if err := w.Close(); err != nil {
		t.Fatalf("Close() error = %v", err)
	}
	layer, err := tarball.LayerFromOpener(func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(buf.Bytes())), nil
	})
	if err != nil {
		t.Fatalf("LayerFromOpener() error = %v", err)
	}
	return layer
}

func assertLayerWant(t *testing.T, fsys fs.FS, want layerWant) {
	t.Helper()
	for name, content := range want.files {
		assertRegularFile(t, fsys, name, content)
	}
	for _, name := range want.absent {
		assertAbsent(t, fsys, name)
	}
}

// assertRegularFile checks the path the way package extraction sees it.
// fs.WalkDir uses the directory entry type, and extractors skip non-regular
// files. Opening the path is not enough: Open follows symlinks, so a hard
// link stored as a symlink would still return the target bytes.
func assertRegularFile(t *testing.T, fsys fs.FS, name, want string) {
	t.Helper()

	var (
		found bool
		mode  fs.FileMode
		hits  int
	)
	err := fs.WalkDir(fsys, "/", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !hardLinkSameVirtualPath(p, name) {
			return nil
		}
		hits++
		found = true
		mode = d.Type()
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir() error = %v", err)
	}
	if !found {
		t.Fatalf("WalkDir() did not visit %s", name)
	}
	if hits != 1 {
		t.Fatalf("WalkDir() visited %s %d times, want 1", name, hits)
	}
	if !mode.IsRegular() {
		t.Fatalf("WalkDir() type of %s = %v, want regular file", name, mode)
	}

	f, err := fsys.Open(name)
	if err != nil {
		t.Fatalf("Open(%s) error = %v", name, err)
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		t.Fatalf("Stat(%s) error = %v", name, err)
	}
	if info.Name() != path.Base(name) {
		t.Fatalf("Open(%s) name = %s, want %s", name, info.Name(), path.Base(name))
	}
	if !info.Mode().IsRegular() {
		t.Fatalf("Open(%s) mode = %v, want regular file", name, info.Mode())
	}
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("ReadAll(%s) error = %v", name, err)
	}
	if string(got) != want {
		t.Fatalf("Open(%s) content = %q, want %q", name, got, want)
	}
}

func assertAbsent(t *testing.T, fsys fs.FS, name string) {
	t.Helper()

	_, err := fs.Stat(fsys, name)
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("Stat(%s) error = %v, want ErrNotExist", name, err)
	}

	err = fs.WalkDir(fsys, "/", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if hardLinkSameVirtualPath(p, name) {
			t.Errorf("WalkDir() visited %s (%v), want it absent", name, d.Type())
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir() error = %v", err)
	}
}

func hardLinkSameVirtualPath(a, b string) bool {
	return path.Clean("/"+strings.TrimPrefix(a, "/")) == path.Clean("/"+strings.TrimPrefix(b, "/"))
}
