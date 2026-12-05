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

package osrelease_test

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/extractor/filesystem/os/osrelease"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/testing/fakefs"
)

func TestGetOSRelease(t *testing.T) {
	tests := []struct {
		name          string
		path          string
		content       string
		mode          os.FileMode
		want          map[string]string
		wantErr       error
		skipOnWindows bool
	}{
		{
			name:    "location: etc/os-release",
			path:    "etc/os-release",
			content: `ID=ubuntu`,
			mode:    0666,
			want:    map[string]string{"ID": "ubuntu"},
		},
		{
			name:    "location: usr/lib/os-release",
			path:    "usr/lib/os-release",
			content: `ID=ubuntu`,
			mode:    0666,
			want:    map[string]string{"ID": "ubuntu"},
		},
		{
			name:    "not found",
			path:    "foo",
			content: `ID=ubuntu`,
			mode:    0666,
			wantErr: os.ErrNotExist,
		},
		{
			name:          "permission error",
			path:          "etc/os-release",
			content:       `ID=ubuntu`,
			mode:          0,
			wantErr:       os.ErrPermission,
			skipOnWindows: true,
		},
		{
			name: "ignore_comments",
			path: "etc/os-release",
			content: `#ID=foo
			ID=ubuntu`,
			mode: 0666,
			want: map[string]string{"ID": "ubuntu"},
		},
		{
			name: "ignore_random_stuff",
			path: "etc/os-release",
			content: `random stuff
			ID=ubuntu`,
			mode: 0666,
			want: map[string]string{"ID": "ubuntu"},
		},
		{
			name:    "resolve quotes",
			path:    "etc/os-release",
			content: `ID="ubuntu"`,
			mode:    0666,
			want:    map[string]string{"ID": "ubuntu"},
		},
		{
			name:    "don't resolve partial quotes",
			path:    "etc/os-release",
			content: `ID="ubuntu`,
			mode:    0666,
			want:    map[string]string{"ID": "\"ubuntu"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.skipOnWindows && runtime.GOOS == "windows" {
				t.Skip()
			}

			d := t.TempDir()
			_ = os.Mkdir(filepath.Join(d, "etc"), 0744)
			_ = os.MkdirAll(filepath.Join(d, "usr/lib"), 0744)
			p := filepath.Join(d, tt.path)
			err := os.WriteFile(p, []byte(tt.content), tt.mode)
			if err != nil {
				t.Fatalf("WriteFile(%s): %v", tt.path, err)
			}

			got, err := osrelease.GetOSRelease(fakefs.DirFS(t, d))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("FileRequired(%s) error: got %v, want %v", tt.path, err, tt.wantErr)
			}
			if diff := cmp.Diff(got, tt.want); diff != "" {
				t.Fatalf("FileRequired(%s): got %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestNotAnOS(t *testing.T) {
	d := t.TempDir()
	got, err := osrelease.GetOSRelease(fakefs.DirFS(t, d))
	if !errors.Is(err, osrelease.ErrNotADistro) {
		t.Fatalf("Got unexpected error on empty FS: %v", err)
	}
	if got != nil {
		t.Fatalf("Got OS data on empty FS: %+v", got)
	}
}

// wrappingFS wraps errors with fmt.Errorf, like the container image layer FS does.
type wrappingFS struct {
	scalibrfs.FS
}

func (w wrappingFS) Open(name string) (fs.File, error) {
	f, err := w.FS.Open(name)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", name, err)
	}
	return f, nil
}

func (w wrappingFS) Stat(name string) (fs.FileInfo, error) {
	fi, err := w.FS.Stat(name)
	if err != nil {
		return nil, fmt.Errorf("failed to stat %s: %w", name, err)
	}
	return fi, nil
}

func TestGetOSRelease_WrappedNotExistErrors(t *testing.T) {
	tests := []struct {
		name    string
		files   map[string]string
		want    map[string]string
		wantErr error
	}{
		{
			name:  "falls_back_to_usr_lib_os-release",
			files: map[string]string{"etc/hostname": "host", "usr/lib/os-release": "ID=debian"},
			want:  map[string]string{"ID": "debian"},
		},
		{
			name:  "prefers_etc_os-release",
			files: map[string]string{"etc/os-release": "ID=alpine", "usr/lib/os-release": "ID=debian"},
			want:  map[string]string{"ID": "alpine"},
		},
		{
			name:    "no_os-release",
			files:   map[string]string{"etc/hostname": "host"},
			wantErr: os.ErrNotExist,
		},
		{
			name:    "no_etc_directory",
			files:   map[string]string{"usr/lib/os-release": "ID=debian"},
			wantErr: osrelease.ErrNotADistro,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := t.TempDir()
			for p, content := range tt.files {
				p = filepath.Join(d, filepath.FromSlash(p))
				if err := os.MkdirAll(filepath.Dir(p), 0744); err != nil {
					t.Fatalf("MkdirAll(%s): %v", filepath.Dir(p), err)
				}
				if err := os.WriteFile(p, []byte(content), 0666); err != nil {
					t.Fatalf("WriteFile(%s): %v", p, err)
				}
			}

			got, err := osrelease.GetOSRelease(wrappingFS{fakefs.DirFS(t, d)})
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("GetOSRelease() error: got %v, want %v", err, tt.wantErr)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Fatalf("GetOSRelease() returned unexpected diff (-want +got):\n%s", diff)
			}
		})
	}
}
