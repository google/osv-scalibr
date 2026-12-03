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
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/extractor/filesystem/os/osrelease"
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

func TestCIQRelease(t *testing.T) {
	d := t.TempDir()
	if _, found, err := osrelease.CIQRelease(fakefs.DirFS(t, d)); err != nil || found {
		t.Fatalf("missing file: found=%v err=%v", found, err)
	}

	if err := os.Mkdir(filepath.Join(d, "etc"), 0o744); err != nil {
		t.Fatal(err)
	}
	content := "# marker\n\nRocky Linux Google Optimized release 9.4 (Blue Onyx)\n"
	if err := os.WriteFile(filepath.Join(d, "etc/ciq-release"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	line, found, err := osrelease.CIQRelease(fakefs.DirFS(t, d))
	if err != nil || !found {
		t.Fatalf("CIQRelease: found=%v err=%v", found, err)
	}
	if !osrelease.GoogleOptimizedRelease(line) {
		t.Fatalf("GoogleOptimizedRelease(%q) = false", line)
	}
	if osrelease.GoogleOptimizedRelease("Rocky Linux release 9.4 (Blue Onyx)") {
		t.Fatal("stock rocky-release line was treated as Google Optimized")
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
