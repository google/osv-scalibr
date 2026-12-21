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

package internal

import (
	"os"
	"path"
	"path/filepath"
	"testing"

	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/testing/fakefs"
)

func TestGitignoreMatch(t *testing.T) {
	tests := []struct {
		name      string
		path      []string
		wantMatch bool
	}{
		{
			name:      "No_match",
			path:      []string{"testdata", "path", "to", "file.py"},
			wantMatch: false,
		},
		{
			name:      "Match_specific_name",
			path:      []string{"testdata", "path", "to", "ignore.txt"},
			wantMatch: true,
		},
		{
			name:      "Match_wildcard",
			path:      []string{"testdata", "path", "to", "file-ignore"},
			wantMatch: true,
		},
		{
			name:      "Comments_ignored",
			path:      []string{"testdata", "#file"},
			wantMatch: false,
		},
	}

	pattern, err := ParseDirForGitignore(fakefs.DirFS(t, fakefs.CopyTestData(t, ".")), "testdata")
	if err != nil {
		t.Fatalf("ParseDirForGitignore(testdata): %v", err)
	}
	patterns := []GitignorePattern{pattern}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GitignoreMatch(patterns, tt.path, false)
			if got != tt.wantMatch {
				t.Errorf("GitignoreMatch(%v): got %v, want %v", patterns, got, tt.wantMatch)
			}
		})
	}
}

func TestParseDirForGitignoreFileDoesntExist(t *testing.T) {
	_, err := ParseDirForGitignore(fakefs.DirFS(t, fakefs.CopyTestData(t, ".")), "testdata/nonexistent")
	if err != nil {
		t.Fatalf("ParseDirForGitignore(testdata/nonexistent): %v", err)
	}
}

func TestFindParentGitignores(t *testing.T) {
	tests := []struct {
		name      string
		path      []string
		wantMatch bool
	}{
		{
			name:      "No_match",
			path:      []string{"testdata", "path", "to", "file.py"},
			wantMatch: false,
		},
		{
			name:      "Match_pattern_from_parent_dir",
			path:      []string{"testdata", "path", "to", "ignore.txt"},
			wantMatch: true,
		},
		{
			name:      "Dont_match_pattern_from_child_dir",
			path:      []string{"testdata", "subdir", "path", "to", "ignore2.txt"},
			wantMatch: false,
		},
	}

	patterns, err := ParseParentGitignores(fakefs.DirFS(t, fakefs.CopyTestData(t, ".")), "testdata/subdir")
	if err != nil {
		t.Fatalf("ParseParentGitignores(testdata): %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := GitignoreMatch(patterns, tt.path, false)
			if got != tt.wantMatch {
				t.Errorf("GitignoreMatch(%v): got %v, want %v", patterns, got, tt.wantMatch)
			}
		})
	}
}

func TestGitignoreChildNegation(t *testing.T) {
	tests := []struct {
		name      string
		path      []string
		wantMatch bool
	}{
		{
			name:      "Child_negates_parent_pattern",
			path:      []string{"testdata", "issue2587", "app", "requirements.txt"},
			wantMatch: false,
		},
		{
			name:      "Sibling_without_negation_still_ignored",
			path:      []string{"testdata", "issue2587", "hidden", "requirements.txt"},
			wantMatch: true,
		},
		{
			name:      "Other_txt_in_negating_dir_still_ignored",
			path:      []string{"testdata", "issue2587", "app", "other.txt"},
			wantMatch: true,
		},
	}

	fs := fakefs.DirFS(t, fakefs.CopyTestData(t, "."))

	parentPattern, err := ParseDirForGitignore(fs, "testdata/issue2587")
	if err != nil {
		t.Fatalf("ParseDirForGitignore(testdata/issue2587): %v", err)
	}
	appPattern, err := ParseDirForGitignore(fs, "testdata/issue2587/app")
	if err != nil {
		t.Fatalf("ParseDirForGitignore(testdata/issue2587/app): %v", err)
	}
	hiddenPattern, err := ParseDirForGitignore(fs, "testdata/issue2587/hidden")
	if err != nil {
		t.Fatalf("ParseDirForGitignore(testdata/issue2587/hidden): %v", err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var patterns []GitignorePattern
			if tt.path[2] == "app" {
				patterns = []GitignorePattern{parentPattern, appPattern}
			} else {
				patterns = []GitignorePattern{parentPattern, hiddenPattern}
			}
			got := GitignoreMatch(patterns, tt.path, false)
			if got != tt.wantMatch {
				t.Errorf("GitignoreMatch(%v, %v): got %v, want %v", patterns, tt.path, got, tt.wantMatch)
			}
		})
	}
}

func TestGitignoreChildNegationFromSubdirScanRoot(t *testing.T) {
	tests := []struct {
		name      string
		path      []string
		wantMatch bool
	}{
		{
			name:      "Child_negates_parent_pattern",
			path:      []string{"testdata", "issue2587", "app", "requirements.txt"},
			wantMatch: false,
		},
		{
			name:      "Parent_pattern_applies",
			path:      []string{"testdata", "issue2587", "app", "other.txt"},
			wantMatch: true,
		},
	}

	fsys := fakefs.DirFS(t, fakefs.CopyTestData(t, "."))
	// Both forms are produced by the walker: ParseParentGitignores joins
	// parents with a trailing slash, and a scan root may be passed the same way.
	for _, scanRoot := range []string{
		"testdata/issue2587/app",
		"testdata/issue2587/app/",
	} {
		t.Run(scanRoot, func(t *testing.T) {
			patterns, err := ParseParentGitignores(fsys, scanRoot)
			if err != nil {
				t.Fatalf("ParseParentGitignores(%s): %v", scanRoot, err)
			}
			appPattern, err := ParseDirForGitignore(fsys, "testdata/issue2587/app")
			if err != nil {
				t.Fatalf("ParseDirForGitignore(testdata/issue2587/app): %v", err)
			}
			patterns = append(patterns, appPattern)

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					got := GitignoreMatch(patterns, tt.path, false)
					if got != tt.wantMatch {
						t.Errorf("GitignoreMatch(%v, %v): got %v, want %v", patterns, tt.path, got, tt.wantMatch)
					}
				})
			}
		})
	}
}

func TestParseParentGitignoresTrailingSlash(t *testing.T) {
	fsys := fakefs.DirFS(t, fakefs.CopyTestData(t, "."))
	patterns, err := ParseParentGitignores(fsys, "testdata/subdir/")
	if err != nil {
		t.Fatalf("ParseParentGitignores(testdata/subdir/): %v", err)
	}
	got := GitignoreMatch(patterns, []string{"testdata", "path", "to", "ignore.txt"}, false)
	if !got {
		t.Errorf("GitignoreMatch() = false, want true for parent pattern loaded with a trailing slash")
	}
}

func TestGitignoreHierarchyFromRealFiles(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		".gitignore":                  "*.txt\nlogs/\n",
		"app/.gitignore":              "!requirements.txt\n",
		"app/nested/.gitignore":       "requirements.txt\n",
		"app/requirements.txt":        "idna==3.7\n",
		"app/other.txt":               "other\n",
		"app/main.py":                 "print(1)\n",
		"app/nested/requirements.txt": "nested\n",
		"hidden/requirements.txt":     "requests==2.31.0\n",
		"logs/debug.txt":              "debug\n",
		"notlogs":                     "plain\n",
	}
	for rel, content := range files {
		writeRepoFile(t, root, rel, content)
	}
	fsys := fakefs.DirFS(t, root)

	tests := []struct {
		name  string
		dir   string
		path  []string
		isDir bool
		want  bool
	}{
		{
			name: "Child_negates_parent_pattern",
			dir:  "app",
			path: []string{"app", "requirements.txt"},
			want: false,
		},
		{
			name: "Sibling_without_negation_still_ignored",
			dir:  "hidden",
			path: []string{"hidden", "requirements.txt"},
			want: true,
		},
		{
			name: "Other_txt_in_negating_dir_still_ignored",
			dir:  "app",
			path: []string{"app", "other.txt"},
			want: true,
		},
		{
			name: "Unmatched_file_not_ignored",
			dir:  "app",
			path: []string{"app", "main.py"},
			want: false,
		},
		{
			name: "Grandchild_reignore_after_child_negation",
			dir:  "app/nested",
			path: []string{"app", "nested", "requirements.txt"},
			want: true,
		},
		{
			name:  "Dir_only_pattern_skips_directory",
			dir:   "logs",
			path:  []string{"logs"},
			isDir: true,
			want:  true,
		},
		{
			name: "Dir_only_pattern_does_not_skip_file",
			dir:  ".",
			path: []string{"notlogs"},
			want: false,
		},
		{
			name: "File_inside_excluded_directory_stays_ignored",
			dir:  "logs",
			path: []string{"logs", "debug.txt"},
			want: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			patterns := gitignoresUpTo(t, fsys, tt.dir)
			got := GitignoreMatch(patterns, tt.path, tt.isDir)
			if got != tt.want {
				t.Errorf("GitignoreMatch(%v, %v) = %v, want %v", patterns, tt.path, got, tt.want)
			}
		})
	}
}

func TestGitignoreSameFileNegation(t *testing.T) {
	tests := []struct {
		name    string
		content string
		path    []string
		want    bool
	}{
		{
			name:    "Later_negation_reincludes",
			content: "*.txt\n!requirements.txt\n",
			path:    []string{"app", "requirements.txt"},
			want:    false,
		},
		{
			name:    "Later_ignore_beats_earlier_negation",
			content: "!requirements.txt\n*.txt\n",
			path:    []string{"app", "requirements.txt"},
			want:    true,
		},
		{
			name:    "Anchored_negation_leaves_sibling_ignored",
			content: "*.txt\n!app/requirements.txt\n",
			path:    []string{"hidden", "requirements.txt"},
			want:    true,
		},
		{
			name:    "Anchored_negation_reincludes_that_file",
			content: "*.txt\n!app/requirements.txt\n",
			path:    []string{"app", "requirements.txt"},
			want:    false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			writeRepoFile(t, root, ".gitignore", tt.content)
			fsys := fakefs.DirFS(t, root)
			patterns := gitignoresUpTo(t, fsys, ".")
			got := GitignoreMatch(patterns, tt.path, false)
			if got != tt.want {
				t.Errorf("GitignoreMatch() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGitignoreStarDoesNotMatchScanRoot(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, ".gitignore", "*\n")
	writeRepoFile(t, root, "app/requirements.txt", "idna==3.7\n")
	fsys := fakefs.DirFS(t, root)
	patterns := gitignoresUpTo(t, fsys, ".")

	if GitignoreMatch(patterns, []string{"."}, true) {
		t.Error("GitignoreMatch(scan root) = true, want false")
	}
	if !GitignoreMatch(patterns, []string{"app", "requirements.txt"}, false) {
		t.Error("GitignoreMatch(app/requirements.txt) = false, want true")
	}
}

func TestGitignoreDirOnlyDoesNotMatchFile(t *testing.T) {
	root := t.TempDir()
	writeRepoFile(t, root, ".gitignore", "build/\n")
	writeRepoFile(t, root, "build", "not-a-directory\n")
	fsys := fakefs.DirFS(t, root)
	patterns := gitignoresUpTo(t, fsys, ".")
	if GitignoreMatch(patterns, []string{"build"}, false) {
		t.Error("GitignoreMatch(file build) = true, want false")
	}
	if !GitignoreMatch(patterns, []string{"build"}, true) {
		t.Error("GitignoreMatch(dir build) = false, want true")
	}
}

func gitignoresUpTo(t *testing.T, fsys scalibrfs.FS, dir string) []GitignorePattern {
	t.Helper()
	var dirs []string
	for {
		dirs = append(dirs, dir)
		if dir == "." || dir == "" {
			break
		}
		dir = path.Dir(dir)
	}
	patterns := make([]GitignorePattern, 0, len(dirs))
	for i := len(dirs) - 1; i >= 0; i-- {
		parsed, err := ParseDirForGitignore(fsys, dirs[i])
		if err != nil {
			t.Fatalf("ParseDirForGitignore(%q): %v", dirs[i], err)
		}
		patterns = append(patterns, parsed)
	}
	return patterns
}

func writeRepoFile(t *testing.T, root, rel, content string) {
	t.Helper()
	abs := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(abs), 0755); err != nil {
		t.Fatalf("os.MkdirAll(%q): %v", abs, err)
	}
	if err := os.WriteFile(abs, []byte(content), 0644); err != nil {
		t.Fatalf("os.WriteFile(%q): %v", abs, err)
	}
}
