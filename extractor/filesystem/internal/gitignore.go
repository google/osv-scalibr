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
	"bufio"
	"os"
	"path"
	"strings"

	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
	scalibrfs "github.com/google/osv-scalibr/fs"
)

// GitignorePattern is a list of patterns found inside a .gitignore file.
type GitignorePattern []gitignore.Pattern

// EmptyGitignore returns an empty pattern list that doesn't match on any pattern.
func EmptyGitignore() GitignorePattern {
	return nil
}

// GitignoreMatch returns whether the specified file path should be ignored
// according to the specified .gitignore patterns (ordered root to leaf).
// Patterns are evaluated with last-match-wins semantics, matching Git's behavior:
// like gitignore.Matcher, they are checked from the last one backwards and the
// first match decides, without copying them into a new slice.
func GitignoreMatch(gitignores []GitignorePattern, filePath []string, isDir bool) bool {
	// The walker names the scan root ".". That token is not a real path
	// component, and a root pattern such as "*" must not skip the root itself.
	if len(filePath) == 1 && (filePath[0] == "." || filePath[0] == "") {
		filePath = nil
	}
	for i := len(gitignores) - 1; i >= 0; i-- {
		patterns := gitignores[i]
		for j := len(patterns) - 1; j >= 0; j-- {
			if m := patterns[j].Match(filePath, isDir); m > gitignore.NoMatch {
				return m == gitignore.Exclude
			}
		}
	}
	return false
}

// ParseDirForGitignore parses .gitignore patterns found in the
// specified directory.
func ParseDirForGitignore(fs scalibrfs.FS, dirPath string) (GitignorePattern, error) {
	dirPath = strings.TrimSuffix(dirPath, "/")
	filePath := path.Join(dirPath, ".gitignore")
	f, err := fs.Open(filePath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	ps := []gitignore.Pattern{}
	// The scan root is walked as "." but every other path is relative to it
	// and has no "." prefix. A domain of ["."] would never match those paths.
	var pathTokens []string
	if dirPath != "." && dirPath != "" {
		pathTokens = strings.Split(dirPath, "/")
	}
	for scanner.Scan() {
		s := scanner.Text()
		if !strings.HasPrefix(s, "#") && len(strings.TrimSpace(s)) > 0 {
			ps = append(ps, gitignore.ParsePattern(s, pathTokens))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return ps, nil
}

// ParseParentGitignores parses all .gitignore patterns between the current dir
// and the scan root, excluding the current directory.
func ParseParentGitignores(fs scalibrfs.FS, dirPath string) ([]GitignorePattern, error) {
	var filePath strings.Builder
	result := []GitignorePattern{}
	components := strings.Split(dirPath, "/")
	for _, dir := range components[:len(components)-1] {
		filePath.WriteString(dir + "/")
		gitignores, err := ParseDirForGitignore(fs, filePath.String())
		if err != nil {
			return nil, err
		}
		result = append(result, gitignores)
	}
	return result, nil
}
