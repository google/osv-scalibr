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

package extensions

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/purl"
)

const (
	syntheticExtensionID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	syntheticManifest    = `{"manifest_version":3,"name":"Fixture","version":"1.0"}`
)

// chromeProfilePatterns are the Chrome and Chromium manifest patterns for an OS.
// Edge and Firefox stay on their own patterns.
func chromeProfilePatterns(goos string) []*regexp.Regexp {
	switch goos {
	case "windows":
		return []*regexp.Regexp{windowsChromeExtensionsPattern, windowsChromiumExtensionsPattern}
	case "darwin":
		return []*regexp.Regexp{macosChromeExtensionsPattern, macosChromiumExtensionsPattern}
	case "linux":
		return []*regexp.Regexp{linuxChromeExtensionsPattern, linuxChromiumExtensionsPattern}
	default:
		return nil
	}
}

func matchesChromeProfile(goos, path string) bool {
	path = filepath.ToSlash(path)
	for _, re := range chromeProfilePatterns(goos) {
		if re.MatchString(path) {
			return true
		}
	}
	return false
}

func TestChromeProfileDirectories(t *testing.T) {
	id := syntheticExtensionID
	manifestSuffix := id + "/1.0/manifest.json"
	accepted := []string{
		"Default",
		"Profile 1",
		"Profile 2",
		"Profile 10",
		"Guest Profile",
		"System Profile",
	}
	rejected := []string{
		"NotAProfile",
		"Crashpad",
		"ShaderCache",
		"BrowserMetrics",
		"Profile",
		"Profile1",
		"profile 1",
		"Profile 0",
		"Profile 01",
		"Profile 1 extra",
		"Default.bak",
		"User Data",
	}
	browsers := []struct {
		goos string
		root string
	}{
		{"windows", "Users/alice/AppData/Local/Google/Chrome/User Data"},
		{"windows", "Users/alice/AppData/Local/Google/Chrome Beta/User Data"},
		{"windows", "Users/alice/AppData/Local/Google/Chrome SxS/User Data"},
		{"windows", "Users/alice/AppData/Local/Google/Chrome for Testing/User Data"},
		{"windows", "Users/alice/AppData/Local/Chromium/User Data"},
		{"darwin", "Users/alice/Library/Application Support/Google/Chrome"},
		{"darwin", "Users/alice/Library/Application Support/Google/Chrome Beta"},
		{"darwin", "Users/alice/Library/Application Support/Google/Chrome SxS"},
		{"darwin", "Users/alice/Library/Application Support/Google/Chrome for Testing"},
		{"darwin", "Users/alice/Library/Application Support/Google/Chrome Canary"},
		{"darwin", "Users/alice/Library/Application Support/Chromium"},
		{"linux", "home/alice/.config/google-chrome"},
		{"linux", "home/alice/.config/google-chrome-beta"},
		{"linux", "home/alice/.config/google-chrome-unstable"},
		{"linux", "home/alice/.config/google-chrome-for-testing"},
		{"linux", "home/alice/.config/chromium"},
	}

	for _, browser := range browsers {
		for _, profile := range accepted {
			path := browser.root + "/" + profile + "/Extensions/" + manifestSuffix
			assertProfilePath(t, browser.goos, profile, path, true)
		}
		for _, profile := range rejected {
			path := browser.root + "/" + profile + "/Extensions/" + manifestSuffix
			assertProfilePath(t, browser.goos, profile, path, false)
		}

		// Malformed extension locations stay rejected for every profile name.
		badPaths := []string{
			browser.root + "/Profile 1/Extensions/invalid-id/1.0/manifest.json",
			browser.root + "/Profile 1/Extensions/" + strings.Repeat("a", 31) + "/1.0/manifest.json",
			browser.root + "/Profile 1/Extensions/" + strings.Repeat("a", 33) + "/1.0/manifest.json",
			browser.root + "/Profile 1/Extensions/" + strings.Repeat("q", 32) + "/1.0/manifest.json",
			browser.root + "/Profile 1/Extensions/" + id + "/1.0/extra/manifest.json",
			browser.root + "/Profile 1/Extensions/" + id + "/1.0/manifest.json.bak",
			browser.root + "/Default/Local Extension Settings/" + id + "/1.0/manifest.json",
		}
		for _, path := range badPaths {
			assertProfilePath(t, browser.goos, "malformed", path, false)
		}
	}

	// Supported channel directories stay narrow. These names are real Chrome
	// installs the extractor does not claim to scan.
	unsupported := []struct {
		goos string
		path string
	}{
		{"windows", "Users/alice/AppData/Local/Google/Chrome Dev/User Data/Profile 1/Extensions/" + manifestSuffix},
		{"darwin", "Users/alice/Library/Application Support/Google/Chrome Dev/Profile 1/Extensions/" + manifestSuffix},
		{"linux", "home/alice/.config/google-chrome-canary/Profile 1/Extensions/" + manifestSuffix},
	}
	for _, tt := range unsupported {
		assertProfilePath(t, tt.goos, "unsupported_channel", tt.path, false)
	}

	// A version directory like the ones Chrome writes on disk.
	assertProfilePath(t, "darwin", "version_suffix",
		"Users/alice/Library/Application Support/Google/Chrome/Profile 1/Extensions/"+id+"/1.0.0.6_0/manifest.json",
		true)
}

func assertProfilePath(t *testing.T, goos, label, path string, want bool) {
	t.Helper()
	name := profileTestName(goos, label, path)
	t.Run(name, func(t *testing.T) {
		got := matchesChromeProfile(goos, path)
		if got != want {
			t.Errorf("matchesChromeProfile(%q, %q) = %v, want %v", goos, path, got, want)
		}
		if want {
			for _, other := range []string{"windows", "darwin", "linux"} {
				if other == goos {
					continue
				}
				if matchesChromeProfile(other, path) {
					t.Errorf("path matched %s layout as well as %s: %q", other, goos, path)
				}
			}
		}

		// On Windows, FileRequired converts backslashes before matching.
		if goos == "windows" && runtime.GOOS == "windows" {
			back := strings.ReplaceAll(path, "/", `\`)
			gotBack := Extractor{}.FileRequired(simplefileapi.New(back, nil))
			if gotBack != want {
				t.Errorf("FileRequired(backslash %q) = %v, want %v", back, gotBack, want)
			}
		}

		gotRequired := Extractor{}.FileRequired(simplefileapi.New(path, nil))
		wantRequired := matchesChromeProfile(runtime.GOOS, path)
		if gotRequired != wantRequired {
			t.Errorf("FileRequired(%q) = %v, want %v on %s", path, gotRequired, wantRequired, runtime.GOOS)
		}
	})
}

func profileTestName(goos, label, path string) string {
	cleaned := strings.NewReplacer(
		" ", "_",
		"/", "_",
		"\\", "_",
		".", "_",
	).Replace(path)
	cleaned = strings.Trim(cleaned, "_")
	return goos + "_" + strings.ReplaceAll(label, " ", "_") + "_" + cleaned
}

// TestSyntheticChromeProfileFixtures builds the issue's manifest recipe for
// every supported OS layout and checks selection plus extraction.
func TestSyntheticChromeProfileFixtures(t *testing.T) {
	id := syntheticExtensionID
	root := t.TempDir()
	profiles := []string{"Default", "Profile 1", "Profile 2", "Guest Profile", "System Profile"}
	rejected := []string{"NotAProfile", "Crashpad", "ShaderCache", "Profile", "profile 1"}
	browsers := []struct {
		goos string
		root string
	}{
		// Issue 2627 recipe: macOS Chrome and Chromium, Default and Profile 1,
		// plus the same layouts on Windows and Linux.
		{"darwin", "Library/Application Support/Google/Chrome"},
		{"darwin", "Library/Application Support/Chromium"},
		{"darwin", "Library/Application Support/Google/Chrome Canary"},
		{"windows", "Users/alice/AppData/Local/Google/Chrome/User Data"},
		{"windows", "Users/alice/AppData/Local/Chromium/User Data"},
		{"windows", "Users/alice/AppData/Local/Google/Chrome Beta/User Data"},
		{"linux", ".config/google-chrome"},
		{"linux", ".config/chromium"},
		{"linux", ".config/google-chrome-beta"},
	}

	type fixture struct {
		goos string
		rel  string
		want bool
	}
	var fixtures []fixture
	for _, browser := range browsers {
		for _, profile := range profiles {
			fixtures = append(fixtures, fixture{
				goos: browser.goos,
				rel:  browser.root + "/" + profile + "/Extensions/" + id + "/1.0/manifest.json",
				want: true,
			})
		}
		for _, profile := range rejected {
			fixtures = append(fixtures, fixture{
				goos: browser.goos,
				rel:  browser.root + "/" + profile + "/Extensions/" + id + "/1.0/manifest.json",
				want: false,
			})
		}
	}

	for _, fx := range fixtures {
		full := filepath.Join(root, filepath.FromSlash(fx.rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %q: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(syntheticManifest), 0o644); err != nil {
			t.Fatalf("write %q: %v", full, err)
		}
	}

	extr := Extractor{}
	for _, fx := range fixtures {
		t.Run(profileTestName(fx.goos, "fixture", fx.rel), func(t *testing.T) {
			if got := matchesChromeProfile(fx.goos, fx.rel); got != fx.want {
				t.Errorf("matchesChromeProfile(%q, %q) = %v, want %v", fx.goos, fx.rel, got, fx.want)
			}
			abs := filepath.Join(root, filepath.FromSlash(fx.rel))
			gotRequired := extr.FileRequired(simplefileapi.New(abs, nil))
			wantRequired := matchesChromeProfile(runtime.GOOS, abs)
			if gotRequired != wantRequired {
				t.Errorf("FileRequired(%q) = %v, want %v", abs, gotRequired, wantRequired)
			}
			if !fx.want {
				return
			}
			extractSyntheticFixture(t, root, fx.rel)
		})
	}

	// The reported macOS recipe is four manifests with the same name and version.
	issueRels := []string{
		"Library/Application Support/Google/Chrome/Default/Extensions/" + id + "/1.0/manifest.json",
		"Library/Application Support/Google/Chrome/Profile 1/Extensions/" + id + "/1.0/manifest.json",
		"Library/Application Support/Chromium/Default/Extensions/" + id + "/1.0/manifest.json",
		"Library/Application Support/Chromium/Profile 1/Extensions/" + id + "/1.0/manifest.json",
	}
	issuePkgs := make([]*extractor.Package, 0, len(issueRels))
	for _, rel := range issueRels {
		if !matchesChromeProfile("darwin", rel) {
			t.Errorf("issue fixture was not selected: %q", rel)
		}
		issuePkgs = append(issuePkgs, extractSyntheticFixture(t, root, rel))
	}
	for _, pkg := range issuePkgs[1:] {
		if diff := cmp.Diff(issuePkgs[0], pkg); diff != "" {
			t.Errorf("issue fixtures differ (-first +got):\n%s", diff)
		}
	}
}

func extractSyntheticFixture(t *testing.T, root, rel string) *extractor.Package {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	f, err := os.Open(full)
	if err != nil {
		t.Fatalf("open %q: %v", full, err)
	}
	t.Cleanup(func() {
		if err := f.Close(); err != nil {
			t.Errorf("close %q: %v", full, err)
		}
	})

	got, err := (Extractor{}).Extract(t.Context(), &filesystem.ScanInput{
		FS:     os.DirFS(root).(scalibrfs.FS),
		Path:   rel,
		Root:   root,
		Reader: f,
	})
	if err != nil {
		t.Fatalf("Extract(%q): %v", rel, err)
	}
	want := &extractor.Package{
		Name:     syntheticExtensionID,
		Version:  "1.0",
		PURLType: purl.TypeGeneric,
		Metadata: &Metadata{
			Name:            "Fixture",
			ManifestVersion: 3,
		},
	}
	if diff := cmp.Diff([]*extractor.Package{want}, got.Packages); diff != "" {
		t.Errorf("Extract(%q) diff (-want +got):\n%s", rel, diff)
	}
	if len(got.Packages) != 1 {
		t.Fatalf("Extract(%q) package count = %d, want 1", rel, len(got.Packages))
	}
	return got.Packages[0]
}
