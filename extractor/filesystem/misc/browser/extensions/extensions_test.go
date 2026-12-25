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
	"runtime"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/testing/extracttest"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func TestExtractor_FileRequired(t *testing.T) {
	tests := []struct {
		inputPath string
		want      bool
		GOOS      string
	}{
		{inputPath: "", want: false},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Google\Chrome\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\version\manifest.json`, want: true},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Google\Chrome Beta\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\version\manifest.json`, want: true},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Google\Chrome SxS\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\version\manifest.json`, want: true},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Google\Chrome for Testing\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\version\manifest.json`, want: true},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Chromium\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\version\manifest.json`, want: true},

		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Chromium\User Data\Default\Extensions\invalid-id\version\manifest.json`, want: false},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Chromium\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\bad\path\manifest.json`, want: false},

		{GOOS: "windows", inputPath: `%APPDATA%\Mozilla\Firefox\Profiles\a1b2c3d4.default-release\extensions\uBlock0@raymondhill.net.xpi`, want: true},
		{GOOS: "windows", inputPath: `%APPDATA%\Mozilla\Firefox\Profiles\a1b2c3d4.default-release\extensions\{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}.xpi`, want: true},
		{GOOS: "windows", inputPath: `%APPDATA%\Mozilla\Firefox\Profiles\a1b2c3d4.default-release\extensions\invalid`, want: false},
		{GOOS: "windows", inputPath: `%APPDATA%\Mozilla\Firefox\Profiles\a1b2c3d4.default-release\extensions\invalid.txt`, want: false},

		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\version\manifest.json`, want: true},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Microsoft\Edge Beta\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\version\manifest.json`, want: true},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Microsoft\Edge Dev\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\version\manifest.json`, want: true},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Microsoft\Edge SxS\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\version\manifest.json`, want: true},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Extensions\invalid-id\version\manifest.json`, want: false},
		{GOOS: "windows", inputPath: `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default\Extensions\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\bad\path\manifest.json`, want: false},

		{GOOS: "darwin", inputPath: `~/Library/Application Support/Google/Chrome/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Google/Chrome Beta/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Google/Chrome Canary/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Google/Chrome for Testing/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Chromium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `/Users/username/Library/Application Support/Google/Chrome/Default/Extensions/aapbdbdomjkkjkaonfhkkikfgjllcleb/1.0.0.6_0/manifest.json`, want: true},

		{GOOS: "darwin", inputPath: `~/Library/Application Support/Chromium/Default/Extensions/invalid-id/version/manifest.json`, want: false},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Chromium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bad/path/manifest.json`, want: false},

		{GOOS: "darwin", inputPath: `~/Library/Application Support/Firefox/Profiles/a1b2c3d4.default-release/extensions/uBlock0@raymondhill.net.xpi`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Firefox/Profiles/a1b2c3d4.default-release/extensions/{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}.xpi`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Firefox/Profiles/a1b2c3d4.default-release/extensions/invalid`, want: false},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Firefox/Profiles/a1b2c3d4.default-release/extensions/invalid.txt`, want: false},

		{GOOS: "darwin", inputPath: `~/Library/Application Support/Microsoft Edge/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Microsoft Edge Beta/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Microsoft Edge Dev/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Microsoft Edge Canary/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Microsoft Edge/Default/Extensions/invalid-id/version/manifest.json`, want: false},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Microsoft Edge/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bad/path/manifest.json`, want: false},
		// Edge already accepts any profile directory, including non-Default.
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Microsoft Edge/Profile 1/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},

		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `/Users/username/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/BraveSoftware/Brave-Browser/Profile 1/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/invalid-id/1.0/manifest.json`, want: false},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bad/path/manifest.json`, want: false},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/messages.json`, want: false},

		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Thorium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `~/Library/Application Support/Thorium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `/Users/username/Library/Application Support/Thorium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Thorium/Profile 1/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Thorium/Default/Extensions/invalid-id/1.0/manifest.json`, want: false},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Thorium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bad/path/manifest.json`, want: false},

		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Google/Chrome/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Chromium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Microsoft Edge/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: true},
		// Chrome and Chromium stay on the Default profile only.
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Google/Chrome/Profile 1/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: false},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/Chromium/Profile 1/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: false},

		{GOOS: "darwin", inputPath: `fixture/unrelated.json`, want: false},
		{GOOS: "darwin", inputPath: `fixture/manifest.json`, want: false},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/BraveSoftware/Brave-Browser/Default/Bookmarks`, want: false},
		{GOOS: "darwin", inputPath: `fixture/Library/Application Support/NotABrowser/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: false},

		// Brave and Thorium discovery is macOS-only.
		{GOOS: "linux", inputPath: `fixture/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: false},
		{GOOS: "linux", inputPath: `fixture/Library/Application Support/Thorium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: false},
		{GOOS: "windows", inputPath: `fixture/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: false},
		{GOOS: "windows", inputPath: `fixture/Library/Application Support/Thorium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/1.0/manifest.json`, want: false},

		{GOOS: "linux", inputPath: `~/.config/google-chrome/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "linux", inputPath: `~/.config/google-chrome-beta/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "linux", inputPath: `~/.config/google-chrome-unstable/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "linux", inputPath: `~/.config/google-chrome-for-testing/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "linux", inputPath: `~/.config/chromium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},

		{GOOS: "linux", inputPath: `~/.config/chromium/Default/Extensions/invalid-id/version/manifest.json`, want: false},
		{GOOS: "linux", inputPath: `~/.config/chromium/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bad/path/manifest.json`, want: false},

		{GOOS: "linux", inputPath: `~/snap/firefox/common/.mozilla/firefox/a1b2c3d4.default-release/extensions/uBlock0@raymondhill.net.xpi`, want: true},
		{GOOS: "linux", inputPath: `~/snap/firefox/common/.mozilla/firefox/a1b2c3d4.default-release/extensions/{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}.xpi`, want: true},
		{GOOS: "linux", inputPath: `~/snap/firefox/common/.mozilla/firefox/a1b2c3d4.default-release/extensions/invalid`, want: false},
		{GOOS: "linux", inputPath: `~/.mozilla/firefox/a1b2c3d4.default-release/extensions/uBlock0@raymondhill.net.xpi`, want: true},
		{GOOS: "linux", inputPath: `~/.mozilla/firefox/a1b2c3d4.default-release/extensions/{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}.xpi`, want: true},
		{GOOS: "linux", inputPath: `~/.mozilla/firefox/a1b2c3d4.default-release/extensions/invalid`, want: false},
		{GOOS: "linux", inputPath: `~/.mozilla/firefox/a1b2c3d4.default-release/extensions/invalid.txt`, want: false},
		{GOOS: "linux", inputPath: `~/.var/app/org.mozilla.firefox/.mozilla/firefox/a1b2c3d4.default-release/extensions/uBlock0@raymondhill.net.xpi`, want: true},
		{GOOS: "linux", inputPath: `~/.var/app/org.mozilla.firefox/.mozilla/firefox/a1b2c3d4.default-release/extensions/invalid`, want: false},

		{GOOS: "linux", inputPath: `~/.config/microsoft-edge/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "linux", inputPath: `~/.config/microsoft-edge-beta/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "linux", inputPath: `~/.config/microsoft-edge-dev/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/version/manifest.json`, want: true},
		{GOOS: "linux", inputPath: `~/.config/microsoft-edge/Default/Extensions/invalid-id/version/manifest.json`, want: false},
		{GOOS: "linux", inputPath: `~/.config/microsoft-edge/Default/Extensions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/bad/path/manifest.json`, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.GOOS+" "+tt.inputPath, func(t *testing.T) {
			goos := tt.GOOS
			if goos == "" {
				goos = runtime.GOOS
			}
			got := fileRequired(tt.inputPath, goos)
			if goos == runtime.GOOS {
				e, err := New(&cpb.PluginConfig{})
				if err != nil {
					t.Fatalf("New failed: %v", err)
				}
				if public := e.FileRequired(simplefileapi.New(tt.inputPath, nil)); public != got {
					t.Errorf("FileRequired(%s) = %v, fileRequired = %v", tt.inputPath, public, got)
				}
			}
			if got != tt.want {
				t.Errorf("FileRequired(%s) on %s got = %v, want %v", tt.inputPath, goos, got, tt.want)
			}
		})
	}
}

func TestExtractor_Extract(t *testing.T) {
	tests := []extracttest.TestTableEntry{
		{
			Name: "invalid manifest",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/invalid-manifest.json",
			},
			WantErr: extracttest.ContainsErrStr{Str: "bad format"},
		},
		{
			Name: "invalid xpi",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/invalid.xpi",
			},
			WantErr: extracttest.ContainsErrStr{Str: "not a valid zip file"},
		},
		{
			Name: "valid xpi but manifest file not exist",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/notexistmanifest.xpi",
			},
			WantErr: extracttest.ContainsErrStr{Str: "file does not exist"},
		},
		{
			Name: "no locale specified for Chrome",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/caaadbdomjkkjkaonfhkkikfgjllcleb/1.2.85/manifest.json",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "caaadbdomjkkjkaonfhkkikfgjllcleb",
					Version:  "1.2.85",
					PURLType: purl.TypeGeneric,
					Metadata: &Metadata{
						Description:     "A decentralized wallet for blockchain transactions.",
						HostPermissions: []string{"file://*/*", "http://*/*", "https://*/*"},
						ManifestVersion: 3,
						Name:            "CryptoX Blockchain Wallet",
						Permissions:     []string{"storage", "tabs", "alarms"},
						UpdateURL:       "https://clients2.google.com/service/update2/crx",
					},
				},
			},
		},
		{
			Name: "no locale specified for Edge",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/cnlefmmeadmemmdciolhbnfeacpdfbkd/14.1138.0_0/manifest.json",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "cnlefmmeadmemmdciolhbnfeacpdfbkd",
					Version:  "14.1138.0",
					PURLType: purl.TypeGeneric,
					Metadata: &Metadata{
						Description:          "Grammarly for Edge helps you write with confidence. Get AI support for grammar, clarity, and tone, from first draft to final edit.",
						ManifestVersion:      3,
						MinimumChromeVersion: "88",
						HostPermissions:      []string{"http://*/*", "https://*/*"},
						Name:                 "Grammarly: AI Writing and Grammar Checker App",
						Permissions:          []string{"scripting", "sidePanel", "tabs", "notifications", "cookies", "identity", "storage"},
						UpdateURL:            "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
					},
				},
			},
		},
		{
			Name: "no locale specified for Firefox",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/newtab@mozilla.org.xpi",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "newtab@mozilla.org",
					Version:  "149.2.20260220.204414",
					PURLType: purl.TypeGeneric,
					Metadata: &Metadata{
						Description:          "",
						ManifestVersion:      2,
						MinimumChromeVersion: "",
						Name:                 "New Tab",
						UpdateURL:            "",
					},
				},
			},
		},
		{
			Name: "default locale specified but no message file provided",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/nolocaleoekpmoecnnnilnnbdlolhkhi/1.89.1/manifest.json",
			},
			WantErr: extracttest.ContainsErrStr{Str: "could not extract locale info"},
		},
		{
			Name: "default locale specified but no message file provided in xpi",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/notexistlocale.xpi",
			},
			WantErr: extracttest.ContainsErrStr{Str: "could not extract locale info"},
		},
		{
			Name: "locale specified for Chrome",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/ghbmnnjooekpmoecnnnilnnbdlolhkhi/1.89.1/manifest.json",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "ghbmnnjooekpmoecnnnilnnbdlolhkhi",
					Version:  "1.89.1",
					PURLType: purl.TypeGeneric,
					Metadata: &Metadata{
						AuthorEmail:          "docs-hosted-app-own@google.com",
						Description:          "Edit, create, and view your documents, spreadsheets, and presentations — all without internet access.",
						HostPermissions:      []string{"https://docs.google.com/*", "https://drive.google.com/*"},
						ManifestVersion:      3,
						MinimumChromeVersion: "88",
						Name:                 "Google Docs Offline",
						Permissions:          []string{"alarms", "storage", "unlimitedStorage", "offscreen"},
						UpdateURL:            "https://clients2.google.com/service/update2/crx",
					},
				},
			},
		},
		{
			Name: "locale specified for Edge",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/dhoenijjpgpeimemopealfcbiecgceod/5.25.4_0/manifest.json",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "dhoenijjpgpeimemopealfcbiecgceod",
					Version:  "5.25.4",
					PURLType: purl.TypeGeneric,
					Metadata: &Metadata{
						Description:     "ChatGPT, DeepSeek, Gemini, Claude, Grok all in one AI sidebar, for AI search, read, and write.",
						HostPermissions: []string{"https://*.openai.com/", "<all_urls>"},
						ManifestVersion: 3,
						Name:            "Sider: AI sidebar with all models",
						Permissions:     []string{"storage", "cookies", "contextMenus", "scripting", "activeTab", "unlimitedStorage", "tabs", "sidePanel", "offscreen", "alarms", "declarativeNetRequest"},
						UpdateURL:       "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
					},
				},
			},
		},
		{
			Name: "locale specified for Firefox",
			InputConfig: extracttest.ScanInputMockConfig{
				Path: "testdata/foxyproxy@eric.h.jung.xpi",
			},
			WantPackages: []*extractor.Package{
				{
					Name:     "foxyproxy@eric.h.jung",
					Version:  "9.2",
					PURLType: purl.TypeGeneric,
					Metadata: &Metadata{
						Description:          "Easy to use advanced Proxy Management tool for everyone",
						HostPermissions:      []string{"<all_urls>"},
						ManifestVersion:      3,
						Author:               "Eric Jung",
						MinimumChromeVersion: "108",
						Name:                 "FoxyProxy",
						Permissions:          []string{"contextMenus", "downloads", "notifications", "proxy", "storage", "tabs", "webRequest", "webRequestAuthProvider"},
					},
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.Name, func(t *testing.T) {
			extr, err := New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("New failed: %v", err)
			}

			scanInput := extracttest.GenerateScanInputMock(t, tt.InputConfig)
			defer extracttest.CloseTestScanInput(t, scanInput)

			got, err := extr.Extract(t.Context(), &scanInput)

			if diff := cmp.Diff(tt.WantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("%s.Extract(%q) error diff (-want +got):\n%s", extr.Name(), tt.InputConfig.Path, diff)
				return
			}

			if diff := cmp.Diff(tt.WantPackages, got.Packages, cmpopts.SortSlices(extracttest.PackageCmpLess)); diff != "" {
				t.Errorf("%s.Extract(%q) diff (-want +got):\n%s", extr.Name(), tt.InputConfig.Path, diff)
			}
		})
	}
}

func TestExtractor_ExtractMacOSBrowserFixtures(t *testing.T) {
	// Synthetic manifest shared by the Brave, Thorium, Chrome, Chromium and Edge
	// scan paths. Those paths contain spaces, so the bytes live in testdata and
	// the scan path is supplied separately.
	manifest, err := os.ReadFile("testdata/fixture-manifest.json")
	if err != nil {
		t.Fatalf("read fixture manifest: %v", err)
	}

	const fixtureID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	paths := []string{
		"fixture/Library/Application Support/BraveSoftware/Brave-Browser/Default/Extensions/" + fixtureID + "/1.0/manifest.json",
		"fixture/Library/Application Support/Thorium/Default/Extensions/" + fixtureID + "/1.0/manifest.json",
		"fixture/Library/Application Support/BraveSoftware/Brave-Browser/Profile 1/Extensions/" + fixtureID + "/1.0/manifest.json",
		"fixture/Library/Application Support/Thorium/Profile 1/Extensions/" + fixtureID + "/1.0/manifest.json",
		"fixture/Library/Application Support/Google/Chrome/Default/Extensions/" + fixtureID + "/1.0/manifest.json",
		"fixture/Library/Application Support/Chromium/Default/Extensions/" + fixtureID + "/1.0/manifest.json",
		"fixture/Library/Application Support/Microsoft Edge/Default/Extensions/" + fixtureID + "/1.0/manifest.json",
		"fixture/Library/Application Support/Microsoft Edge/Profile 1/Extensions/" + fixtureID + "/1.0/manifest.json",
	}

	extr, err := New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatalf("New failed: %v", err)
	}

	want := []*extractor.Package{{
		Name:     fixtureID,
		Version:  "1.0",
		PURLType: purl.TypeGeneric,
		Metadata: &Metadata{
			Name:            "Fixture",
			ManifestVersion: 3,
		},
	}}

	for _, path := range paths {
		t.Run(path, func(t *testing.T) {
			if !fileRequired(path, "darwin") {
				t.Fatalf("FileRequired(%s) = false, want true", path)
			}
			got, err := extr.Extract(t.Context(), &filesystem.ScanInput{
				Path:   path,
				Reader: strings.NewReader(string(manifest)),
			})
			if err != nil {
				t.Fatalf("Extract(%s) unexpected error: %v", path, err)
			}
			if diff := cmp.Diff(want, got.Packages, cmpopts.SortSlices(extracttest.PackageCmpLess)); diff != "" {
				t.Errorf("Extract(%s) diff (-want +got):\n%s", path, diff)
			}
		})
	}
}
