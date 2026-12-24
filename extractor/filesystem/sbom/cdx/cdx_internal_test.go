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

package cdx

import (
	"testing"

	"github.com/google/osv-scalibr/purl"
)

func TestStripGemPlatform(t *testing.T) {
	tests := []struct {
		name       string
		version    string
		qualifiers purl.Qualifiers
		want       string
	}{
		{name: "no_suffix", version: "1.19.3", want: "1.19.3"},
		{name: "linux_gnu", version: "1.19.3-x86_64-linux-gnu", want: "1.19.3"},
		{name: "linux_musl", version: "1.19.3-aarch64-linux-musl", want: "1.19.3"},
		{name: "linux_eabihf", version: "1.19.3-armv7l-linux-eabihf", want: "1.19.3"},
		{name: "darwin", version: "1.19.3-arm64-darwin", want: "1.19.3"},
		{name: "darwin_version", version: "1.19.3-x86_64-darwin-19", want: "1.19.3"},
		{name: "mingw_ucrt", version: "1.19.3-x64-mingw-ucrt", want: "1.19.3"},
		{name: "mingw32", version: "1.19.3-x86-mingw32", want: "1.19.3"},
		{name: "mswin", version: "1.19.3-x86-mswin32-60", want: "1.19.3"},
		{name: "java", version: "1.19.3-java", want: "1.19.3"},
		{name: "java_version", version: "1.19.3-universal-java-11", want: "1.19.3"},
		{name: "freebsd", version: "1.19.3-x86_64-freebsd-13", want: "1.19.3"},
		{name: "solaris", version: "1.19.3-sparc-solaris-2.10", want: "1.19.3"},
		{name: "wasi", version: "1.19.3-wasm32-wasi", want: "1.19.3"},
		{name: "unknown_os", version: "1.19.3-x86_64-unknown", want: "1.19.3"},
		{name: "prerelease_with_platform", version: "1.0.0.rc1-x86_64-linux", want: "1.0.0.rc1"},
		{name: "prerelease_rc", version: "3.0.0-rc.1", want: "3.0.0-rc.1"},
		{name: "prerelease_beta", version: "4.0.0-beta.2", want: "4.0.0-beta.2"},
		{name: "prerelease_pre", version: "1.0.0-pre", want: "1.0.0-pre"},
		{name: "prerelease_alpha_1", version: "2.0.0-alpha-1", want: "2.0.0-alpha-1"},
		{name: "prerelease_snapshot", version: "1.0.0-SNAPSHOT", want: "1.0.0-SNAPSHOT"},
		{name: "os_version_without_cpu", version: "1.0.0-darwin-9", want: "1.0.0-darwin-9"},
		{name: "unknown_without_cpu", version: "1.0.0-unknown", want: "1.0.0-unknown"},
		{
			name:       "platform_qualifier",
			version:    "1.17.0-x86_64-haiku",
			qualifiers: purl.QualifiersFromMap(map[string]string{"platform": "x86_64-haiku"}),
			want:       "1.17.0",
		},
		{
			name:       "platform_qualifier_not_in_version",
			version:    "3.0.0-rc.1",
			qualifiers: purl.QualifiersFromMap(map[string]string{"platform": "java"}),
			want:       "3.0.0-rc.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := stripGemPlatform(tt.version, tt.qualifiers); got != tt.want {
				t.Errorf("stripGemPlatform(%q, %v) = %q, want %q", tt.version, tt.qualifiers, got, tt.want)
			}
		})
	}
}
