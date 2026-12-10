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

package gitlabrunnerconfig_test

import (
	"runtime"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor/filesystem/secrets/gitlabrunnerconfig"
	"github.com/google/osv-scalibr/extractor/filesystem/simplefileapi"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/location"
	"github.com/google/osv-scalibr/testing/extracttest"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

func TestFileRequired(t *testing.T) {
	tests := []struct {
		name      string
		path      string
		isWindows bool
		want      bool
	}{
		{name: "empty_path", path: "", want: false},
		{name: "etc_gitlab_runner", path: "/etc/gitlab-runner/config.toml", want: true},
		{name: "relative_path", path: "etc/gitlab-runner/config.toml", want: true},
		{name: "uppercase", path: "/etc/gitlab-runner/CONFIG.TOML", want: true},
		{name: "home_dir", path: "/home/user/.gitlab-runner/config.toml", want: true},
		{name: "not_in_gitlab_runner_dir", path: "/etc/config.toml", want: false},
		{name: "other_filename", path: "/etc/gitlab-runner/other.toml", want: false},
		{name: "suffixed_filename", path: "/etc/gitlab-runner/myconfig.toml", want: false},
		{name: "backup_file", path: "/etc/gitlab-runner/config.toml.backup", want: false},
		{name: "random_file", path: "/home/user/document.txt", want: false},
		{name: "windows", path: `C:\GitLab-Runner\config.toml`, isWindows: true, want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.isWindows && runtime.GOOS != "windows" {
				t.Skipf("Skipping test %q for %q", t.Name(), runtime.GOOS)
			}
			e, err := gitlabrunnerconfig.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("gitlabrunnerconfig.New() error: %v", err)
			}
			if got := e.FileRequired(simplefileapi.New(tt.path, nil)); got != tt.want {
				t.Errorf("FileRequired(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func TestExtract(t *testing.T) {
	tests := []struct {
		name        string
		path        string
		wantSecrets []*inventory.Secret
	}{
		{
			name: "legacy_token",
			path: "legacy_token.toml",
			wantSecrets: []*inventory.Secret{{
				Secret: gitlab.RunnerAuthToken{
					Token:    "glrt-AbCdEfGhIjKlMnOpQrSt",
					Hostname: "gitlab.com",
				},
				Location: location.FromPath("legacy_token.toml"),
			}},
		},
		{
			name: "routable_token_self_hosted",
			path: "routable_token.toml",
			wantSecrets: []*inventory.Secret{{
				Secret: gitlab.RunnerAuthToken{
					Token:    "glrt-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCnQ6Mwp1OjQT.01.1c0n9m8nc",
					Hostname: "git.company.internal.com",
				},
				Location: location.FromPath("routable_token.toml"),
			}},
		},
		{
			name: "registration_token",
			path: "registration_token.toml",
			wantSecrets: []*inventory.Secret{{
				Secret: gitlab.RunnerAuthToken{
					Token:    "glrtr-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCnQ6Mwp1OjQT.01.1c194mqn5",
					Hostname: "gitlab.example.com",
				},
				Location: location.FromPath("registration_token.toml"),
			}},
		},
		{
			name: "no_token",
			path: "no_token.toml",
		},
		{
			name: "empty",
			path: "empty.toml",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e, err := gitlabrunnerconfig.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("gitlabrunnerconfig.New() error: %v", err)
			}

			scanInput := extracttest.GenerateScanInputMock(t, extracttest.ScanInputMockConfig{
				Path:         tt.path,
				FakeScanRoot: "testdata",
			})
			defer extracttest.CloseTestScanInput(t, scanInput)

			got, err := e.Extract(t.Context(), &scanInput)
			if err != nil {
				t.Fatalf("Extract(%q) error: %v", tt.path, err)
			}
			want := inventory.Inventory{Secrets: tt.wantSecrets}
			if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Extract(%q) diff (-want +got):\n%s", tt.path, diff)
			}
		})
	}
}
