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

package gitlab_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	// Legacy format: gldt- + 20 characters.
	deployTokenLegacy      = "gldt-RKEAEJLW8EAEXAizAiTO"
	otherDeployTokenLegacy = "gldt-xe4tXtyNKk9pKZ2Cv3GE"
	// Routable format with a valid CRC32 checksum.
	deployTokenRoutable = "gldt-l3jkV72Fgr7ZymcJIVT-hBc__TOR3D1f.01.0w1pspy2y"
	deployUsername      = "gitlab+deploy-token-1234567"
	deployRepoURL       = "https://gitlab.com/group/project.git"
)

func TestDeployTokenDetectorAcceptance(t *testing.T) {
	cases := []struct {
		name    string
		example string
		want    gitlab.DeployToken
	}{
		{
			name:    "routable",
			example: deployTokenRoutable,
			want:    gitlab.DeployToken{Token: deployTokenRoutable},
		},
		{
			name:    "legacy",
			example: deployTokenLegacy,
			want:    gitlab.DeployToken{Token: deployTokenLegacy},
		},
		{
			name:    "with_username_and_url",
			example: deployRepoURL + "\n" + deployUsername + "\n" + deployTokenLegacy,
			want: gitlab.DeployToken{
				Token:    deployTokenLegacy,
				Username: deployUsername,
				RepoURL:  deployRepoURL,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			velestest.AcceptDetector(t, gitlab.NewDeployTokenDetector(), tc.example, tc.want)
		})
	}
}

func TestDeployTokenDetector_truePositives(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{gitlab.NewDeployTokenDetector()})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "legacy_token",
			input: deployTokenLegacy,
			want:  []veles.Secret{gitlab.DeployToken{Token: deployTokenLegacy}},
		},
		{
			name:  "legacy_token_with_underscores",
			input: otherDeployTokenLegacy,
			want:  []veles.Secret{gitlab.DeployToken{Token: otherDeployTokenLegacy}},
		},
		{
			name:  "legacy_token_ending_with_hyphen",
			input: "token: gldt-aaaaaaaaaaaaaaaaaaa- ",
			want:  []veles.Secret{gitlab.DeployToken{Token: "gldt-aaaaaaaaaaaaaaaaaaa-"}},
		},
		{
			name:  "legacy_token_followed_by_period",
			input: "The token is " + deployTokenLegacy + ".",
			want:  []veles.Secret{gitlab.DeployToken{Token: deployTokenLegacy}},
		},
		{
			name:  "routable_token",
			input: "password: " + deployTokenRoutable,
			want:  []veles.Secret{gitlab.DeployToken{Token: deployTokenRoutable}},
		},
		{
			name:  "token_in_quotes",
			input: `{"token": "` + deployTokenLegacy + `"}`,
			want:  []veles.Secret{gitlab.DeployToken{Token: deployTokenLegacy}},
		},
		{
			name: "token_with_default_username_and_https_url",
			input: `
				url = ` + deployRepoURL + `
				username = ` + deployUsername + `
				password = ` + deployTokenLegacy + `
			`,
			want: []veles.Secret{gitlab.DeployToken{
				Token:    deployTokenLegacy,
				Username: deployUsername,
				RepoURL:  deployRepoURL,
			}},
		},
		{
			name: "routable_token_with_username_and_url",
			input: deployRepoURL + "\n" +
				deployUsername + "\n" +
				deployTokenRoutable,
			want: []veles.Secret{gitlab.DeployToken{
				Token:    deployTokenRoutable,
				Username: deployUsername,
				RepoURL:  deployRepoURL,
			}},
		},
		{
			name: "custom_username_and_nested_groups",
			input: `
				https://gitlab.example.com/org/backend/api-service.git
				username: deploy_user
				token: ` + deployTokenLegacy + `
			`,
			want: []veles.Secret{gitlab.DeployToken{
				Token:    deployTokenLegacy,
				Username: "deploy_user",
				RepoURL:  "https://gitlab.example.com/org/backend/api-service.git",
			}},
		},
		{
			name: "quoted_custom_username",
			input: `{
				"repo": "` + deployRepoURL + `",
				"login": "my.deployer",
				"token": "` + deployTokenLegacy + `"
			}`,
			want: []veles.Secret{gitlab.DeployToken{
				Token:    deployTokenLegacy,
				Username: "my.deployer",
				RepoURL:  deployRepoURL,
			}},
		},
		{
			name: "scp_style_ssh_url",
			input: `
				git@gitlab.com:mygroup/myproject.git
				user=` + deployUsername + `
				` + deployTokenLegacy,
			want: []veles.Secret{gitlab.DeployToken{
				Token:    deployTokenLegacy,
				Username: deployUsername,
				RepoURL:  "git@gitlab.com:mygroup/myproject.git",
			}},
		},
		{
			name: "ssh_url_with_port",
			input: `
				ssh://git@gitlab.example.com:2222/group/project.git
				` + deployUsername + `
				` + deployTokenLegacy,
			want: []veles.Secret{gitlab.DeployToken{
				Token:    deployTokenLegacy,
				Username: deployUsername,
				RepoURL:  "ssh://git@gitlab.example.com:2222/group/project.git",
			}},
		},
		{
			name: "token_with_username_but_no_url",
			input: `
				username = ` + deployUsername + `
				password = ` + deployTokenLegacy,
			want: []veles.Secret{gitlab.DeployToken{Token: deployTokenLegacy}},
		},
		{
			name: "url_without_project_is_ignored",
			input: `
				https://gitlab.com/repo.git
				` + deployUsername + `
				` + deployTokenLegacy,
			want: []veles.Secret{gitlab.DeployToken{Token: deployTokenLegacy}},
		},
		{
			name: "multiple_tuples",
			input: `
				https://gitlab.com/group1/project1.git
				gitlab+deploy-token-11111
				` + deployTokenLegacy + `
				` + strings.Repeat("\n", 100) + `
				https://gitlab.com/group2/project2.git
				gitlab+deploy-token-22222
				` + otherDeployTokenLegacy,
			want: []veles.Secret{
				gitlab.DeployToken{
					Token:    deployTokenLegacy,
					Username: "gitlab+deploy-token-11111",
					RepoURL:  "https://gitlab.com/group1/project1.git",
				},
				gitlab.DeployToken{
					Token:    otherDeployTokenLegacy,
					Username: "gitlab+deploy-token-22222",
					RepoURL:  "https://gitlab.com/group2/project2.git",
				},
			},
		},
		{
			name:  "multiple_lone_tokens",
			input: deployTokenLegacy + "\n" + otherDeployTokenLegacy,
			want: []veles.Secret{
				gitlab.DeployToken{Token: deployTokenLegacy},
				gitlab.DeployToken{Token: otherDeployTokenLegacy},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v, want nil", err)
			}
			if diff := cmp.Diff(tc.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestDeployTokenDetector_trueNegatives(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{gitlab.NewDeployTokenDetector()})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
	}{
		{
			name:  "empty_input",
			input: "",
		},
		{
			name:  "legacy_token_too_short",
			input: deployTokenLegacy[:len(deployTokenLegacy)-1],
		},
		{
			name:  "legacy_token_too_long",
			input: deployTokenLegacy + "a",
		},
		{
			name:  "invalid_character",
			input: "gldt-RKEAEJLW8EAEXAizAi!h",
		},
		{
			name:  "wrong_prefix",
			input: "glcbt-RKEAEJLW8EAEXAizAiTO",
		},
		{
			name:  "uppercase_prefix",
			input: "GLDT-RKEAEJLW8EAEXAizAiTO",
		},
		{
			name:  "prefix_inside_word",
			input: "xgldt-RKEAEJLW8EAEXAizAiTO",
		},
		{
			name:  "routable_token_with_bad_checksum",
			input: deployTokenRoutable[:len(deployTokenRoutable)-1] + "z",
		},
		{
			name:  "username_and_url_without_token",
			input: deployRepoURL + "\n" + deployUsername,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v, want nil", err)
			}
			if diff := cmp.Diff([]veles.Secret(nil), got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s", diff)
			}
		})
	}
}
