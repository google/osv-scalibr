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
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	// Legacy format: prefix + 20 chars.
	runnerTokenLegacy = "glrt-AbCdEfGhIjKlMnOpQrSt"
	// Routable format with a valid CRC32, generated with GitLab's algorithm.
	runnerTokenRoutable             = "glrt-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCnQ6Mwp1OjQT.01.1c0n9m8nc"
	runnerTokenRoutableRegistration = "glrtr-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCnQ6Mwp1OjQT.01.1c194mqn5"
	runnerTokenRoutableOther        = "glrt-c2NhbGlici10ZXN0aW5nMmM6MQpnOjUKbzoxCnQ6Mgp1OjkT.01.1c1f87s2v"
)

func TestRunnerAuthTokenDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewRunnerAuthTokenDetector(),
		"https://gitlab.com\ntoken = "+runnerTokenLegacy,
		gitlab.RunnerAuthToken{Token: runnerTokenLegacy, Hostname: "gitlab.com"},
	)
}

func TestRunnerAuthTokenDetectorAcceptance_Routable(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewRunnerAuthTokenDetector(),
		runnerTokenRoutableRegistration,
		gitlab.RunnerAuthToken{Token: runnerTokenRoutableRegistration},
	)
}

func TestRunnerAuthTokenDetector(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "legacy_token_with_hostname",
			input: "https://gitlab.com\ntoken = " + runnerTokenLegacy,
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: runnerTokenLegacy, Hostname: "gitlab.com"},
			},
		},
		{
			name:  "legacy_token_without_hostname",
			input: "token: glrt-W6xaS96Cxzb87K5XsdAh",
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: "glrt-W6xaS96Cxzb87K5XsdAh"},
			},
		},
		{
			name:  "legacy_token_with_partition_prefix",
			input: "token: glrt-t1_W6xaS96Cxzb87K5XsdAh",
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: "glrt-t1_W6xaS96Cxzb87K5XsdAh"},
			},
		},
		{
			name:  "legacy_registration_token",
			input: "token: glrtr-W6xaS96Cxzb87K5XsdAh",
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: "glrtr-W6xaS96Cxzb87K5XsdAh"},
			},
		},
		{
			name:  "legacy_token_with_underscores_and_dashes",
			input: "https://gitlab.company.com\nglrt-k3tx_ycYvssk_8FLU-Hj",
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: "glrt-k3tx_ycYvssk_8FLU-Hj", Hostname: "gitlab.company.com"},
			},
		},
		{
			name:  "routable_token",
			input: "https://gitlab.example.com\n" + runnerTokenRoutable,
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: runnerTokenRoutable, Hostname: "gitlab.example.com"},
			},
		},
		{
			name:  "routable_registration_token",
			input: "token = \"" + runnerTokenRoutableRegistration + "\"",
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: runnerTokenRoutableRegistration},
			},
		},
		{
			name: "token_in_config_file",
			input: `[[runners]]
  url = "https://gitlab.example.org"
  token = "` + runnerTokenRoutable + `"
  executor = "docker"`,
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: runnerTokenRoutable, Hostname: "gitlab.example.org"},
			},
		},
		{
			name: "multiple_tokens_different_hostnames",
			input: "https://gitlab.com\n" + runnerTokenRoutable +
				"\n\nhttps://gitlab.example.com\n" + runnerTokenRoutableOther,
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: runnerTokenRoutable, Hostname: "gitlab.com"},
				gitlab.RunnerAuthToken{Token: runnerTokenRoutableOther, Hostname: "gitlab.example.com"},
			},
		},
		{
			name:  "token_in_environment_variable",
			input: "GITLAB_RUNNER_TOKEN=glrt-EnvVarToken123456789",
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: "glrt-EnvVarToken123456789"},
			},
		},
		{
			name:  "hostname_with_port",
			input: "http://localhost:8080\n" + runnerTokenLegacy,
			want: []veles.Secret{
				gitlab.RunnerAuthToken{Token: runnerTokenLegacy, Hostname: "localhost:8080"},
			},
		},
		{
			name:  "no_token",
			input: "https://gitlab.com\nsome random text without a token",
		},
		{
			name:  "legacy_token_too_short",
			input: "glrt-AbCdEfGhIjKlMnOpQrS",
		},
		{
			name:  "legacy_token_too_long",
			input: "glrt-AbCdEfGhIjKlMnOpQrStU",
		},
		{
			name:  "token_preceded_by_word_character",
			input: "xglrt-AbCdEfGhIjKlMnOpQrSt",
		},
		{
			name:  "routable_token_with_invalid_crc",
			input: "glrt-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCnQ6Mwp1OjQT.01.1c0n9m8nd",
		},
		{
			name:  "routable_token_with_wrong_prefix_for_crc",
			input: "glrtr-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCnQ6Mwp1OjQT.01.1c0n9m8nc",
		},
		{
			name:  "wrong_prefix",
			input: "glpat-AbCdEfGhIjKlMnOpQrSt",
		},
		{
			name:  "bare_partition_prefixed_token_without_glrt_prefix",
			input: "t1_W6xaS96Cxzb87K5XsdAh",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := gitlab.NewRunnerAuthTokenDetector()
			got, _ := d.Detect([]byte(tc.input))
			if diff := cmp.Diff(tc.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s", diff)
			}
		})
	}
}
