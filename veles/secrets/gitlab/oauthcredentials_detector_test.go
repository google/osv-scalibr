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
	detectorTestClientID     = "7cc3b68623aea7061fa0bdec36277b8b3d0c9d954d7ab26eba59043bbc92f1cb"
	detectorTestClientSecret = "gloas-ad9759989d85669d5c4f64a2f0f94b63668888bb548973043074d0fb4c9bcc36"
)

func TestOAuthCredentialsDetectorAcceptance(t *testing.T) {
	t.Run("full_credentials", func(t *testing.T) {
		velestest.AcceptDetector(
			t,
			gitlab.NewOAuthCredentialsDetector(),
			"client_id: "+detectorTestClientID+"\nclient_secret: "+detectorTestClientSecret+"\nurl: https://gitlab.com",
			gitlab.OAuthCredentials{
				ClientID:     detectorTestClientID,
				ClientSecret: detectorTestClientSecret,
				Hostname:     "https://gitlab.com",
			},
		)
	})
	t.Run("client_secret_only", func(t *testing.T) {
		velestest.AcceptDetector(
			t,
			gitlab.NewOAuthCredentialsDetector(),
			detectorTestClientSecret,
			gitlab.OAuthCredentials{ClientSecret: detectorTestClientSecret},
		)
	})
}

func TestOAuthCredentialsDetector(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name: "all_fields",
			input: `
				client_id: ` + detectorTestClientID + `
				client_secret: ` + detectorTestClientSecret + `
				https://gitlab.com
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "https://gitlab.com",
				},
			},
		},
		{
			name: "self_hosted_instance_with_port",
			input: `
				client_id=` + detectorTestClientID + `
				client_secret=` + detectorTestClientSecret + `
				https://gitlab.example.com:8443
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "https://gitlab.example.com:8443",
				},
			},
		},
		{
			name: "omniauth_yaml_app_id",
			input: `
				- { name: 'gitlab',
				    app_id: '` + detectorTestClientID + `',
				    app_secret: '` + detectorTestClientSecret + `',
				    args: { client_options: { site: 'https://gitlab.example.com' } } }
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "https://gitlab.example.com",
				},
			},
		},
		{
			name: "omniauth_ruby_hash_rocket_app_id",
			input: `
				{ name: 'gitlab',
				  'app_id' => '` + detectorTestClientID + `',
				  :app_secret => '` + detectorTestClientSecret + `',
				  args: { client_options: { site: 'https://gitlab.example.com' } } }
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "https://gitlab.example.com",
				},
			},
		},
		{
			name: "env_vars_and_json_application_id",
			input: `{"GITLAB_APPLICATION_ID": "` + detectorTestClientID + `", "GITLAB_SECRET": "` +
				detectorTestClientSecret + `", "GITLAB_URL": "http://localhost:8080"}`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "http://localhost:8080",
				},
			},
		},
		{
			name: "secret_with_full_gitlab_charset",
			input: "client_id: " + detectorTestClientID + "\nclient_secret: gloas-" +
				"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-0123456789\nhttps://gitlab.com",
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: "gloas-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-0123456789",
					Hostname:     "https://gitlab.com",
				},
			},
		},
		{
			name: "multiple_credentials",
			input: `
				client_id: ` + detectorTestClientID + `
				client_secret: ` + detectorTestClientSecret + `
				https://gitlab.com
				client_id: 1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
				client_secret: gloas-1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
				https://gitlab.example.com
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "https://gitlab.com",
				},
				gitlab.OAuthCredentials{
					ClientID:     "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
					ClientSecret: "gloas-1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
					Hostname:     "https://gitlab.example.com",
				},
			},
		},
		{
			name: "without_hostname_defaults_to_empty_hostname",
			input: `
				client_id: ` + detectorTestClientID + `
				client_secret: ` + detectorTestClientSecret + `
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
				},
			},
		},
		{
			name: "self_hosted_instance_on_any_domain",
			input: `
				gitlab_url: https://code.test.com
				client_id: ` + detectorTestClientID + `
				client_secret: ` + detectorTestClientSecret + `
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "https://code.test.com",
				},
			},
		},
		{
			name: "two_apps_sharing_one_url",
			input: `
				url: https://code.test.com
				client_id: ` + detectorTestClientID + `
				client_secret: ` + detectorTestClientSecret + `
				client_id: 1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
				client_secret: gloas-1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "https://code.test.com",
				},
				gitlab.OAuthCredentials{
					ClientID:     "1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
					ClientSecret: "gloas-1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef",
					Hostname:     "https://code.test.com",
				},
			},
		},
		{
			name: "client_id_only_is_not_reported",
			input: `
				client_id: ` + detectorTestClientID + `
			`,
			want: nil,
		},
		{
			name: "client_secret_only",
			input: `
				some random text
				` + detectorTestClientSecret + `
				more text
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{ClientSecret: detectorTestClientSecret},
			},
		},
		{
			name: "unlabeled_hex_is_not_a_client_id",
			input: `
				sha256: ` + detectorTestClientID + `
				client_secret: ` + detectorTestClientSecret + `
				https://gitlab.com
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{ClientSecret: detectorTestClientSecret},
			},
		},
		{
			name: "client_id_wrong_length",
			input: `
				client_id: 7cc3b68623aea7061fa0bdec36277b8b3d0c9d954d7ab26eba59043bbc92f
				client_secret: ` + detectorTestClientSecret + `
				https://gitlab.com
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{ClientSecret: detectorTestClientSecret},
			},
		},
		{
			name: "client_id_too_long",
			input: `
				client_id: ` + detectorTestClientID + `0
				client_secret: ` + detectorTestClientSecret + `
				https://gitlab.com
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{ClientSecret: detectorTestClientSecret},
			},
		},
		{
			name: "wrong_prefix",
			input: `
				client_id: ` + detectorTestClientID + `
				client_secret: glpat-ad9759989d85669d5c4f64a2f0f94b63668888bb548973043074d0fb4c9bcc36
				https://gitlab.com
			`,
			want: nil,
		},
		{
			name:  "secret_too_short",
			input: "client_secret: " + detectorTestClientSecret[:len(detectorTestClientSecret)-1],
			want:  nil,
		},
		{
			name:  "secret_too_long",
			input: "client_secret: " + detectorTestClientSecret + "a",
			want:  nil,
		},
		{
			name:  "secret_with_invalid_character",
			input: "client_secret: " + detectorTestClientSecret[:len(detectorTestClientSecret)-1] + ".",
			want:  nil,
		},
		{
			name:  "secret_preceded_by_word_character",
			input: "client_secret: x" + detectorTestClientSecret,
			want:  nil,
		},
		{
			name:  "no_secrets_in_plain_text",
			input: "This is just some random text without any secrets.\nNothing to see here.",
			want:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := veles.NewDetectionEngine([]veles.Detector{gitlab.NewOAuthCredentialsDetector()})
			if err != nil {
				t.Fatalf("veles.NewDetectionEngine() error: %v", err)
			}
			got, err := e.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v", err)
			}
			if diff := cmp.Diff(tc.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s", diff)
			}
		})
	}
}
