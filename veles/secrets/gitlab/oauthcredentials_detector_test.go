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
	"slices"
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
	t.Run("full_credentials_url_first", func(t *testing.T) {
		velestest.AcceptDetector(
			t,
			gitlab.NewOAuthCredentialsDetector(),
			"url: https://gitlab.com\nclient_id: "+detectorTestClientID+"\nclient_secret: "+detectorTestClientSecret,
			gitlab.OAuthCredentials{
				ClientID:     detectorTestClientID,
				ClientSecret: detectorTestClientSecret,
				Hostname:     "https://gitlab.com",
			},
		)
	})
	t.Run("full_credentials_url_between", func(t *testing.T) {
		velestest.AcceptDetector(
			t,
			gitlab.NewOAuthCredentialsDetector(),
			"client_id: "+detectorTestClientID+"\nurl: https://gitlab.com\nclient_secret: "+detectorTestClientSecret,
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
				url: https://gitlab.com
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
				gitlab_url=https://gitlab.example.com:8443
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
				detectorTestClientSecret + `", "GITLAB_URL": "https://gitlab.example.com:8443"}`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "https://gitlab.example.com:8443",
				},
			},
		},
		{
			name: "secret_with_full_gitlab_charset",
			input: "client_id: " + detectorTestClientID + "\nclient_secret: gloas-" +
				"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_-0123456789\nurl: https://gitlab.com",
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
				url: https://gitlab.com
				client_id: 1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
				client_secret: gloas-1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef
				url: https://gitlab.example.com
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
			name: "prefixed_gitlab_host_env_var",
			input: `
				OAUTH_GITLAB_HOST=https://code.test.com
				OAUTH_GITLAB_CLIENT_ID=` + detectorTestClientID + `
				OAUTH_GITLAB_CLIENT_SECRET=` + detectorTestClientSecret + `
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
			name: "endpoint_keyword",
			input: `
				endpoint: https://code.test.com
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
			name: "base_url_keyword",
			input: `
				base_url = "https://code.test.com"
				client_id = "` + detectorTestClientID + `"
				client_secret = "` + detectorTestClientSecret + `"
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
			name: "instance_keyword",
			input: `
				instance: https://code.test.com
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
			name: "ignores_bare_and_unrelated_urls",
			input: `
				# http://www.apache.org/licenses/LICENSE-2.0
				# https://docs.example.com/gitlab-oauth
				# See the gitlab site https://docs.example.com
				client_id: ` + detectorTestClientID + `
				client_secret: ` + detectorTestClientSecret + `
				redirect_uri: https://app.example.com/callback
				redirect_url: https://app.example.com/callback
				callback_url: https://app.example.com/callback
				callback-url: https://app.example.com/callback
				callbackUrl: https://app.example.com/callback
				GITLAB_REDIRECT_URL: https://app.example.com/callback
				GITLAB_CALLBACK_URL: https://app.example.com/callback
				APP_URL: https://app.example.com
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
				},
			},
		},
		{
			name: "ignores_callback_url_when_instance_url_present",
			input: `
				gitlab_url: https://code.test.com
				client_id: ` + detectorTestClientID + `
				callback_url: https://app.example.com/callback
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
			name: "ignores_plaintext_http_instance_url",
			input: `
				GITLAB_URL=http://gitlab.example.com
				url: http://localhost:8080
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
			name: "url_between_client_id_and_client_secret",
			input: `
				client_id: ` + detectorTestClientID + `
				url: https://code.test.com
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
			name: "url_between_client_secret_and_client_id_with_matching_hex",
			input: `
				client_secret: gloas-` + detectorTestClientID + `
				url: https://code.test.com
				client_id: ` + detectorTestClientID + `
			`,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: "gloas-" + detectorTestClientID,
					Hostname:     "https://code.test.com",
				},
			},
		},
		{
			name: "url_between_pair_preferred_over_outside_url",
			input: "url: https://outside.example.com\n" +
				"client_id: " + detectorTestClientID +
				strings.Repeat(" ", 50) +
				"url: https://inside.example.com" +
				strings.Repeat(" ", 50) +
				"client_secret: " + detectorTestClientSecret,
			want: []veles.Secret{
				gitlab.OAuthCredentials{
					ClientID:     detectorTestClientID,
					ClientSecret: detectorTestClientSecret,
					Hostname:     "https://inside.example.com",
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

func TestOAuthCredentialsDetectorChunkBoundary(t *testing.T) {
	d := gitlab.NewOAuthCredentialsDetector()
	retainLen := d.MaxSecretLen()
	readLen := 2 * retainLen
	// With the first read filling readLen+retainLen bytes, DetectionEngine's
	// first cutoff is (readLen + retainLen) - MaxSecretLen() == readLen.
	cutoff := int(readLen)
	wideGap := strings.Repeat(" ", 9*veles.KiB)
	tail := strings.Repeat(" ", int(retainLen)+100)
	want := gitlab.OAuthCredentials{
		ClientID:     detectorTestClientID,
		ClientSecret: detectorTestClientSecret,
		Hostname:     "https://code.test.com",
	}

	e, err := veles.NewDetectionEngine(
		[]veles.Detector{d},
		veles.WithReadLen(readLen),
		veles.WithRetainLen(retainLen),
	)
	if err != nil {
		t.Fatalf("veles.NewDetectionEngine() error: %v", err)
	}

	t.Run("url_after_wide_pair_starting_before_cutoff", func(t *testing.T) {
		input := strings.Repeat(" ", cutoff-10) +
			detectorTestClientSecret + wideGap +
			"client_id: " + detectorTestClientID + wideGap +
			"url: https://code.test.com" + tail
		got, err := e.Detect(t.Context(), strings.NewReader(input))
		if err != nil {
			t.Fatalf("Detect() error: %v", err)
		}
		if diff := cmp.Diff([]veles.Secret{want}, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("Detect() diff (-want +got):\n%s", diff)
		}
	})

	t.Run("url_after_wide_pair_straddling_first_read", func(t *testing.T) {
		input := strings.Repeat(" ", cutoff+5*veles.KiB) +
			detectorTestClientSecret + wideGap +
			"client_id: " + detectorTestClientID + wideGap +
			"url: https://code.test.com" + tail
		got, err := e.Detect(t.Context(), strings.NewReader(input))
		if err != nil {
			t.Fatalf("Detect() error: %v", err)
		}
		if diff := cmp.Diff([]veles.Secret{want}, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("Detect() diff (-want +got):\n%s", diff)
		}
	})

	// When the URL precedes the cutoff and the pair follows it, the left chunk
	// must keep the full credential (with Hostname). DetectionEngine slices off
	// bytes before the cutoff for the next chunk, so a stateless detector also
	// emits a second copy without Hostname; check that the full secret is found.
	for _, tc := range []struct {
		name string
		gap  string
	}{
		{name: "url_before_pair_across_cutoff", gap: strings.Repeat(" ", 40)},
		{name: "url_before_wide_pair_across_cutoff", gap: wideGap},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := strings.Repeat(" ", cutoff-50) +
				"url: https://code.test.com" + tc.gap +
				"client_id: " + detectorTestClientID + tc.gap +
				detectorTestClientSecret + tail
			got, err := e.Detect(t.Context(), strings.NewReader(input))
			if err != nil {
				t.Fatalf("Detect() error: %v", err)
			}
			if !slices.Contains(got, veles.Secret(want)) {
				t.Errorf("Detect() = %+v, want to contain %+v", got, want)
			}
		})
	}
}
