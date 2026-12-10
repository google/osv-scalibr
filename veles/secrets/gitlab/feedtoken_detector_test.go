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
	testFeedToken1 = "glft-Ua8LJQoqMt3YjhW-UqxV"
	testFeedToken2 = "glft-SkQDaK_81q7wB2G-Ze-Z"
	testFeedToken3 = "glft-dVtnfc2zBubZH1saymzz"
	// testRoutableFeedToken and testRoutableFeedToken2 were generated like
	// GitLab's RoutableToken generator, with a valid CRC32.
	testRoutableFeedToken  = "glft-AGBisJ52a3PR9sJRRYJCjGM6MQpvOjEKdTo5aXgN.01.141ivr1lx"
	testRoutableFeedToken2 = "glft-BfYFmMlb4yNC6b6RAV_tKm86MQp1OjJuOWMK.01.101nwm2v8"
	// testPathFeedToken is a path-specific feed token:
	// `glft-<HMAC-SHA256 hex>-<user ID>`.
	testPathFeedToken = "glft-f4e7fb8c55853a18e7248a2b7e335428b0a30c784e57037db70f040b418300bc-12345"
)

func TestFeedTokenDetectorAcceptance(t *testing.T) {
	d := gitlab.NewFeedTokenDetector()
	cases := []struct {
		name   string
		input  string
		secret veles.Secret
	}{
		{
			name:  "token_with_gitlab_com",
			input: testFeedToken1 + "\nhttps://gitlab.com",
			secret: gitlab.FeedToken{
				Token:    testFeedToken1,
				Hostname: "gitlab.com",
			},
		},
		{
			name:  "token_with_custom_hostname",
			input: testFeedToken2 + "\nhttps://gitlab.example.com",
			secret: gitlab.FeedToken{
				Token:    testFeedToken2,
				Hostname: "gitlab.example.com",
			},
		},
		{
			name:  "token_in_url",
			input: "https://gitlab.com/dashboard/projects.atom?feed_token=" + testFeedToken3,
			secret: gitlab.FeedToken{
				Token:    testFeedToken3,
				Hostname: "gitlab.com",
			},
		},
		{
			name:  "routable_token_with_gitlab_com",
			input: testRoutableFeedToken + "\nhttps://gitlab.com",
			secret: gitlab.FeedToken{
				Token:    testRoutableFeedToken,
				Hostname: "gitlab.com",
			},
		},
		{
			name:  "path_specific_token_in_feed_url",
			input: "https://gitlab.example.com/dashboard/projects.atom?feed_token=" + testPathFeedToken,
			secret: gitlab.FeedToken{
				Token:    testPathFeedToken,
				Hostname: "gitlab.example.com",
			},
		},
		{
			name:  "token_without_hostname",
			input: testFeedToken1,
			secret: gitlab.FeedToken{
				Token:    testFeedToken1,
				Hostname: "",
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			velestest.AcceptDetector(
				t,
				d,
				tc.input,
				tc.secret,
			)
		})
	}
}

func TestFeedTokenDetector_FindSecrets(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name: "valid_token_with_gitlab_com",
			input: `
				GITLAB_FEED_TOKEN=glft-Ua8LJQoqMt3YjhW-UqxV
				GITLAB_URL=https://gitlab.com
			`,
			want: []veles.Secret{
				gitlab.FeedToken{
					Token:    "glft-Ua8LJQoqMt3YjhW-UqxV",
					Hostname: "gitlab.com",
				},
			},
		},
		{
			name: "valid_token_with_custom_hostname",
			input: `
				feed_token: glft-SkQDaK_81q7wB2G-Ze-Z
				gitlab_url: https://gitlab.example.com
			`,
			want: []veles.Secret{
				gitlab.FeedToken{
					Token:    "glft-SkQDaK_81q7wB2G-Ze-Z",
					Hostname: "gitlab.example.com",
				},
			},
		},
		{
			name: "valid_token_in_url",
			input: `
				curl -L https://gitlab.com/dashboard/projects.atom?feed_token=glft-dVtnfc2zBubZH1saymzz
			`,
			want: []veles.Secret{
				gitlab.FeedToken{
					Token:    "glft-dVtnfc2zBubZH1saymzz",
					Hostname: "gitlab.com",
				},
			},
		},
		{
			name: "valid_token_with_self_hosted",
			input: `
				https://git.company.org/dashboard/projects.atom?feed_token=glft-Ua8LJQoqMt3YjhW-UqxV
			`,
			want: []veles.Secret{
				gitlab.FeedToken{
					Token:    "glft-Ua8LJQoqMt3YjhW-UqxV",
					Hostname: "git.company.org",
				},
			},
		},
		{
			name: "token_without_hostname_defaults_to_gitlab_com",
			input: `
				FEED_TOKEN=glft-SkQDaK_81q7wB2G-Ze-Z
			`,
			want: []veles.Secret{
				gitlab.FeedToken{
					Token:    "glft-SkQDaK_81q7wB2G-Ze-Z",
					Hostname: "",
				},
			},
		},
		{
			name: "multiple_tokens_with_different_hostnames",
			input: `
				token1: glft-Ua8LJQoqMt3YjhW-UqxV
				url1: https://gitlab.com
				token2: glft-SkQDaK_81q7wB2G-Ze-Z
				url2: https://gitlab.example.com
			`,
			want: []veles.Secret{
				gitlab.FeedToken{
					Token:    "glft-Ua8LJQoqMt3YjhW-UqxV",
					Hostname: "gitlab.com",
				},
				gitlab.FeedToken{
					Token:    "glft-SkQDaK_81q7wB2G-Ze-Z",
					Hostname: "gitlab.example.com",
				},
			},
		},
		{
			name: "token_in_json",
			input: `
				{"feed_token": "glft-dVtnfc2zBubZH1saymzz", "gitlab_url": "https://gitlab.com"}
			`,
			want: []veles.Secret{
				gitlab.FeedToken{
					Token:    "glft-dVtnfc2zBubZH1saymzz",
					Hostname: "gitlab.com",
				},
			},
		},
		{
			name: "invalid_token_too_short",
			input: `
				glft-short123
			`,
			want: nil,
		},
		{
			name: "invalid_token_too_long",
			input: `
				glft-Ua8LJQoqMt3YjhW-UqxVextra
			`,
			want: nil,
		},
		{
			name:  "invalid_token_followed_by_hyphen",
			input: "glft-Ua8LJQoqMt3YjhW-UqxV-",
			want:  nil,
		},
		{
			name:  "invalid_prefix_inside_word",
			input: "xglft-Ua8LJQoqMt3YjhW-UqxV",
			want:  nil,
		},
		{
			name:  "routable_token",
			input: "FEED_TOKEN=" + testRoutableFeedToken,
			want: []veles.Secret{
				gitlab.FeedToken{Token: testRoutableFeedToken},
			},
		},
		{
			name:  "routable_token_in_url_with_hostname",
			input: "https://gitlab.com/dashboard/issues.atom?feed_token=" + testRoutableFeedToken2 + "&state=opened",
			want: []veles.Secret{
				gitlab.FeedToken{Token: testRoutableFeedToken2, Hostname: "gitlab.com"},
			},
		},
		{
			name:  "two_routable_tokens_on_separate_lines",
			input: testRoutableFeedToken + "\n" + testRoutableFeedToken2,
			want: []veles.Secret{
				gitlab.FeedToken{Token: testRoutableFeedToken},
				gitlab.FeedToken{Token: testRoutableFeedToken2},
			},
		},
		{
			name:  "routable_token_with_wrong_crc",
			input: "glft-AGBisJ52a3PR9sJRRYJCjGM6MQpvOjEKdTo5aXgN.01.141ivr1ly",
			want:  nil,
		},
		{
			name:  "routable_token_too_short_payload",
			input: "glft-AGBisJ52a3PR9sJRRYJCjG.01.0q1ivr1lx",
			want:  nil,
		},
		{
			name:  "routable_token_followed_by_token_char",
			input: testRoutableFeedToken + "x",
			want:  nil,
		},
		{
			name:  "path_specific_token",
			input: "url: https://gitlab.example.com/-/calendar.ics?feed_token=" + testPathFeedToken + "&project_id=7",
			want: []veles.Secret{
				gitlab.FeedToken{Token: testPathFeedToken, Hostname: "gitlab.example.com"},
			},
		},
		{
			name:  "path_specific_token_at_end_of_sentence",
			input: "token is " + testPathFeedToken + ".",
			want: []veles.Secret{
				gitlab.FeedToken{Token: testPathFeedToken},
			},
		},
		{
			name:  "path_specific_token_with_63_hex",
			input: "glft-f4e7fb8c55853a18e7248a2b7e335428b0a30c784e57037db70f040b418300b-12345",
			want:  nil,
		},
		{
			name:  "path_specific_token_with_uppercase_hex",
			input: "glft-F4E7FB8C55853A18E7248A2B7E335428B0A30C784E57037DB70F040B418300BC-12345",
			want:  nil,
		},
		{
			name:  "path_specific_token_without_user_id",
			input: "glft-f4e7fb8c55853a18e7248a2b7e335428b0a30c784e57037db70f040b418300bc-",
			want:  nil,
		},
		{
			name:  "path_specific_token_followed_by_letters",
			input: testPathFeedToken + "abc",
			want:  nil,
		},
		{
			name:  "token_ending_with_hyphen",
			input: "FEED_TOKEN=glft-SkQDaK_81q7wB2G-Zeq-",
			want: []veles.Secret{
				gitlab.FeedToken{Token: "glft-SkQDaK_81q7wB2G-Zeq-"},
			},
		},
		{
			name: "invalid_wrong_prefix",
			input: `
				glpt-Ua8LJQoqMt3YjhW-UqxV
			`,
			want: nil,
		},
		{
			name: "token_with_http_url",
			input: `
				http://gitlab.internal.net/dashboard/projects.atom?feed_token=glft-Ua8LJQoqMt3YjhW-UqxV
			`,
			want: []veles.Secret{
				gitlab.FeedToken{
					Token:    "glft-Ua8LJQoqMt3YjhW-UqxV",
					Hostname: "gitlab.internal.net",
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			engine, err := veles.NewDetectionEngine(
				[]veles.Detector{gitlab.NewFeedTokenDetector()},
			)
			if err != nil {
				t.Fatal(err)
			}
			got, err := engine.Detect(t.Context(), strings.NewReader(tt.input))
			if err != nil {
				t.Errorf("Detect() error: %v, want nil", err)
			}
			if diff := cmp.Diff(tt.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
