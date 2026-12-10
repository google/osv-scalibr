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
	ffDetectorTestToken    = "glffct-KH5TUFTqs5ysYsDxPz24"
	ffDetectorTestEndpoint = "https://gitlab.com/api/v4/feature_flags/unleash/79858780"
)

func TestFeatureFlagsClientTokenDetectorAcceptance(t *testing.T) {
	t.Run("token_and_endpoint", func(t *testing.T) {
		velestest.AcceptDetector(
			t,
			gitlab.NewFeatureFlagsClientTokenDetector(),
			ffDetectorTestToken+"\nurl: "+ffDetectorTestEndpoint,
			gitlab.FeatureFlagsClientToken{
				Token:    ffDetectorTestToken,
				Endpoint: ffDetectorTestEndpoint,
			},
		)
	})
	t.Run("token_only", func(t *testing.T) {
		velestest.AcceptDetector(
			t,
			gitlab.NewFeatureFlagsClientTokenDetector(),
			ffDetectorTestToken,
			gitlab.FeatureFlagsClientToken{Token: ffDetectorTestToken},
		)
	})
}

func TestFeatureFlagsClientTokenDetector(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name: "token_with_endpoint",
			input: `
				url = ` + ffDetectorTestEndpoint + `
				token = ` + ffDetectorTestToken + `
			`,
			want: []veles.Secret{
				gitlab.FeatureFlagsClientToken{
					Token:    ffDetectorTestToken,
					Endpoint: ffDetectorTestEndpoint,
				},
			},
		},
		{
			name: "self_hosted_endpoint_with_port",
			input: `
				endpoint: https://gitlab.example.com:8443/api/v4/feature_flags/unleash/12345678
				instance_id: glffct-wwGhXf4qa_VYq7oHC7Xy
			`,
			want: []veles.Secret{
				gitlab.FeatureFlagsClientToken{
					Token:    "glffct-wwGhXf4qa_VYq7oHC7Xy",
					Endpoint: "https://gitlab.example.com:8443/api/v4/feature_flags/unleash/12345678",
				},
			},
		},
		{
			name: "multiple_tokens_with_endpoints",
			input: `
				# Production
				https://gitlab.com/api/v4/feature_flags/unleash/79858780
				glffct-KH5TUFTqs5ysYsDxPz24

				# Staging
				https://gitlab.example.com/api/v4/feature_flags/unleash/99999999
				glffct-bmqmsS3RJHVjkN98sqCy
			`,
			want: []veles.Secret{
				gitlab.FeatureFlagsClientToken{
					Token:    "glffct-KH5TUFTqs5ysYsDxPz24",
					Endpoint: "https://gitlab.com/api/v4/feature_flags/unleash/79858780",
				},
				gitlab.FeatureFlagsClientToken{
					Token:    "glffct-bmqmsS3RJHVjkN98sqCy",
					Endpoint: "https://gitlab.example.com/api/v4/feature_flags/unleash/99999999",
				},
			},
		},
		{
			name: "token_with_underscore_and_hyphen",
			input: `
				token: glffct-z4xqKDj_ndxrvmn-D6By
				endpoint: https://gitlab.com/api/v4/feature_flags/unleash/11111111
			`,
			want: []veles.Secret{
				gitlab.FeatureFlagsClientToken{
					Token:    "glffct-z4xqKDj_ndxrvmn-D6By",
					Endpoint: "https://gitlab.com/api/v4/feature_flags/unleash/11111111",
				},
			},
		},
		{
			name: "token_in_go_code",
			input: `
				unleash.WithUrl("https://gitlab.com/api/v4/feature_flags/unleash/79858780"),
				unleash.WithInstanceId("glffct-KH5TUFTqs5ysYsDxPz24"),
			`,
			want: []veles.Secret{
				gitlab.FeatureFlagsClientToken{
					Token:    ffDetectorTestToken,
					Endpoint: ffDetectorTestEndpoint,
				},
			},
		},
		{
			name:  "token_only_without_endpoint",
			input: "client_token = " + ffDetectorTestToken,
			want: []veles.Secret{
				gitlab.FeatureFlagsClientToken{Token: ffDetectorTestToken},
			},
		},
		{
			name: "endpoint_url_with_trailing_path",
			input: `
				url: https://gitlab.com/api/v4/feature_flags/unleash/79858780/client/features
				token: ` + ffDetectorTestToken + `
			`,
			want: []veles.Secret{
				gitlab.FeatureFlagsClientToken{
					Token:    ffDetectorTestToken,
					Endpoint: ffDetectorTestEndpoint,
				},
			},
		},
		{
			name: "non_unleash_url_is_ignored",
			input: `
				url: https://gitlab.com/api/v4/projects/79858780
				token: ` + ffDetectorTestToken + `
			`,
			want: []veles.Secret{
				gitlab.FeatureFlagsClientToken{Token: ffDetectorTestToken},
			},
		},
		{
			name:  "token_too_short",
			input: "token = glffct-short\nendpoint = " + ffDetectorTestEndpoint,
			want:  nil,
		},
		{
			name:  "token_one_char_short",
			input: "token = " + ffDetectorTestToken[:len(ffDetectorTestToken)-1],
			want:  nil,
		},
		{
			name:  "token_too_long",
			input: "token = " + ffDetectorTestToken + "a",
			want:  nil,
		},
		{
			name:  "token_preceded_by_word_character",
			input: "token = x" + ffDetectorTestToken,
			want:  nil,
		},
		{
			name:  "invalid_prefix",
			input: "token = glpat-KH5TUFTqs5ysYsDxPz24\nendpoint = " + ffDetectorTestEndpoint,
			want:  nil,
		},
		{
			name:  "endpoint_only_no_token",
			input: "endpoint = " + ffDetectorTestEndpoint,
			want:  nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, err := veles.NewDetectionEngine([]veles.Detector{gitlab.NewFeatureFlagsClientTokenDetector()})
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
