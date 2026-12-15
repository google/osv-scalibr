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
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	// Fake tokens generated the same way GitLab does: base36 of a random
	// 128-bit number.
	mailTokenTestKey      = "glimt-ba46rns3m4xh3v1521on8tlc9"
	otherMailTokenTestKey = "glimt-cv7rqgcrjgnhkw3wo9bm8qf4n"
	shortMailTokenTestKey = "glimt-yw8x2zminm02grjxr5zle1y"
)

func TestMailTokenDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewMailTokenDetector(),
		mailTokenTestKey,
		gitlab.MailToken{Token: mailTokenTestKey},
	)
}

// TestMailTokenDetector_truePositives tests for cases where we know the
// Detector will find GitLab Incoming Email Tokens.
func TestMailTokenDetector_truePositives(t *testing.T) {
	engine, err := veles.NewDetectionEngine(
		[]veles.Detector{gitlab.NewMailTokenDetector()},
	)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{{
		name:  "simple_matching_string",
		input: mailTokenTestKey,
		want:  []veles.Secret{gitlab.MailToken{Token: mailTokenTestKey}},
	}, {
		name:  "shorter_token",
		input: shortMailTokenTestKey,
		want:  []veles.Secret{gitlab.MailToken{Token: shortMailTokenTestKey}},
	}, {
		name:  "token_24_chars",
		input: "glimt-pu01pb8zcr9kop7l81e2iorr",
		want: []veles.Secret{
			gitlab.MailToken{Token: "glimt-pu01pb8zcr9kop7l81e2iorr"},
		},
	}, {
		name:  "env_variable",
		input: "GITLAB_INCOMING_EMAIL_TOKEN=" + mailTokenTestKey,
		want:  []veles.Secret{gitlab.MailToken{Token: mailTokenTestKey}},
	}, {
		name:  "yaml_config",
		input: "incoming_email:\n  token: " + mailTokenTestKey + "\n",
		want:  []veles.Secret{gitlab.MailToken{Token: mailTokenTestKey}},
	}, {
		name:  "json",
		input: `{"incoming_email_token": "` + mailTokenTestKey + `"}`,
		want:  []veles.Secret{gitlab.MailToken{Token: mailTokenTestKey}},
	}, {
		name:  "email_address",
		input: "incoming+" + mailTokenTestKey + "-issue@gitlab.example.com",
		want:  []veles.Secret{gitlab.MailToken{Token: mailTokenTestKey}},
	}, {
		name:  "match_in_middle_of_string",
		input: `token="` + mailTokenTestKey + `"`,
		want:  []veles.Secret{gitlab.MailToken{Token: mailTokenTestKey}},
	}, {
		name:  "multiple_distinct_matches",
		input: mailTokenTestKey + "\n" + otherMailTokenTestKey,
		want: []veles.Secret{
			gitlab.MailToken{Token: mailTokenTestKey},
			gitlab.MailToken{Token: otherMailTokenTestKey},
		},
	}, {
		name: "larger_input_containing_token",
		input: fmt.Sprintf(`
:test_config_key: test_config_value
:incoming_email_token: %s
:another_test_config_key: another_test_config_value
`, mailTokenTestKey),
		want: []veles.Secret{gitlab.MailToken{Token: mailTokenTestKey}},
	}}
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

// TestMailTokenDetector_trueNegatives tests for cases where we know the
// Detector will not find a GitLab Incoming Email Token.
func TestMailTokenDetector_trueNegatives(t *testing.T) {
	engine, err := veles.NewDetectionEngine(
		[]veles.Detector{gitlab.NewMailTokenDetector()},
	)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{{
		name:  "empty_input",
		input: "",
	}, {
		name:  "prefix_only",
		input: "glimt-",
	}, {
		name:  "too_short",
		input: "glimt-short123",
	}, {
		name:  "too_long",
		input: mailTokenTestKey + "abc",
	}, {
		name:  "uppercase_characters",
		input: "glimt-BA46RNS3M4XH3V1521ON8TLC9",
	}, {
		name:  "invalid_character",
		input: "glimt-ba46rns3m4xh3v15_1on8tlc9",
	}, {
		name:  "wrong_prefix",
		input: "glidt-ba46rns3m4xh3v1521on8tlc9",
	}, {
		name:  "prefix_inside_word",
		input: "xglimt-ba46rns3m4xh3v1521on8tlc9",
	}}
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
