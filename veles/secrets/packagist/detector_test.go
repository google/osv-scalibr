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

package packagist_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/packagist"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	// Test API Key with 28 hex chars (minimum based on actual format)
	testAPIKeyMin = "packagist_ack_aaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	// Test API Key with 32 hex chars (maximum based on actual format)
	testAPIKeyMax = "packagist_ack_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	// Test API Key with 28 hex chars (realistic example)
	testAPIKeyMid = "packagist_ack_7432cdc05ea3f83037723ff56638"

	// Test API Secret with 64 hex chars (minimum)
	testAPISecretMin = "packagist_acs_cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
	// Test API Secret with 96 hex chars (maximum)
	testAPISecretMax = "packagist_acs_dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
	// Test API Secret with 80 hex chars (realistic example)
	testAPISecretMid = "packagist_acs_d3caf3a8039266d1b93cc91352d1571b24e39b14e0feb4e7fc1c73c3e8417e60d99c18bd"

	// Test User update token with 68 hex chars
	testUserUpdateToken = "packagist_uut_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123"
)

func TestAPIKeyDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		packagist.NewAPISecretDetector(),
		testAPIKeyMid,
		packagist.APIKey{Key: testAPIKeyMid},
		velestest.WithBackToBack(),
		velestest.WithPad('z'),
	)
}

func TestAPISecretDetectorAcceptance(t *testing.T) {
	// Since NewAPISecretDetector now uses pair detection, we need both key and secret
	input := testAPIKeyMid + " " + testAPISecretMid
	velestest.AcceptDetector(
		t,
		packagist.NewAPISecretDetector(),
		input,
		packagist.APISecret{Secret: testAPISecretMid, Key: testAPIKeyMid},
		// Note: WithBackToBack() is not used because pair detection has different behavior
		// for back-to-back patterns (it may match multiple pairs differently)
		velestest.WithPad('z'),
	)
}

// TestAPIKeyDetector tests for cases where we expect the APISecretDetector
// to find or not find Packagist API Keys (when no secret is present).
func TestAPIKeyDetector(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{packagist.NewAPISecretDetector()})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "simple_matching_string_min",
			input: testAPIKeyMin,
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMin},
			},
		},
		{
			name:  "simple_matching_string_max",
			input: testAPIKeyMax,
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMax},
			},
		},
		{
			name:  "match_at_end_of_string",
			input: `PACKAGIST_API_KEY=` + testAPIKeyMid,
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMid},
			},
		},
		{
			name:  "match_in_middle_of_string",
			input: `PACKAGIST_API_KEY="` + testAPIKeyMid + `"`,
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMid},
			},
		},
		{
			name:  "multiple_matches",
			input: testAPIKeyMin + " " + testAPIKeyMax,
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMin},
				packagist.APIKey{Key: testAPIKeyMax},
			},
		},
		{
			name: "larger_input_containing_key",
			input: `
:test_api_key: packagist_ack_invalid
:packagist_api_key: ` + testAPIKeyMid + ` 
		`,
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMid},
			},
		},
		{
			name:  "potential_match_with_extra_characters",
			input: testAPIKeyMid + `_extra`,
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMid},
			},
		},
		{
			name:  "empty_input",
			input: "",
			want:  nil,
		},
		{
			name:  "wrong_prefix",
			input: `packagist_acs_aaaaaaaaaaaaaaaaaaaaaaaaaaaa`,
			want:  nil,
		},
		{
			name:  "too_short",
			input: `packagist_ack_aaaaaaaaaaaaaaaaaaaaaaaaa`, // 27 chars, need 28+
			want:  nil,
		},
		{
			name:  "invalid_characters_uppercase",
			input: `packagist_ack_AAAAAAAAAAAAAAAAAAAAAAAAAAAA`,
			want:  nil,
		},
		{
			name:  "invalid_characters_special",
			input: `packagist_ack_!!!!!!!!!!!!!!!!!!!!!!!!!!!!`,
			want:  nil,
		},
		{
			name:  "missing_underscore",
			input: `packagistackaaaaaaaaaaaaaaaaaaaaaaaaaaaa`,
			want:  nil,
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

// TestAPISecretDetector tests for cases where we expect the APISecretDetector
// to find or not find Packagist API Secrets (when paired with keys).
func TestAPISecretDetector(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{packagist.NewAPISecretDetector()})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "simple_matching_pair_min",
			input: testAPIKeyMin + " " + testAPISecretMin,
			want: []veles.Secret{
				packagist.APISecret{Secret: testAPISecretMin, Key: testAPIKeyMin},
			},
		},
		{
			name:  "simple_matching_pair_max",
			input: testAPIKeyMax + " " + testAPISecretMax,
			want: []veles.Secret{
				packagist.APISecret{Secret: testAPISecretMax, Key: testAPIKeyMax},
			},
		},
		{
			name:  "pair_at_end_of_string",
			input: `PACKAGIST_API_KEY=` + testAPIKeyMid + ` PACKAGIST_API_SECRET=` + testAPISecretMid,
			want: []veles.Secret{
				packagist.APISecret{Secret: testAPISecretMid, Key: testAPIKeyMid},
			},
		},
		{
			name:  "pair_in_middle_of_string",
			input: `config: "PACKAGIST_API_KEY=` + testAPIKeyMid + ` PACKAGIST_API_SECRET=` + testAPISecretMid + `"`,
			want: []veles.Secret{
				packagist.APISecret{Secret: testAPISecretMid, Key: testAPIKeyMid},
			},
		},
		{
			name:  "multiple_pairs",
			input: testAPIKeyMin + " " + testAPISecretMin + " " + testAPIKeyMax + " " + testAPISecretMax,
			want: []veles.Secret{
				packagist.APISecret{Secret: testAPISecretMin, Key: testAPIKeyMin},
				packagist.APISecret{Secret: testAPISecretMax, Key: testAPIKeyMax},
			},
		},
		{
			name: "larger_input_containing_pair",
			input: fmt.Sprintf(`
:test_api_key: packagist_ack_invalid
:packagist_api_key: %s 
:packagist_api_secret: %s
		`, testAPIKeyMid, testAPISecretMid),
			want: []veles.Secret{
				packagist.APISecret{Secret: testAPISecretMid, Key: testAPIKeyMid},
			},
		},
		{
			name:  "empty_input",
			input: "",
			want:  nil,
		},
		{
			name:  "only_secret_no_key",
			input: testAPISecretMid, // Pair detector requires both
			want:  nil,
		},
		{
			name:  "only_key_no_secret",
			input: testAPIKeyMid, // FromPartialPair returns APIKey when only key is found
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMid},
			},
		},
		{
			name:  "wrong_prefix",
			input: testAPIKeyMid + " packagist_ack_cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMid},
				packagist.APIKey{Key: "packagist_ack_cccccccccccccccccccccccccccccccc"},
			},
		},
		{
			name:  "secret_too_short",
			input: testAPIKeyMid + " packagist_acs_ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", // 63 chars, need 64+
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMid},
			},
		},
		{
			name:  "invalid_characters_uppercase",
			input: testAPIKeyMid + " packagist_acs_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMid},
			},
		},
		{
			name:  "invalid_characters_special",
			input: testAPIKeyMid + " packagist_acs_@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@",
			want: []veles.Secret{
				packagist.APIKey{Key: testAPIKeyMid},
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

// TestAPISecretDetector_BothFound tests that when both key and secret are found together,
// the detector creates an APISecret with the Key field populated.
func TestAPISecretDetector_BothFound(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{packagist.NewAPISecretDetector()})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "key_and_secret_on_same_line",
			input: testAPIKeyMid + " " + testAPISecretMid,
			want: []veles.Secret{
				packagist.APISecret{
					Secret: testAPISecretMid,
					Key:    testAPIKeyMid,
				},
			},
		},
		{
			name: "key_and_secret_on_different_lines",
			input: fmt.Sprintf(`PACKAGIST_API_KEY=%s
PACKAGIST_API_SECRET=%s`, testAPIKeyMid, testAPISecretMid),
			want: []veles.Secret{
				packagist.APISecret{
					Secret: testAPISecretMid,
					Key:    testAPIKeyMid,
				},
			},
		},
		{
			name: "multiple_pairs",
			input: fmt.Sprintf(`%s %s
%s %s`, testAPIKeyMin, testAPISecretMin, testAPIKeyMax, testAPISecretMax),
			want: []veles.Secret{
				packagist.APISecret{
					Secret: testAPISecretMin,
					Key:    testAPIKeyMin,
				},
				packagist.APISecret{
					Secret: testAPISecretMax,
					Key:    testAPIKeyMax,
				},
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

// TestAPISecretDetector_OnlySecret tests that when only the secret is found,
// the pair detector does not match (it requires both).
func TestAPISecretDetector_OnlySecret(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{packagist.NewAPISecretDetector()})
	if err != nil {
		t.Fatal(err)
	}

	input := testAPISecretMid
	got, err := engine.Detect(t.Context(), strings.NewReader(input))
	if err != nil {
		t.Errorf("Detect() error: %v, want nil", err)
	}
	if len(got) != 0 {
		t.Errorf("Detect() found %d secrets, want 0 (pair detector requires both key and secret)", len(got))
	}
}

// TestAPISecretDetector_OnlyKey tests that when only the key is found,
// FromPartialPair returns an APIKey.
func TestAPISecretDetector_OnlyKey(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{packagist.NewAPISecretDetector()})
	if err != nil {
		t.Fatal(err)
	}

	input := testAPIKeyMid
	got, err := engine.Detect(t.Context(), strings.NewReader(input))
	if err != nil {
		t.Errorf("Detect() error: %v, want nil", err)
	}

	want := []veles.Secret{
		packagist.APIKey{Key: testAPIKeyMid},
	}

	if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("Detect() diff (-want +got):\n%s", diff)
	}
}

// TestAPISecretDetector_SecretAndKey tests that when the APISecretDetector is used,
// we get APISecret when both key and secret are present together.
func TestAPISecretDetector_SecretAndKey(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{
		packagist.NewAPISecretDetector(),
	})
	if err != nil {
		t.Fatal(err)
	}

	input := fmt.Sprintf(`PACKAGIST_API_KEY=%s
PACKAGIST_API_SECRET=%s`, testAPIKeyMid, testAPISecretMid)

	got, err := engine.Detect(t.Context(), strings.NewReader(input))
	if err != nil {
		t.Errorf("Detect() error: %v, want nil", err)
	}

	// We expect 1 secret:
	// APISecret (Key=testAPIKeyMid) from FromPair (when both key and secret are found together)
	want := []veles.Secret{
		packagist.APISecret{Secret: testAPISecretMid, Key: testAPIKeyMid},
	}

	if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
		t.Errorf("Detect() diff (-want +got):\n%s", diff)
	}
}

// TestUserUpdateTokenDetector tests that a partial match is only reported
// for the token, never for a username or repo URL found without one.
func TestUserUpdateTokenDetector(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{
		packagist.NewUserUpdateTokenDetector(),
	})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "token_username_and_repo_url",
			input: "username: alice\ntoken: " + testUserUpdateToken + "\nurl: https://repo.packagist.com/acme/\n",
			want: []veles.Secret{
				packagist.UserUpdateToken{
					Token:    testUserUpdateToken,
					Username: "alice",
					RepoURL:  "https://repo.packagist.com/acme/",
				},
			},
		},
		{
			name:  "token_only",
			input: "token: " + testUserUpdateToken + "\n",
			want: []veles.Secret{
				packagist.UserUpdateToken{Token: testUserUpdateToken},
			},
		},
		{
			name:  "username_and_repo_url_without_token",
			input: "username: alice\nurl: https://repo.packagist.com/acme/\n",
			want:  nil,
		},
		{
			name:  "python_source",
			input: "def greet(name: str) -> str:\n    return \"Hello \" + name\n",
			want:  nil,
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
