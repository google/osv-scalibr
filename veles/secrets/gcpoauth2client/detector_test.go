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

package gcpoauth2client_test

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/gcpoauth2client"
	"github.com/google/osv-scalibr/veles/velestest"
)

func TestDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gcpoauth2client.NewDetector(),
		`123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com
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`,
		gcpoauth2client.Credentials{
			ID:     "123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com",
			Secret: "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",
		},
	)
}

func TestDetector_Detect(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{gcpoauth2client.NewDetector()})
	if err != nil {
		t.Fatal(err)
	}

	rawWebJSON := `{
  "web": {
    "client_id": "555666777888-webappclient.apps.googleusercontent.com",
    "client_secret": "GOCSPX-RealWorldExample123456789012",
    "redirect_uris": ["http://localhost:8080/callback"]
  }
}`
	rawLegacyJSON := `{
  "client_id": "123456789012-legacyclient.apps.googleusercontent.com",
  "client_secret": "AbCdEfGhIjKlMnOpQrStUvWx"
}`
	rawCompactJSON := `{"client_id":"123456789012-compactclient.apps.googleusercontent.com","client_secret":"GOCSPX-CompactSecret123456789012345"}`
	rawCRLFJSON := "{\r\n  \"client_id\": \"123456789012-crlfclient.apps.googleusercontent.com\",\r\n  \"client_secret\": \"GOCSPX-CRLFSecret123456789012345678\"\r\n}"
	oversizedLegacyJSON := `{"client_id":"123456789012-oversized.apps.googleusercontent.com","padding":"` + strings.Repeat("p", 4100) + `","client_secret":"AbCdEfGhIjKlMnOpQrStUvWx"}`
	oversizedB64JSON := `{"client_id":"123456789012-oversizedb64.apps.googleusercontent.com","padding":"` + strings.Repeat("q", 3200) + `","client_secret":"AbCdEfGhIjKlMnOpQrStUvWx"}`

	overlongID := "123456789012-" + strings.Repeat("a", 165) + ".apps.googleusercontent.com"

	tests := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		// --- Empty or invalid input ---
		{
			name:  "empty input",
			input: "",
			want:  nil,
		},
		{
			name:  "non-credential input",
			input: "Some random text",
			want:  nil,
		},
		{
			name:  "invalid client ID format - wrong domain",
			input: "123456789012-valid.example.com\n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",
			want:  nil,
		},
		{
			name:  "invalid client secret format - wrong prefix",
			input: "123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com\nWRONG-1mVwFTjGIXgs2BC2uHzksQi0HAK",
			want:  nil,
		},
		{
			name:  "invalid client secret format - too short",
			input: "123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com\nGOCSPX-short",
			want:  nil,
		},
		// --- Only client ID or Secret ---
		{
			name:  "client ID but no client secret",
			input: `app_id: 333333333333-standalone.apps.googleusercontent.com`,
			want:  nil,
		},
		{
			name:  "client secret but no client ID",
			input: `app_secret: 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`,
			want:  nil,
		},
		// --- Client ID variants ---
		{
			name: "default first-client ID without suffix",
			input: `123456789012.apps.googleusercontent.com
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`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "123456789012.apps.googleusercontent.com",
					Secret: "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",
				},
			},
		},
		{
			name: "short project number under 10 digits",
			input: `12345-shortproj.apps.googleusercontent.com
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`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "12345-shortproj.apps.googleusercontent.com",
					Secret: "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",
				},
			},
		},
		{
			name: "equals-padded client ID suffix",
			input: `123456789012-padded_suffix==.apps.googleusercontent.com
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`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "123456789012-padded_suffix==.apps.googleusercontent.com",
					Secret: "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",
				},
			},
		},
		{
			name: "project.googleusercontent.com domain",
			input: `123456789012-projclient.project.googleusercontent.com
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`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "123456789012-projclient.project.googleusercontent.com",
					Secret: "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",
				},
			},
		},
		// --- Negative boundaries ---
		{
			name: "client ID rejected with left alphanumeric boundary",
			input: `x123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com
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`,
			want: nil,
		},
		{
			name: "client ID rejected with left underscore boundary",
			input: `_123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com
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`,
			want: nil,
		},
		{
			name: "client ID rejected with left hyphen boundary",
			input: `-123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com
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`,
			want: nil,
		},
		{
			name: "client ID rejected with trailing dot boundary",
			input: `123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com.evil.com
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`,
			want: nil,
		},
		{
			name: "client ID rejected with trailing hyphen boundary",
			input: `123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com-extra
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`,
			want: nil,
		},
		{
			name: "client ID rejected with trailing underscore boundary",
			input: `123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com_extra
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`,
			want: nil,
		},
		{
			name: "client ID rejected with trailing alphanumeric boundary",
			input: `123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.comx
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`,
			want: nil,
		},
		{
			name: "client ID rejected when longer than 200 chars",
			input: overlongID + `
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`,
			want: nil,
		},
		{
			name: "client secret rejected with extra trailing char",
			input: `123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com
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X`,
			want: nil,
		},
		{
			name: "client secret rejected with adjacent left alphanumeric",
			input: `123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com
abcGOCSPX-1mVwFTjGIXgs2BC2uHzksQi0HAK1`,
			want: nil,
		},
		{
			name: "client secret rejected with adjacent left underscore",
			input: `123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com
_GOCSPX-1mVwFTjGIXgs2BC2uHzksQi0HAK1`,
			want: nil,
		},
		{
			name: "client secret rejected with adjacent left hyphen",
			input: `123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com
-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`,
			want: nil,
		},
		// --- Single Client ID and Secret in close proximity ---
		{
			name: "client_ID_and_secret_in_close_proximity",
			input: `123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com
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`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "123456789012-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com",
					Secret: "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",
				},
			},
		},
		{
			name: "valid_formats_mixed_with_invalid",
			input: `valid_id: 444444444444-valid.apps.googleusercontent.com
invalid_id: 123-invalid.example.com
valid_secret: GOCSPX-ValidSecret12345678901234567
invalid_secret: WRONG-InvalidSecret123456789012345`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "444444444444-valid.apps.googleusercontent.com",
					Secret: "GOCSPX-ValidSecret12345678901234567",
				},
			},
		},
		// --- Tier 1 JSON & base64 JSON ---
		{
			name: "flat JSON format",
			input: `{
				"client_id": "717762328687-iludtf96g1hinl76e4lc1b9a82g457nn.apps.googleusercontent.com",
				"client_secret": "GOCSPX-WebAppSecret9876543210ABCDEF"
			}`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "717762328687-iludtf96g1hinl76e4lc1b9a82g457nn.apps.googleusercontent.com",
					Secret: "GOCSPX-WebAppSecret9876543210ABCDEF",
				},
			},
		},
		{
			name: "client_secrets.json web shape",
			input: `{
  "web": {
    "client_id": "555666777888-webappclient.apps.googleusercontent.com",
    "project_id": "my-project-123",
    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
    "token_uri": "https://oauth2.googleapis.com/token",
    "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
    "client_secret": "GOCSPX-RealWorldExample123456789012",
    "redirect_uris": ["http://localhost:8080/callback"]
  }
}`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "555666777888-webappclient.apps.googleusercontent.com",
					Secret: "GOCSPX-RealWorldExample123456789012",
				},
			},
		},
		{
			name: "client_secrets.json installed shape",
			input: `{
  "installed": {
    "client_id": "555666777888-installedapp.apps.googleusercontent.com",
    "project_id": "my-project-456",
    "auth_uri": "https://accounts.google.com/o/oauth2/auth",
    "token_uri": "https://oauth2.googleapis.com/token",
    "client_secret": "GOCSPX-InstalledApp1234567890123456",
    "redirect_uris": ["http://localhost"]
  }
}`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "555666777888-installedapp.apps.googleusercontent.com",
					Secret: "GOCSPX-InstalledApp1234567890123456",
				},
			},
		},
		{
			name:  "JSON-escaped strings",
			input: `"{\"client_id\":\"555666777888-escaped.apps.googleusercontent.com\",\"client_secret\":\"GOCSPX-EscapedSecret123456789012345\"}"`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "555666777888-escaped.apps.googleusercontent.com",
					Secret: "GOCSPX-EscapedSecret123456789012345",
				},
			},
		},
		{
			name: "ADC authorized_user JSON shape",
			input: `{
  "account": "",
  "client_id": "764086051850-adcclient.apps.googleusercontent.com",
  "client_secret": "GOCSPX-AdcClientSecret1234567890123",
  "refresh_token": "example-refresh-token",
  "type": "authorized_user"
}`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "764086051850-adcclient.apps.googleusercontent.com",
					Secret: "GOCSPX-AdcClientSecret1234567890123",
				},
			},
		},
		{
			name:  "legacy 24-char secret inside JSON accepted",
			input: rawLegacyJSON,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "123456789012-legacyclient.apps.googleusercontent.com",
					Secret: "AbCdEfGhIjKlMnOpQrStUvWx",
				},
			},
		},
		{
			name: "legacy 24-char secret outside JSON rejected",
			input: `client_id: 123456789012-legacyclient.apps.googleusercontent.com
client_secret: AbCdEfGhIjKlMnOpQrStUvWx`,
			want: nil,
		},
		{
			name:  "base64-encoded JSON web object (ewog prefix)",
			input: base64.StdEncoding.EncodeToString([]byte(rawWebJSON)),
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "555666777888-webappclient.apps.googleusercontent.com",
					Secret: "GOCSPX-RealWorldExample123456789012",
				},
			},
		},
		{
			name:  "base64-encoded compact JSON (eyJ prefix)",
			input: base64.StdEncoding.EncodeToString([]byte(rawCompactJSON)),
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "123456789012-compactclient.apps.googleusercontent.com",
					Secret: "GOCSPX-CompactSecret123456789012345",
				},
			},
		},
		{
			name:  "base64-encoded CRLF JSON (ew0K prefix)",
			input: base64.StdEncoding.EncodeToString([]byte(rawCRLFJSON)),
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "123456789012-crlfclient.apps.googleusercontent.com",
					Secret: "GOCSPX-CRLFSecret123456789012345678",
				},
			},
		},
		{
			name:  "base64-encoded legacy JSON",
			input: base64.StdEncoding.EncodeToString([]byte(rawLegacyJSON)),
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "123456789012-legacyclient.apps.googleusercontent.com",
					Secret: "AbCdEfGhIjKlMnOpQrStUvWx",
				},
			},
		},
		{
			name: "adjacent JSON objects do not cross-pair",
			input: `{"client_id": "111111111111-first.apps.googleusercontent.com", "client_secret": "GOCSPX-FirstSecret12345678901234567"}
{"client_id": "222222222222-second.apps.googleusercontent.com", "client_secret": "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"}`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "111111111111-first.apps.googleusercontent.com",
					Secret: "GOCSPX-FirstSecret12345678901234567",
				},
				gcpoauth2client.Credentials{
					ID:     "222222222222-second.apps.googleusercontent.com",
					Secret: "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",
				},
			},
		},
		{
			name: "JSON object missing client_id does not pair with adjacent JSON object",
			input: `{"client_id": "111111111111-first.apps.googleusercontent.com", "client_secret": "GOCSPX-FirstSecret12345678901234567"}
{"client_secret": "AbCdEfGhIjKlMnOpQrStUvWx"}`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "111111111111-first.apps.googleusercontent.com",
					Secret: "GOCSPX-FirstSecret12345678901234567",
				},
			},
		},
		{
			name: "JSON object missing client_id with GOCSPX secret does not cross-pair with adjacent matched JSON object",
			input: `{"client_id": "111111111111-first.apps.googleusercontent.com", "client_secret": "GOCSPX-FirstSecret12345678901234567"}
{"client_secret": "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"}`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "111111111111-first.apps.googleusercontent.com",
					Secret: "GOCSPX-FirstSecret12345678901234567",
				},
			},
		},
		{
			name:  "oversized JSON object over 4096 bytes with legacy secret rejected",
			input: oversizedLegacyJSON,
			want:  nil,
		},
		{
			name:  "JSON object with invalid client_id rejected",
			input: `{"client_id": "not-a-valid-client-id.example.com", "client_secret": "AbCdEfGhIjKlMnOpQrStUvWx"}`,
			want:  nil,
		},
		{
			name:  "JSON object with invalid client_secret rejected",
			input: `{"client_id": "123456789012-valid.apps.googleusercontent.com", "client_secret": "too-short"}`,
			want:  nil,
		},
		{
			name:  "oversized base64 JSON over 4102 bytes rejected",
			input: base64.StdEncoding.EncodeToString([]byte(oversizedB64JSON)),
			want:  nil,
		},
		// --- Tier 2 proximity ---
		{
			name: "multiple pairs far apart - no pairing",
			input: `config_app1:
111111111111-first.apps.googleusercontent.com` + strings.Repeat("\nfiller line with random data", 500) + `
config_app2:
GOCSPX-FarAwaySecret123456789012345`,
			want: nil,
		},
		{
			name: "interleaved non-JSON ID1 ID2 S1 S2 detects pairs within maxDistance",
			input: `id1: 111111111111-first.apps.googleusercontent.com
id2: 222222222222-second.apps.googleusercontent.com
s1: GOCSPX-FirstSecret12345678901234567
s2: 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`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "111111111111-first.apps.googleusercontent.com",
					Secret: "GOCSPX-FirstSecret12345678901234567",
				},
				gcpoauth2client.Credentials{
					ID:     "111111111111-first.apps.googleusercontent.com",
					Secret: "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",
				},
				gcpoauth2client.Credentials{
					ID:     "222222222222-second.apps.googleusercontent.com",
					Secret: "GOCSPX-FirstSecret12345678901234567",
				},
				gcpoauth2client.Credentials{
					ID:     "222222222222-second.apps.googleusercontent.com",
					Secret: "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",
				},
			},
		},
		{
			name: "unrelated client ID does not shadow a valid pair",
			input: `real_id: 111111111111-real.apps.googleusercontent.com
unrelated_id: 222222222222-unrelated.apps.googleusercontent.com
real_secret: GOCSPX-SharedSecret1234567890123456`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "111111111111-real.apps.googleusercontent.com",
					Secret: "GOCSPX-SharedSecret1234567890123456",
				},
				gcpoauth2client.Credentials{
					ID:     "222222222222-unrelated.apps.googleusercontent.com",
					Secret: "GOCSPX-SharedSecret1234567890123456",
				},
			},
		},
		{
			name: "two-secret rotation emits both pairs",
			input: `client_id: 333333333333-rotating.apps.googleusercontent.com
old_secret: GOCSPX-FirstSecret12345678901234567
new_secret: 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`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "333333333333-rotating.apps.googleusercontent.com",
					Secret: "GOCSPX-FirstSecret12345678901234567",
				},
				gcpoauth2client.Credentials{
					ID:     "333333333333-rotating.apps.googleusercontent.com",
					Secret: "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",
				},
			},
		},
		// --- Deduplication ---
		{
			name: "same client ID repeated keeps single pair with closest ID",
			input: `first_occurrence: 123456789012-duplicate.apps.googleusercontent.com
some_other_data: random_value
second_occurrence: 123456789012-duplicate.apps.googleusercontent.com
secret: GOCSPX-DuplicateTest123456789012345`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "123456789012-duplicate.apps.googleusercontent.com",
					Secret: "GOCSPX-DuplicateTest123456789012345",
				},
			},
		},
		{
			name: "same client secret repeated after single ID deduplicates exact (ID, Secret, pos)",
			input: `id: 111111111111-unique.apps.googleusercontent.com
first_secret: GOCSPX-DuplicateSecret1234567890123
some_other_data: random_value
second_secret: GOCSPX-DuplicateSecret1234567890123`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "111111111111-unique.apps.googleusercontent.com",
					Secret: "GOCSPX-DuplicateSecret1234567890123",
				},
			},
		},
		{
			name: "repeated distinct ID S pairs emit each occurrence once without quadratic blowup",
			input: `111111111111-repeat.apps.googleusercontent.com GOCSPX-RepeatSecret1234567890123456
111111111111-repeat.apps.googleusercontent.com GOCSPX-RepeatSecret1234567890123456`,
			want: []veles.Secret{
				gcpoauth2client.Credentials{
					ID:     "111111111111-repeat.apps.googleusercontent.com",
					Secret: "GOCSPX-RepeatSecret1234567890123456",
				},
				gcpoauth2client.Credentials{
					ID:     "111111111111-repeat.apps.googleusercontent.com",
					Secret: "GOCSPX-RepeatSecret1234567890123456",
				},
			},
		},
	}

	for _, tc := range tests {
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

func TestDetector_PositionsAndDedup(t *testing.T) {
	d := gcpoauth2client.NewDetector()

	t.Run("tier1 JSON GOCSPX reports opening brace position", func(t *testing.T) {
		prefix := "config = "
		id := "123456789012-pos.apps.googleusercontent.com"
		secret := "GOCSPX-PositionSecret12345678901234"
		input := prefix + `{"client_id":"` + id + `","client_secret":"` + secret + `"}`
		gotSecrets, gotPos := d.Detect([]byte(input))
		wantSecrets := []veles.Secret{
			gcpoauth2client.Credentials{
				ID:     id,
				Secret: secret,
			},
		}
		if diff := cmp.Diff(wantSecrets, gotSecrets); diff != "" {
			t.Errorf("Detect() secrets diff (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]int{len(prefix)}, gotPos); diff != "" {
			t.Errorf("Detect() positions diff (-want +got):\n%s", diff)
		}
	})

	t.Run("tier1 JSON legacy secret reports opening brace position", func(t *testing.T) {
		prefix := "config = "
		obj := `{"client_id":"123456789012-legacypos.apps.googleusercontent.com","client_secret":"AbCdEfGhIjKlMnOpQrStUvWx"}`
		gotSecrets, gotPos := d.Detect([]byte(prefix + obj))
		wantSecrets := []veles.Secret{
			gcpoauth2client.Credentials{
				ID:     "123456789012-legacypos.apps.googleusercontent.com",
				Secret: "AbCdEfGhIjKlMnOpQrStUvWx",
			},
		}
		if diff := cmp.Diff(wantSecrets, gotSecrets); diff != "" {
			t.Errorf("Detect() secrets diff (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]int{len(prefix)}, gotPos); diff != "" {
			t.Errorf("Detect() positions diff (-want +got):\n%s", diff)
		}
	})

	t.Run("tier1 base64 reports base64 start position", func(t *testing.T) {
		prefix := "data: "
		obj := `{"client_id":"123456789012-b64pos.apps.googleusercontent.com","client_secret":"GOCSPX-B64PosSecret1234567890123456"}`
		encoded := base64.StdEncoding.EncodeToString([]byte(obj))
		gotSecrets, gotPos := d.Detect([]byte(prefix + encoded))
		wantSecrets := []veles.Secret{
			gcpoauth2client.Credentials{
				ID:     "123456789012-b64pos.apps.googleusercontent.com",
				Secret: "GOCSPX-B64PosSecret1234567890123456",
			},
		}
		if diff := cmp.Diff(wantSecrets, gotSecrets); diff != "" {
			t.Errorf("Detect() secrets diff (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]int{len(prefix)}, gotPos); diff != "" {
			t.Errorf("Detect() positions diff (-want +got):\n%s", diff)
		}
	})

	t.Run("tier2 keeps closest ID span when same ID repeats", func(t *testing.T) {
		input := "123456789012-dup.apps.googleusercontent.com\npad\n123456789012-dup.apps.googleusercontent.com\nGOCSPX-DupPosSecret1234567890123456"
		wantPos := strings.LastIndex(input, "123456789012-dup.apps.googleusercontent.com")
		gotSecrets, gotPos := d.Detect([]byte(input))
		wantSecrets := []veles.Secret{
			gcpoauth2client.Credentials{
				ID:     "123456789012-dup.apps.googleusercontent.com",
				Secret: "GOCSPX-DupPosSecret1234567890123456",
			},
		}
		if diff := cmp.Diff(wantSecrets, gotSecrets); diff != "" {
			t.Errorf("Detect() secrets diff (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]int{wantPos}, gotPos); diff != "" {
			t.Errorf("Detect() positions diff (-want +got):\n%s", diff)
		}
	})

	t.Run("exact (ID, Secret, pos) deduplicates repeated secret after single ID", func(t *testing.T) {
		id := "123456789012-dedup.apps.googleusercontent.com"
		secret := "GOCSPX-DedupSecret12345678901234567"
		prefix := "id: "
		input := prefix + id + "\n" + secret + "\n" + secret
		gotSecrets, gotPos := d.Detect([]byte(input))
		wantSecrets := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: secret}}
		if diff := cmp.Diff(wantSecrets, gotSecrets); diff != "" {
			t.Errorf("Detect() secrets diff (-want +got):\n%s", diff)
		}
		if diff := cmp.Diff([]int{len(prefix)}, gotPos); diff != "" {
			t.Errorf("Detect() positions diff (-want +got):\n%s", diff)
		}
	})
}

func TestDetector_StreamingChunkBoundary(t *testing.T) {
	d := gcpoauth2client.NewDetector()
	readLen := uint32(8192)
	retainLen := d.MaxSecretLen()
	engine, err := veles.NewDetectionEngine(
		[]veles.Detector{d},
		veles.WithReadLen(readLen),
		veles.WithRetainLen(retainLen),
	)
	if err != nil {
		t.Fatalf("NewDetectionEngine() error: %v", err)
	}

	t.Run("tier2 ID and secret split across chunk boundary", func(t *testing.T) {
		id := "123456789012-stream.apps.googleusercontent.com"
		secret := "GOCSPX-StreamSecret1234567890123456"
		gap := strings.Repeat(" ", 2048)

		// Place ID before the chunk boundary and secret after the chunk boundary.
		leadLen := int(readLen) - len(id) - 100
		input := strings.Repeat(" ", leadLen) + id + gap + secret + strings.Repeat(" ", 1024)

		got, err := engine.Detect(t.Context(), strings.NewReader(input))
		if err != nil {
			t.Fatalf("Detect() error: %v", err)
		}
		want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: secret}}
		if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("Detect() across chunk boundary diff (-want +got):\n%s", diff)
		}
	})

	t.Run("tier1 GOCSPX JSON cutoff does not duplicate via tier2", func(t *testing.T) {
		id := "123456789012-cutoff.apps.googleusercontent.com"
		secret := "GOCSPX-CutoffSecret1234567890123456"
		// Opening brace is before readLen while both credential fields start after readLen.
		obj := `{"client_id": "` + id + `", "client_secret": "` + secret + `"}`
		leadLen := int(readLen) - 10
		input := strings.Repeat(" ", leadLen) + obj + strings.Repeat(" ", 5000)

		got, err := engine.Detect(t.Context(), strings.NewReader(input))
		if err != nil {
			t.Fatalf("Detect() error: %v", err)
		}
		want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: secret}}
		if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("Detect() GOCSPX JSON cutoff diff (-want +got):\n%s", diff)
		}
	})

	t.Run("tier1 legacy JSON cutoff emits once without dropping", func(t *testing.T) {
		id := "123456789012-legacycut.apps.googleusercontent.com"
		secret := "AbCdEfGhIjKlMnOpQrStUvWx"
		// Opening brace is before readLen while both credential fields start after readLen.
		obj := `{"client_id": "` + id + `", "client_secret": "` + secret + `"}`
		leadLen := int(readLen) - 10
		input := strings.Repeat(" ", leadLen) + obj + strings.Repeat(" ", 5000)

		got, err := engine.Detect(t.Context(), strings.NewReader(input))
		if err != nil {
			t.Fatalf("Detect() error: %v", err)
		}
		want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: secret}}
		if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("Detect() legacy JSON cutoff diff (-want +got):\n%s", diff)
		}
	})

	t.Run("tier1 GOCSPX JSON cutoff does not cross-pair with adjacent orphan secret", func(t *testing.T) {
		id := "123456789012-fragcut.apps.googleusercontent.com"
		secret := "GOCSPX-FragCutoffSecret123456789012"
		obj := `{"client_id": "` + id + `", "client_secret": "` + secret + `"}`
		orphan := "\n" + `{"client_secret": "GOCSPX-OrphanSecret123456789012345"}`
		cases := []struct {
			name    string
			leadLen int
		}{
			{
				name:    "cut inside client_id key",
				leadLen: int(readLen) - 10,
			},
			{
				name:    "cut right before client_id value",
				leadLen: int(readLen) - len(`{"client_id": "`),
			},
			{
				name:    "cut between client_id and client_secret",
				leadLen: int(readLen) - strings.Index(obj, `"client_secret"`) + 1,
			},
			{
				name:    "cut right before GOCSPX value",
				leadLen: int(readLen) - strings.Index(obj, secret),
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				input := strings.Repeat(" ", tc.leadLen) + obj + orphan + strings.Repeat(" ", 5000)
				got, err := engine.Detect(t.Context(), strings.NewReader(input))
				if err != nil {
					t.Fatalf("Detect() error: %v", err)
				}
				want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: secret}}
				if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
					t.Errorf("Detect() cutoff cross-pair diff (-want +got):\n%s", diff)
				}
			})
		}
	})

	t.Run("tier1 legacy JSON cutoff does not cross-pair with adjacent orphan secret", func(t *testing.T) {
		id := "123456789012-legfrag.apps.googleusercontent.com"
		secret := "AbCdEfGhIjKlMnOpQrStUvWx"
		obj := `{"client_id": "` + id + `", "client_secret": "` + secret + `"}`
		orphan := "\n" + `{"client_secret": "GOCSPX-OrphanSecret123456789012345"}`
		leadLen := int(readLen) - 10
		input := strings.Repeat(" ", leadLen) + obj + orphan + strings.Repeat(" ", 5000)

		got, err := engine.Detect(t.Context(), strings.NewReader(input))
		if err != nil {
			t.Fatalf("Detect() error: %v", err)
		}
		want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: secret}}
		if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("Detect() legacy cutoff cross-pair diff (-want +got):\n%s", diff)
		}
	})

	t.Run("non-JSON brace-delimited code sliced after opening brace still detected", func(t *testing.T) {
		id := "123456789012-nonjson.apps.googleusercontent.com"
		secret := "GOCSPX-NonJsonSecret123456789012345"
		code := "func f() {\n id := \"" + id + "\"\n secret := \"" + secret + "\"\n}"
		braceIdx := strings.IndexByte(code, '{')
		leadLen := int(readLen) - braceIdx - 1
		input := strings.Repeat(" ", leadLen) + code + strings.Repeat(" ", 5000)

		got, err := engine.Detect(t.Context(), strings.NewReader(input))
		if err != nil {
			t.Fatalf("Detect() error: %v", err)
		}
		want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: secret}}
		if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("Detect() non-JSON brace cutoff diff (-want +got):\n%s", diff)
		}
	})

	t.Run("non-JSON map literal sliced after opening brace still detected", func(t *testing.T) {
		id := "123456789012-maplit.apps.googleusercontent.com"
		secret := "GOCSPX-MapLitSecret1234567890123456"
		code := `map[string]string{"id": "` + id + `", "secret": "` + secret + `"}`
		braceIdx := strings.IndexByte(code, '{')
		leadLen := int(readLen) - braceIdx - 1
		input := strings.Repeat(" ", leadLen) + code + strings.Repeat(" ", 5000)

		got, err := engine.Detect(t.Context(), strings.NewReader(input))
		if err != nil {
			t.Fatalf("Detect() error: %v", err)
		}
		want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: secret}}
		if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
			t.Errorf("Detect() non-JSON map literal cutoff diff (-want +got):\n%s", diff)
		}
	})

	t.Run("flat JSON with over 20 preceding fields", func(t *testing.T) {
		var prefixFields strings.Builder
		for i := 1; i <= 25; i++ {
			fmt.Fprintf(&prefixFields, `"f%02d":"v",`, i)
		}
		id := "123456789012-manyfields.apps.googleusercontent.com"
		legacySecret := "AbCdEfGhIjKlMnOpQrStUvWx"
		gocSecret := "GOCSPX-ManyFieldsSecret123456789012"
		orphan := "\n" + `{"client_secret": "GOCSPX-OrphanSecret123456789012345"}`

		legacyObj := "{" + prefixFields.String() + `"client_id":"` + id + `","client_secret":"` + legacySecret + `"}`
		gocObj := "{" + prefixFields.String() + `"client_id":"` + id + `","client_secret":"` + gocSecret + `"}`

		t.Run("legacy 24-char secret detected", func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(legacyObj))
			if err != nil {
				t.Fatalf("Detect() error: %v", err)
			}
			want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: legacySecret}}
			if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() 25-field legacy JSON diff (-want +got):\n%s", diff)
			}
		})

		t.Run("GOCSPX secret with adjacent orphan has no cross-pair", func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(gocObj+orphan))
			if err != nil {
				t.Fatalf("Detect() error: %v", err)
			}
			want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: gocSecret}}
			if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() 25-field GOCSPX JSON diff (-want +got):\n%s", diff)
			}
		})

		t.Run("streaming cutoff sweep excludes 25-field fragment cleanly", func(t *testing.T) {
			want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: gocSecret}}
			for cut := 0; cut <= len(gocObj); cut++ {
				leadLen := int(readLen) - cut
				input := strings.Repeat(" ", leadLen) + gocObj + orphan + strings.Repeat(" ", 5000)
				got, err := engine.Detect(t.Context(), strings.NewReader(input))
				if err != nil {
					t.Fatalf("cut=%d: Detect() error: %v", cut, err)
				}
				if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
					t.Errorf("cut=%d (tail=%q): Detect() diff (-want +got):\n%s", cut, gocObj[cut:], diff)
				}
			}
		})
	})

	t.Run("exhaustive byte-by-byte JSON cutoff sweep with adjacent orphan secret", func(t *testing.T) {
		id := "123456789012-sweep.apps.googleusercontent.com"
		oldID := "987654321098-oldclient.apps.googleusercontent.com"
		gocSecret := "GOCSPX-SweepSecret12345678901234567"
		legacySecret := "AbCdEfGhIjKlMnOpQrStUvWx"
		orphan := "\n" + `{"client_secret": "GOCSPX-OrphanSecret123456789012345"}`

		shapes := []struct {
			name   string
			obj    string
			secret string
		}{
			{
				name:   "standard GOCSPX client_id first",
				obj:    `{"client_id": "` + id + `", "client_secret": "` + gocSecret + `"}`,
				secret: gocSecret,
			},
			{
				name:   "reversed GOCSPX client_secret first",
				obj:    `{"client_secret": "` + gocSecret + `", "client_id": "` + id + `"}`,
				secret: gocSecret,
			},
			{
				name:   "escaped GOCSPX JSON",
				obj:    `{\"client_id\": \"` + id + `\", \"client_secret\": \"` + gocSecret + `\"}`,
				secret: gocSecret,
			},
			{
				name:   "legacy 24-char JSON",
				obj:    `{"client_id": "` + id + `", "client_secret": "` + legacySecret + `"}`,
				secret: legacySecret,
			},
			{
				name:   "unrelated middle old_client_id field",
				obj:    `{"client_id": "` + id + `", "old_client_id": "` + oldID + `", "client_secret": "` + gocSecret + `"}`,
				secret: gocSecret,
			},
			{
				name:   "earlier note field repeating client_id",
				obj:    `{"note": "` + id + `", "client_id": "` + id + `", "client_secret": "` + gocSecret + `"}`,
				secret: gocSecret,
			},
			{
				name:   "earlier note field repeating client_secret",
				obj:    `{"note": "` + gocSecret + `", "client_id": "` + id + `", "client_secret": "` + gocSecret + `"}`,
				secret: gocSecret,
			},
			{
				name:   "client_secrets.json web shape with redirect_uris",
				obj:    `{"web": {"client_id": "` + id + `", "client_secret": "` + gocSecret + `", "redirect_uris": ["http://localhost"]}}`,
				secret: gocSecret,
			},
		}

		for _, shape := range shapes {
			t.Run(shape.name, func(t *testing.T) {
				want := []veles.Secret{gcpoauth2client.Credentials{ID: id, Secret: shape.secret}}
				for cut := 0; cut <= len(shape.obj); cut++ {
					leadLen := int(readLen) - cut
					input := strings.Repeat(" ", leadLen) + shape.obj + orphan + strings.Repeat(" ", 5000)
					got, err := engine.Detect(t.Context(), strings.NewReader(input))
					if err != nil {
						t.Fatalf("cut=%d: Detect() error: %v", cut, err)
					}
					if diff := cmp.Diff(want, got, cmpopts.EquateEmpty()); diff != "" {
						t.Errorf("cut=%d (tail=%q): Detect() diff (-want +got):\n%s", cut, shape.obj[cut:], diff)
					}
				}
			})
		}
	})
}
