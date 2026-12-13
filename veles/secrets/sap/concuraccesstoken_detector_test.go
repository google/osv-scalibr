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

package sap_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/sap"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	testSAPConcurAccessToken     = "access_token: eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJjb25jdXIuY29tIiwiY2lkIjoic2ItY2ZmYzQxOTctZTJiYi00YTgyLWExMjctOGYyMDJhM2JiNDVjIWIxNTc5Nzh8aXQhYjExNzkxMiJ9.signature"
	expectedSAPConcurAccessToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJjb25jdXIuY29tIiwiY2lkIjoic2ItY2ZmYzQxOTctZTJiYi00YTgyLWExMjctOGYyMDJhM2JiNDVjIWIxNTc5Nzh8aXQhYjExNzkxMiJ9.signature"
)

func TestSAPConcurAccessTokenDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		sap.NewSAPConcurAccessTokenDetector(),
		testSAPConcurAccessToken,
		sap.ConcurAccessToken{Token: expectedSAPConcurAccessToken},
	)
}

func TestConcurAccessTokenDetector_truePositives(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{sap.NewSAPConcurAccessTokenDetector()})
	if err != nil {
		t.Fatal(err)
	}

	httpsSubdomainToken := makeTestJWT(t, map[string]any{
		"iss": "https://auth.concur.com/oauth2/v0",
	})

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "valid_SAP_credentials",
			input: testSAPConcurAccessToken + "\n" + testSAPURL,
			want: []veles.Secret{
				sap.ConcurAccessToken{
					Token: expectedSAPConcurAccessToken,
				},
			},
		},
		{
			name:  "https_subdomain_issuer",
			input: "access_token: " + httpsSubdomainToken,
			want: []veles.Secret{
				sap.ConcurAccessToken{
					Token: httpsSubdomainToken,
				},
			},
		},
		{
			name:  "Credentials_in_middle_of_text",
			input: "prefix " + testSAPConcurAccessToken + "\n" + testSAPURL + " suffix",
			want: []veles.Secret{
				sap.ConcurAccessToken{
					Token: expectedSAPConcurAccessToken,
				},
			},
		},
		{
			name:  "multiple_tokens",
			input: testSAPConcurAccessToken + "\n" + testSAPConcurAccessToken,
			want: []veles.Secret{
				sap.ConcurAccessToken{
					Token: expectedSAPConcurAccessToken,
				},
				sap.ConcurAccessToken{
					Token: expectedSAPConcurAccessToken,
				},
			},
		},
		{
			name:  "Token_in_long_buffer",
			input: strings.Repeat("a", 64*veles.KiB) + " " + testSAPConcurAccessToken,
			want: []veles.Secret{
				sap.ConcurAccessToken{
					Token: expectedSAPConcurAccessToken,
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v", err)
			}

			if diff := cmp.Diff(tc.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestConcurAccessTokenDetector_trueNegatives(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{sap.NewSAPConcurAccessTokenDetector()})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "empty_input",
			input: "",
		},
		{
			name:  "invalid_JWT_header_only",
			input: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9",
		},
		{
			name:  "malformed_payload",
			input: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.invalid-payload.signature",
		},
		{
			name:  "missing_issuer",
			input: "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJjaWQiOiJzYi1jZmZjNDE5Ny1lMmJiLTRhODItYTEyNy04ZjIwMmEzYmI0NWMhYjE1Nzk3OHxpdCFiMTE3OTEyIn0.signature",
		},
		{
			name:  "missing_cid",
			input: "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJmaWdhZnBhcnRuZXItMS5pdC1jcGkwMTguY2ZhcHBzLmV1MTAtMDAzLmhhbmEub25kZW1hbmQuY29tIn0.signature",
		},
		{
			name:  "not_a_jwt",
			input: "not.a.jwt",
		},
		{
			name:  "token_exceeding_max_length",
			input: strings.Repeat("a", 8193),
		},
		{
			name:  "non_subdomain_issuer",
			input: "access_token: " + makeTestJWT(t, map[string]any{"iss": "https://notconcur.com"}),
		},
		{
			name:  "issuer_domain_in_path",
			input: "access_token: " + makeTestJWT(t, map[string]any{"iss": "https://evil.example/concur.com"}),
		},
		{
			name:  "issuer_domain_prefix",
			input: "access_token: " + makeTestJWT(t, map[string]any{"iss": "https://concur.com.evil.example"}),
		},
		{
			name:  "issuer_domain_in_userinfo",
			input: "access_token: " + makeTestJWT(t, map[string]any{"iss": "https://concur.com@evil.example"}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v", err)
			}

			if diff := cmp.Diff(tc.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s", diff)
			}
		})
	}
}
