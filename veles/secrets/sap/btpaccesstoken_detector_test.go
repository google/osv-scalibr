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
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/sap"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	testSAPAccessToken          = "access_token: eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJmaWdhZnBhcnRuZXItMS5pdC1jcGkwMTguY2ZhcHBzLmV1MTAtMDAzLmhhbmEub25kZW1hbmQuY29tIiwiY2lkIjoic2ItY2ZmYzQxOTctZTJiYi00YTgyLWExMjctOGYyMDJhM2JiNDVjIWIxNTc5Nzh8aXQhYjExNzkxMiJ9.signature"
	testSAPXSUAAAccessToken     = "access_token: eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJmaWdhZnBhcnRuZXItMS5pdC1jcGkwMTguY2ZhcHBzLmV1MTAtMDAzLmhhbmEub25kZW1hbmQuY29tIiwiY2lkIjoic2ItbXlhcHBkZW1vIWIxNTc5NzgifQ.signature"
	testSAPURL                  = "url: figafpartner-1.it-cpi018.cfapps.eu10-003.hana.ondemand.com"
	expectedSAPAccessToken      = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJmaWdhZnBhcnRuZXItMS5pdC1jcGkwMTguY2ZhcHBzLmV1MTAtMDAzLmhhbmEub25kZW1hbmQuY29tIiwiY2lkIjoic2ItY2ZmYzQxOTctZTJiYi00YTgyLWExMjctOGYyMDJhM2JiNDVjIWIxNTc5Nzh8aXQhYjExNzkxMiJ9.signature"
	expectedSAPXSUAAAccessToken = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJmaWdhZnBhcnRuZXItMS5pdC1jcGkwMTguY2ZhcHBzLmV1MTAtMDAzLmhhbmEub25kZW1hbmQuY29tIiwiY2lkIjoic2ItbXlhcHBkZW1vIWIxNTc5NzgifQ.signature"
	expectedSAPURL              = "figafpartner-1.it-cpi018.cfapps.eu10-003.hana.ondemand.com"
)

type btpDetectorCase struct {
	detector       veles.Detector
	inputToken     string
	expectedToken  string
	cid            string
	otherTypeToken string
}

func makeTestJWT(t *testing.T, payload map[string]any) string {
	t.Helper()
	b, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("json.Marshal(%v) failed: %v", payload, err)
	}
	return "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9." + base64.RawURLEncoding.EncodeToString(b) + ".signature"
}

func detectors() map[string]btpDetectorCase {
	return map[string]btpDetectorCase{
		"BTPXSUAA": {
			detector:       sap.NewBTPXSUAAAccessTokenDetector(),
			inputToken:     testSAPXSUAAAccessToken,
			expectedToken:  expectedSAPXSUAAAccessToken,
			cid:            validBTPXSUAAClientID,
			otherTypeToken: testSAPAccessToken,
		},
		"BTP": {
			detector:       sap.NewBTPAccessTokenDetector(),
			inputToken:     testSAPAccessToken,
			expectedToken:  expectedSAPAccessToken,
			cid:            validBTPClientID,
			otherTypeToken: testSAPXSUAAAccessToken,
		},
	}
}

func TestSAPBTPAccessTokenDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		sap.NewBTPAccessTokenDetector(),
		testSAPAccessToken+"\n"+testSAPURL,
		sap.AccessToken{Token: expectedSAPAccessToken, URL: expectedSAPURL},
	)
}

func TestSAPBTPXSUAAAccessTokenDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		sap.NewBTPXSUAAAccessTokenDetector(),
		testSAPXSUAAAccessToken+"\n"+testSAPURL,
		sap.AccessToken{Token: expectedSAPXSUAAAccessToken, URL: expectedSAPURL},
	)
}

func TestDetector_truePositives(t *testing.T) {
	for name, dc := range detectors() {
		t.Run(name, func(t *testing.T) {
			engine, err := veles.NewDetectionEngine([]veles.Detector{dc.detector})
			if err != nil {
				t.Fatal(err)
			}

			httpsIssuerToken := makeTestJWT(t, map[string]any{
				"iss": "https://figafpartner-1.authentication.eu10.hana.ondemand.com/oauth/token",
				"cid": dc.cid,
			})

			cases := []struct {
				name  string
				input string
				want  []veles.Secret
			}{
				{
					name:  "valid_SAP_credentials",
					input: dc.inputToken + "\n" + testSAPURL,
					want: []veles.Secret{
						sap.AccessToken{
							Token: dc.expectedToken,
							URL:   expectedSAPURL,
						},
					},
				},
				{
					name:  "https_issuer_url",
					input: "access_token: " + httpsIssuerToken + "\n" + testSAPURL,
					want: []veles.Secret{
						sap.AccessToken{
							Token: httpsIssuerToken,
							URL:   expectedSAPURL,
						},
					},
				},
				{
					name:  "Credentials_in_middle_of_text",
					input: "prefix " + dc.inputToken + "\n" + testSAPURL + " suffix",
					want: []veles.Secret{
						sap.AccessToken{
							Token: dc.expectedToken,
							URL:   expectedSAPURL,
						},
					},
				},
				{
					name:  "multiple_tokens",
					input: dc.inputToken + "\n" + testSAPURL + "\n" + dc.inputToken + "\n" + testSAPURL,
					want: []veles.Secret{
						sap.AccessToken{
							Token: dc.expectedToken,
							URL:   expectedSAPURL,
						},
						sap.AccessToken{
							Token: dc.expectedToken,
							URL:   expectedSAPURL,
						},
					},
				},
				{
					name:  "Credentials_in_long_buffer",
					input: strings.Repeat("a", 64*veles.KiB) + " " + dc.inputToken + "\n" + testSAPURL,
					want: []veles.Secret{
						sap.AccessToken{
							Token: dc.expectedToken,
							URL:   expectedSAPURL,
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
		})
	}
}

func TestDetector_trueNegatives(t *testing.T) {
	for name, dc := range detectors() {
		t.Run(name, func(t *testing.T) {
			engine, err := veles.NewDetectionEngine([]veles.Detector{dc.detector})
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
					name:  "other_btp_token_type",
					input: dc.otherTypeToken + "\n" + testSAPURL,
				},
				{
					name:  "substring_issuer_ghana",
					input: "access_token: " + makeTestJWT(t, map[string]any{"iss": "https://ghana.example.com", "cid": dc.cid}) + "\n" + testSAPURL,
				},
				{
					name:  "non_subdomain_issuer",
					input: "access_token: " + makeTestJWT(t, map[string]any{"iss": "https://nothana.ondemand.com", "cid": dc.cid}) + "\n" + testSAPURL,
				},
				{
					name:  "issuer_domain_in_path",
					input: "access_token: " + makeTestJWT(t, map[string]any{"iss": "https://evil.example/hana.ondemand.com", "cid": dc.cid}) + "\n" + testSAPURL,
				},
				{
					name:  "concur_issuer",
					input: "access_token: " + makeTestJWT(t, map[string]any{"iss": "concur.com", "cid": dc.cid}) + "\n" + testSAPURL,
				},
				{
					name:  "invalid_JWT_header_only",
					input: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9" + "\n" + testSAPURL,
				},
				{
					name:  "malformed_payload",
					input: "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.invalid-payload.signature" + "\n" + testSAPURL,
				},
				{
					name:  "malformed_url",
					input: dc.inputToken + "\n" + "cfapp.hana.ondemanded.com",
				},
				{
					name:  "missing_issuer",
					input: "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJjaWQiOiJzYi1jZmZjNDE5Ny1lMmJiLTRhODItYTEyNy04ZjIwMmEzYmI0NWMhYjE1Nzk3OHxpdCFiMTE3OTEyIn0.signature" + "\n" + testSAPURL,
				},
				{
					name:  "missing_cid",
					input: "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJmaWdhZnBhcnRuZXItMS5pdC1jcGkwMTguY2ZhcHBzLmV1MTAtMDAzLmhhbmEub25kZW1hbmQuY29tIn0.signature" + "\n" + testSAPURL,
				},
				{
					name:  "missing_url",
					input: dc.inputToken,
				},
				{
					name:  "not_a_jwt",
					input: "not.a.jwt",
				},
				{
					name:  "token_exceeding_max_length",
					input: strings.Repeat("a", 8193),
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
		})
	}
}
