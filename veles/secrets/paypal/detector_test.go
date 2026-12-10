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

package paypal_test

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/paypal"
	"github.com/google/osv-scalibr/veles/velestest"
)

var (
	// detectorClientID is a synthetic but well-formed PayPal Client ID:
	// starts with "A", exactly 80 URL-safe characters.
	detectorClientID = "A" + strings.Repeat("aBcDeFgHiJ", 7) + "aBcDeFgHi"
	// detectorClientSecret is a synthetic but well-formed PayPal Client Secret:
	// starts with "E", exactly 80 URL-safe characters.
	detectorClientSecret = "E" + strings.Repeat("KlMnOpQrSt", 7) + "KlMnOpQrS"
)

func TestMain(m *testing.M) {
	if len(detectorClientID) != 80 {
		panic("detectorClientID should be 80 chars")
	}
	if len(detectorClientSecret) != 80 {
		panic("detectorClientSecret should be 80 chars")
	}
	os.Exit(m.Run())
}

func TestDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		paypal.NewDetector(),
		fmt.Sprintf("client_id=%s\nclient_secret=%s", detectorClientID, detectorClientSecret),
		paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
	)
}

func TestDetector_Detect(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{paypal.NewDetector()})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "empty input",
			input: "",
			want:  nil,
		},
		{
			name:  "non-credential input",
			input: "Some random text without credentials",
			want:  nil,
		},
		{
			name:  "bare ID and secret without a context keyword are not reported",
			input: fmt.Sprintf("%s\n%s", detectorClientID, detectorClientSecret),
			want:  nil,
		},
		{
			name:  "PAYPAL_ID and PAYPAL_SECRET env-var keys",
			input: fmt.Sprintf("PAYPAL_ID=%s\nPAYPAL_SECRET=%s", detectorClientID, detectorClientSecret),
			want: []veles.Secret{
				paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
			},
		},
		{
			name:  "PAYPAL_CLIENT_ID and PAYPAL_CLIENT_SECRET env-var keys",
			input: fmt.Sprintf("PAYPAL_CLIENT_ID=%s\nPAYPAL_CLIENT_SECRET=%s", detectorClientID, detectorClientSecret),
			want: []veles.Secret{
				paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
			},
		},
		{
			name:  "PAYPAL_SECRETKEY paired with PAYPAL_ID",
			input: fmt.Sprintf("PAYPAL_ID=%s\nPAYPAL_SECRETKEY=%s", detectorClientID, detectorClientSecret),
			want: []veles.Secret{
				paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
			},
		},
		{
			name:  "JSON paypal_client_id and paypal_client_secret",
			input: fmt.Sprintf(`{"paypal_client_id": "%s", "paypal_client_secret": "%s"}`, detectorClientID, detectorClientSecret),
			want: []veles.Secret{
				paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
			},
		},
		{
			name:  "mixed-case PayPal keys are matched",
			input: fmt.Sprintf("PayPal_Client_Id=%s\nPayPal_Client_Secret=%s", detectorClientID, detectorClientSecret),
			want: []veles.Secret{
				paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
			},
		},
		{
			name:  "unrelated keyword on the secret is not reported",
			input: fmt.Sprintf("PAYPAL_ID=%s\nrandom_token=%s", detectorClientID, detectorClientSecret),
			want:  nil,
		},
		{
			name:  "bare SECRETKEY without a paypal keyword is not reported",
			input: fmt.Sprintf("PAYPAL_ID=%s\nSECRETKEY=%s", detectorClientID, detectorClientSecret),
			want:  nil,
		},
		{
			name:  "client ID only (no secret) is not reported",
			input: "paypal_client_id: " + detectorClientID,
			want:  nil,
		},
		{
			name:  "client secret only (no ID) is not reported",
			input: "paypal_client_secret: " + detectorClientSecret,
			want:  nil,
		},
		{
			name:  "client ID with wrong prefix is not matched",
			input: fmt.Sprintf("client_id=Z%s\nclient_secret=%s", detectorClientID[1:], detectorClientSecret),
			want:  nil,
		},
		{
			name:  "client secret with wrong prefix is not matched",
			input: fmt.Sprintf("client_id=%s\nclient_secret=Z%s", detectorClientID, detectorClientSecret[1:]),
			want:  nil,
		},
		{
			name:  "ID and secret in close proximity (happy path)",
			input: fmt.Sprintf("client_id=%s\nclient_secret=%s", detectorClientID, detectorClientSecret),
			want: []veles.Secret{
				paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
			},
		},
		{
			name: "ID and secret in JSON config",
			input: fmt.Sprintf(`{
  "client_id": "%s",
  "client_secret": "%s"
}`, detectorClientID, detectorClientSecret),
			want: []veles.Secret{
				paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
			},
		},
		{
			name:  "ID and secret separated by exact maxDistance",
			input: fmt.Sprintf("paypal_client_id=%s%spaypal_client_secret=%s", detectorClientID, strings.Repeat(" ", 200), detectorClientSecret),
			want: []veles.Secret{
				paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
			},
		},
		{
			name:  "ID and secret separated beyond maxDistance are not reported",
			input: fmt.Sprintf("paypal_client_id=%s%spaypal_client_secret=%s", detectorClientID, strings.Repeat(" ", 201), detectorClientSecret),
			want:  nil,
		},
		{
			name:  "secret before ID separated by exact maxDistance",
			input: fmt.Sprintf("paypal_client_secret=%s%spaypal_client_id=%s", detectorClientSecret, strings.Repeat(" ", 200), detectorClientID),
			want: []veles.Secret{
				paypal.Credentials{ID: detectorClientID, Secret: detectorClientSecret},
			},
		},
		{
			name:  "overlapping keyword at end of client ID is not reported",
			input: fmt.Sprintf(`client_id=A%spaypal="%s"`, strings.Repeat("a", 73), detectorClientSecret),
			want:  nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v", err)
			}
			if diff := cmp.Diff(tc.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
