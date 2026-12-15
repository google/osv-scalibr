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
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/osv-scalibr/veles"
	sv "github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

const ffValidatorTestToken = "glffct-KH5TUFTqs5ysYsDxPz24"

func TestAcceptFeatureFlagsClientTokenValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		gitlab.NewFeatureFlagsClientTokenValidator(),
		velestest.WithTrueNegatives(gitlab.FeatureFlagsClientToken{
			Token: "glffct-osvscalibrinvalid0000",
			// gitlab-org/gitlab
			Endpoint: "https://gitlab.com/api/v4/feature_flags/unleash/278964",
		}),
		velestest.WithMalformedSecrets(gitlab.FeatureFlagsClientToken{Token: ffValidatorTestToken}),
		velestest.WithBrokenTransport(func(v *sv.Validator[gitlab.FeatureFlagsClientToken]) {
			v.HTTPC = velestest.BrokenClient
		}),
	)
}

func TestFeatureFlagsClientTokenValidator(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		wantStatus veles.ValidationStatus
		wantErr    bool
	}{
		{
			name:       "valid_token_200",
			status:     http.StatusOK,
			wantStatus: veles.ValidationValid,
		},
		{
			name:       "invalid_token_401",
			status:     http.StatusUnauthorized,
			wantStatus: veles.ValidationInvalid,
		},
		{
			name:       "not_found_404",
			status:     http.StatusNotFound,
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
		{
			name:       "redirect_is_not_followed",
			status:     http.StatusFound,
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
		{
			name:       "server_error_500",
			status:     http.StatusInternalServerError,
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("r.Method = %q, want %q", r.Method, http.MethodGet)
				}
				if got, want := r.URL.Path, "/api/v4/feature_flags/unleash/79858780"; got != want {
					t.Errorf("r.URL.Path = %q, want %q", got, want)
				}
				if got := r.Header.Get("Unleash-Instanceid"); got != ffValidatorTestToken {
					t.Errorf("Unleash-Instanceid header = %q, want %q", got, ffValidatorTestToken)
				}
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.status)
			}))
			defer server.Close()

			v := gitlab.NewFeatureFlagsClientTokenValidator()
			got, err := v.Validate(t.Context(), gitlab.FeatureFlagsClientToken{
				Token:    ffValidatorTestToken,
				Endpoint: server.URL + "/api/v4/feature_flags/unleash/79858780",
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("Validate() error = %v, wantErr %t", err, tc.wantErr)
			}
			if got != tc.wantStatus {
				t.Errorf("Validate() = %v, want %v", got, tc.wantStatus)
			}
		})
	}
}
