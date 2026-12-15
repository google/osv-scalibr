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

func TestAcceptSCIMTokenValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		gitlab.NewSCIMTokenValidator(),
		velestest.WithTrueNegatives(gitlab.SCIMToken{
			Token: scimTestToken,
			URL:   "https://gitlab.com/api/scim/v2/application",
		}),
		velestest.WithMalformedSecrets(gitlab.SCIMToken{Token: scimTestToken}),
		velestest.WithBrokenTransport(func(v *sv.Validator[gitlab.SCIMToken]) {
			v.HTTPC = velestest.BrokenClient
		}),
	)
}

func TestSCIMTokenValidator(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		path    string
		want    veles.ValidationStatus
		wantErr bool
	}{{
		name:   "valid_group_token",
		status: http.StatusOK,
		path:   "/api/scim/v2/groups/my-group",
		want:   veles.ValidationValid,
	}, {
		name:   "valid_instance_token",
		status: http.StatusOK,
		path:   "/api/scim/v2/application",
		want:   veles.ValidationValid,
	}, {
		name:   "invalid_token",
		status: http.StatusUnauthorized,
		path:   "/api/scim/v2/groups/my-group",
		want:   veles.ValidationInvalid,
	}, {
		name:    "saml_not_enabled",
		status:  http.StatusForbidden,
		path:    "/api/scim/v2/groups/my-group",
		want:    veles.ValidationFailed,
		wantErr: true,
	}, {
		name:    "group_not_found",
		status:  http.StatusNotFound,
		path:    "/api/scim/v2/groups/my-group",
		want:    veles.ValidationFailed,
		wantErr: true,
	}, {
		name:    "redirect_not_followed",
		status:  http.StatusFound,
		path:    "/api/scim/v2/groups/my-group",
		want:    veles.ValidationFailed,
		wantErr: true,
	}, {
		name:    "server_error",
		status:  http.StatusInternalServerError,
		path:    "/api/scim/v2/groups/my-group",
		want:    veles.ValidationFailed,
		wantErr: true,
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("r.Method = %q, want %q", r.Method, http.MethodGet)
				}
				if got, want := r.URL.Path, tc.path+"/Users"; got != want {
					t.Errorf("r.URL.Path = %q, want %q", got, want)
				}
				if got, want := r.URL.Query().Get("filter"), `id eq "osv-scalibr-nonexistent-id"`; got != want {
					t.Errorf("filter = %q, want %q", got, want)
				}
				if got, want := r.Header.Get("Authorization"), "Bearer "+scimTestToken; got != want {
					t.Errorf("Authorization = %q, want %q", got, want)
				}
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.status)
			}))
			defer server.Close()

			got, err := gitlab.NewSCIMTokenValidator().Validate(t.Context(), gitlab.SCIMToken{
				Token: scimTestToken,
				URL:   server.URL + tc.path,
			})
			if (err != nil) != tc.wantErr {
				t.Errorf("Validate() error = %v, want error: %t", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("Validate() = %v, want %v", got, tc.want)
			}
		})
	}
}
