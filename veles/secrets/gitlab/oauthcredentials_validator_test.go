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

const (
	validatorTestClientID     = "7cc3b68623aea7061fa0bdec36277b8b3d0c9d954d7ab26eba59043bbc92f1cb"
	validatorTestClientSecret = "gloas-ad9759989d85669d5c4f64a2f0f94b63668888bb548973043074d0fb4c9bcc36"
)

func TestAcceptOAuthCredentialsValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		gitlab.NewOAuthCredentialsValidator(),
		velestest.WithTrueNegatives(gitlab.OAuthCredentials{
			ClientID:     "0000000000000000000000000000000000000000000000000000000000000000",
			ClientSecret: "gloas-0000000000000000000000000000000000000000000000000000000000000000",
		}),
		velestest.WithMalformedSecrets(
			gitlab.OAuthCredentials{ClientSecret: validatorTestClientSecret},
			gitlab.OAuthCredentials{ClientID: validatorTestClientID},
		),
		velestest.WithBrokenTransport(func(v *sv.Validator[gitlab.OAuthCredentials]) {
			v.HTTPC = velestest.BrokenClient
		}),
	)
}

func TestOAuthCredentialsValidator(t *testing.T) {
	cases := []struct {
		name       string
		status     int
		body       string
		wantStatus veles.ValidationStatus
		wantErr    bool
	}{
		{
			name:       "valid_credentials_invalid_grant",
			status:     http.StatusBadRequest,
			body:       `{"error":"invalid_grant","error_description":"The provided authorization grant is invalid."}`,
			wantStatus: veles.ValidationValid,
		},
		{
			name:       "invalid_credentials_401",
			status:     http.StatusUnauthorized,
			body:       `{"error":"invalid_client"}`,
			wantStatus: veles.ValidationInvalid,
		},
		{
			name:       "invalid_client_with_400",
			status:     http.StatusBadRequest,
			body:       `{"error":"invalid_client"}`,
			wantStatus: veles.ValidationInvalid,
		},
		{
			name:       "bad_request_other_error",
			status:     http.StatusBadRequest,
			body:       `{"error":"invalid_request"}`,
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
		{
			name:       "bad_request_not_json",
			status:     http.StatusBadRequest,
			body:       `<html>Bad Request</html>`,
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
		{
			name:       "redirect_not_followed",
			status:     http.StatusTemporaryRedirect,
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
		{
			name:       "server_error",
			status:     http.StatusInternalServerError,
			wantStatus: veles.ValidationFailed,
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("r.Method = %q, want %q", r.Method, http.MethodPost)
				}
				if r.URL.Path != "/oauth/token" {
					t.Errorf("r.URL.Path = %q, want %q", r.URL.Path, "/oauth/token")
				}
				if got, want := r.Header.Get("Content-Type"), "application/x-www-form-urlencoded"; got != want {
					t.Errorf("Content-Type = %q, want %q", got, want)
				}
				if err := r.ParseForm(); err != nil {
					t.Errorf("r.ParseForm() error: %v", err)
				}
				wantForm := map[string]string{
					"client_id":     validatorTestClientID,
					"client_secret": validatorTestClientSecret,
					"grant_type":    "authorization_code",
				}
				for k, want := range wantForm {
					if got := r.PostFormValue(k); got != want {
						t.Errorf("form value %q = %q, want %q", k, got, want)
					}
				}
				if tc.status == http.StatusTemporaryRedirect {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()

			v := gitlab.NewOAuthCredentialsValidator()
			got, err := v.Validate(t.Context(), gitlab.OAuthCredentials{
				ClientID:     validatorTestClientID,
				ClientSecret: validatorTestClientSecret,
				Hostname:     server.URL,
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

func TestOAuthCredentialsValidatorDefaultsToGitLabCom(t *testing.T) {
	var gotHost string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	v := gitlab.NewOAuthCredentialsValidator()
	v.HTTPC = &http.Client{Transport: &oauthRedirectTransport{to: server.URL}}
	got, err := v.Validate(t.Context(), gitlab.OAuthCredentials{
		ClientID:     validatorTestClientID,
		ClientSecret: validatorTestClientSecret,
	})
	if err != nil {
		t.Errorf("Validate() error: %v", err)
	}
	if got != veles.ValidationInvalid {
		t.Errorf("Validate() = %v, want %v", got, veles.ValidationInvalid)
	}
	if gotHost != "gitlab.com" {
		t.Errorf("request host = %q, want %q", gotHost, "gitlab.com")
	}
}

// oauthRedirectTransport sends every request to the test server while keeping the
// original Host header.
type oauthRedirectTransport struct {
	to string
}

func (rt *oauthRedirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	target, err := http.NewRequestWithContext(req.Context(), req.Method, rt.to+req.URL.Path, req.Body)
	if err != nil {
		return nil, err
	}
	target.Header = req.Header
	target.Host = req.URL.Host
	return http.DefaultTransport.RoundTrip(target)
}
