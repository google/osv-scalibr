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
	"net/url"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	sv "github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

func TestAcceptRunnerAuthTokenValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		gitlab.NewRunnerAuthTokenValidator(),
		velestest.WithTrueNegatives(
			gitlab.RunnerAuthToken{Token: "glrt-osvscalibrInvalid000"},
			gitlab.RunnerAuthToken{Token: runnerTokenRoutable, Hostname: "gitlab.com"},
		),
		velestest.WithBrokenTransport(func(v *sv.Validator[gitlab.RunnerAuthToken]) {
			v.HTTPC = velestest.BrokenClient
		}),
	)
}

// redirectTransport sends every request to the test server, keeping the
// original host in the request so tests can check it.
type redirectTransport struct {
	server *url.URL
}

func (t *redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.Header.Set("X-Original-Host", req.URL.Host)
	req.URL.Scheme = t.server.Scheme
	req.URL.Host = t.server.Host
	return http.DefaultTransport.RoundTrip(req)
}

func TestRunnerAuthTokenValidator(t *testing.T) {
	cases := []struct {
		name       string
		secret     gitlab.RunnerAuthToken
		httpStatus int
		wantHost   string
		want       veles.ValidationStatus
		wantErr    error
	}{
		{
			name:       "valid_token_job_router_enabled",
			secret:     gitlab.RunnerAuthToken{Token: runnerTokenRoutable},
			httpStatus: http.StatusOK,
			wantHost:   "gitlab.com",
			want:       veles.ValidationValid,
		},
		{
			name:       "valid_token_job_router_disabled",
			secret:     gitlab.RunnerAuthToken{Token: runnerTokenRoutable},
			httpStatus: http.StatusNotImplemented,
			wantHost:   "gitlab.com",
			want:       veles.ValidationValid,
		},
		{
			name:       "valid_token_self_hosted",
			secret:     gitlab.RunnerAuthToken{Token: runnerTokenLegacy, Hostname: "gitlab.example.com:8443"},
			httpStatus: http.StatusOK,
			wantHost:   "gitlab.example.com:8443",
			want:       veles.ValidationValid,
		},
		{
			name:       "invalid_token",
			secret:     gitlab.RunnerAuthToken{Token: runnerTokenLegacy},
			httpStatus: http.StatusForbidden,
			wantHost:   "gitlab.com",
			want:       veles.ValidationInvalid,
		},
		{
			name:       "redirect_not_followed",
			secret:     gitlab.RunnerAuthToken{Token: runnerTokenLegacy},
			httpStatus: http.StatusFound,
			wantHost:   "gitlab.com",
			want:       veles.ValidationFailed,
			wantErr:    cmpopts.AnyError,
		},
		{
			name:       "unexpected_status_code",
			secret:     gitlab.RunnerAuthToken{Token: runnerTokenLegacy},
			httpStatus: http.StatusNotFound,
			wantHost:   "gitlab.com",
			want:       veles.ValidationFailed,
			wantErr:    cmpopts.AnyError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("r.Method = %q, want %q", r.Method, http.MethodGet)
				}
				if got, want := r.URL.Path, "/api/v4/runners/router/discovery"; got != want {
					t.Errorf("r.URL.Path = %q, want %q", got, want)
				}
				if got := r.Header.Get("X-Original-Host"); got != tc.wantHost {
					t.Errorf("host = %q, want %q", got, tc.wantHost)
				}
				if got := r.Header.Get("Runner-Token"); got != tc.secret.Token {
					t.Errorf("Runner-Token header = %q, want %q", got, tc.secret.Token)
				}
				if tc.httpStatus == http.StatusFound {
					w.Header().Set("Location", "https://other.example.com/")
				}
				w.WriteHeader(tc.httpStatus)
			}))
			defer server.Close()
			serverURL, err := url.Parse(server.URL)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", server.URL, err)
			}

			v := gitlab.NewRunnerAuthTokenValidator()
			v.HTTPC.Transport = &redirectTransport{server: serverURL}

			got, err := v.Validate(t.Context(), tc.secret)
			if diff := cmp.Diff(tc.wantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("Validate() error diff (-want +got):\n%s", diff)
			}
			if got != tc.want {
				t.Errorf("Validate() = %v, want %v", got, tc.want)
			}
		})
	}
}
