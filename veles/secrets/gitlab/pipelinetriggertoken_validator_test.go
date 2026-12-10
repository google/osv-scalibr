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
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	sv "github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

func TestAcceptPipelineTriggerTokenValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		gitlab.NewPipelineTriggerTokenValidator(),
		velestest.WithTrueNegatives(gitlab.PipelineTriggerToken{
			Token:     "glptt-osvscalibrinvalid0000",
			ProjectID: "278964",
			Hostname:  "gitlab.com",
		}),
		velestest.WithMalformedSecrets(gitlab.PipelineTriggerToken{
			Token: detectorToken,
		}),
		velestest.WithBrokenTransport(func(v *sv.Validator[gitlab.PipelineTriggerToken]) {
			v.HTTPC = velestest.BrokenClient
		}),
	)
}

// triggerRedirectTransport sends all requests to the test server and records
// the host they were originally sent to.
type triggerRedirectTransport struct {
	server  *url.URL
	gotHost string
}

func (t *triggerRedirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.gotHost = req.URL.Scheme + "://" + req.URL.Host
	req.URL.Scheme = t.server.Scheme
	req.URL.Host = t.server.Host
	return http.DefaultTransport.RoundTrip(req)
}

func TestPipelineTriggerTokenValidator(t *testing.T) {
	cases := []struct {
		name     string
		hostname string
		status   int
		body     string
		wantHost string
		want     veles.ValidationStatus
		wantErr  error
	}{
		{
			name:     "valid_token_reference_not_found",
			status:   http.StatusBadRequest,
			body:     `{"message":{"base":["Reference not found"]}}`,
			wantHost: "https://gitlab.com",
			want:     veles.ValidationValid,
		},
		{
			name:     "valid_token_custom_hostname_with_port",
			hostname: "code.example.com:8443",
			status:   http.StatusBadRequest,
			body:     `{"message":{"base":["Reference not found"]}}`,
			wantHost: "https://code.example.com:8443",
			want:     veles.ValidationValid,
		},
		{
			name:     "invalid_token_not_found",
			status:   http.StatusNotFound,
			body:     `{"message":"404 Not Found"}`,
			wantHost: "https://gitlab.com",
			want:     veles.ValidationInvalid,
		},
		{
			name:     "invalid_token_unauthorized",
			status:   http.StatusUnauthorized,
			wantHost: "https://gitlab.com",
			want:     veles.ValidationInvalid,
		},
		{
			name:     "other_bad_request",
			status:   http.StatusBadRequest,
			body:     `{"message":{"base":["Pipelines are disabled!"]}}`,
			wantHost: "https://gitlab.com",
			want:     veles.ValidationFailed,
			wantErr:  cmpopts.AnyError,
		},
		{
			name:     "redirect_not_followed",
			status:   http.StatusFound,
			wantHost: "https://gitlab.com",
			want:     veles.ValidationFailed,
			wantErr:  cmpopts.AnyError,
		},
		{
			name:     "server_error",
			status:   http.StatusInternalServerError,
			wantHost: "https://gitlab.com",
			want:     veles.ValidationFailed,
			wantErr:  cmpopts.AnyError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotRefs []string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost {
					t.Errorf("method = %q, want %q", r.Method, http.MethodPost)
				}
				if want := "/api/v4/projects/" + detectorProjectID + "/trigger/pipeline"; r.URL.Path != want {
					t.Errorf("path = %q, want %q", r.URL.Path, want)
				}
				if got := r.PostFormValue("token"); got != detectorToken {
					t.Errorf("token = %q, want %q", got, detectorToken)
				}
				gotRefs = append(gotRefs, r.PostFormValue("ref"))
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/elsewhere")
				}
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			serverURL, err := url.Parse(server.URL)
			if err != nil {
				t.Fatalf("url.Parse(%q) error: %v", server.URL, err)
			}

			transport := &triggerRedirectTransport{server: serverURL}
			v := gitlab.NewPipelineTriggerTokenValidator()
			v.HTTPC.Transport = transport

			// Validate twice to check that the ref is different each time.
			for range 2 {
				got, err := v.Validate(t.Context(), gitlab.PipelineTriggerToken{
					Token:     detectorToken,
					ProjectID: detectorProjectID,
					Hostname:  tc.hostname,
				})
				if !cmp.Equal(err, tc.wantErr, cmpopts.EquateErrors()) {
					t.Errorf("Validate() error = %v, want %v", err, tc.wantErr)
				}
				if got != tc.want {
					t.Errorf("Validate() = %v, want %v", got, tc.want)
				}
			}
			if transport.gotHost != tc.wantHost {
				t.Errorf("request host = %q, want %q", transport.gotHost, tc.wantHost)
			}
			if len(gotRefs) != 2 || gotRefs[0] == gotRefs[1] {
				t.Fatalf("got refs %q, want 2 different refs", gotRefs)
			}
			for _, ref := range gotRefs {
				if !strings.HasPrefix(ref, "osv-scalibr-nonexistent-ref-") {
					t.Errorf("ref = %q, want a nonexistent ref", ref)
				}
			}
		})
	}
}
