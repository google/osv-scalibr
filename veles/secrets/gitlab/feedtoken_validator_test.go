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

const (
	validatorTestFeedToken         = "glft-dVtnfc2zBubZH1saymzz"
	validatorTestRoutableFeedToken = "glft-BfYFmMlb4yNC6b6RAV_tKm86MQp1OjJuOWMK.01.101nwm2v8"
	validatorTestPathFeedToken     = "glft-f4e7fb8c55853a18e7248a2b7e335428b0a30c784e57037db70f040b418300bc-12345"
)

func TestAcceptFeedTokenValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		gitlab.NewFeedTokenValidator(),
		velestest.WithTrueNegatives(gitlab.FeedToken{
			Token: "glft-osvscalibrinvalid0000",
		}),
		velestest.WithBrokenTransport(func(v *sv.Validator[gitlab.FeedToken]) {
			v.HTTPC = velestest.BrokenClient
		}),
	)
}

// feedRedirectTransport sends all requests to the test server and records the
// host they were originally sent to.
type feedRedirectTransport struct {
	server  *url.URL
	gotHost string
}

func (t *feedRedirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	t.gotHost = req.URL.Host
	req.URL.Scheme = t.server.Scheme
	req.URL.Host = t.server.Host
	return http.DefaultTransport.RoundTrip(req)
}

func mockGitlabFeedHandler(t *testing.T, wantToken string, status int) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("r.Method = %q, want %q", r.Method, http.MethodGet)
		}
		if r.URL.Path != "/dashboard/projects.atom" {
			t.Errorf("r.URL.Path = %q, want %q", r.URL.Path, "/dashboard/projects.atom")
		}
		if got := r.URL.Query().Get("feed_token"); got != wantToken {
			t.Errorf("feed_token = %q, want %q", got, wantToken)
		}
		w.WriteHeader(status)
	}
}

func TestFeedTokenValidator(t *testing.T) {
	cases := []struct {
		name       string
		token      string
		hostname   string
		httpStatus int
		wantHost   string
		want       veles.ValidationStatus
		wantErr    error
	}{
		{
			name:       "valid_token",
			httpStatus: http.StatusOK,
			wantHost:   "gitlab.com",
			want:       veles.ValidationValid,
		},
		{
			name:       "valid_token_custom_hostname",
			hostname:   "gitlab.example.com",
			httpStatus: http.StatusOK,
			wantHost:   "gitlab.example.com",
			want:       veles.ValidationValid,
		},
		{
			name:       "invalid_token_unauthorized",
			httpStatus: http.StatusUnauthorized,
			wantHost:   "gitlab.com",
			want:       veles.ValidationInvalid,
		},
		{
			name:       "invalid_token_forbidden",
			httpStatus: http.StatusForbidden,
			wantHost:   "gitlab.com",
			want:       veles.ValidationInvalid,
		},
		{
			name:       "valid_routable_token",
			token:      validatorTestRoutableFeedToken,
			httpStatus: http.StatusOK,
			wantHost:   "gitlab.com",
			want:       veles.ValidationValid,
		},
		{
			// Path-specific tokens only work for their own feed path, so no
			// request is sent.
			name:       "path_specific_token_not_validated",
			token:      validatorTestPathFeedToken,
			httpStatus: http.StatusOK,
			wantHost:   "",
			want:       veles.ValidationFailed,
			wantErr:    cmpopts.AnyError,
		},
		{
			name:       "redirect_not_followed",
			httpStatus: http.StatusFound,
			wantHost:   "gitlab.com",
			want:       veles.ValidationFailed,
			wantErr:    cmpopts.AnyError,
		},
		{
			name:       "server_error",
			httpStatus: http.StatusInternalServerError,
			wantHost:   "gitlab.com",
			want:       veles.ValidationFailed,
			wantErr:    cmpopts.AnyError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token := tc.token
			if token == "" {
				token = validatorTestFeedToken
			}
			server := httptest.NewServer(mockGitlabFeedHandler(t, token, tc.httpStatus))
			defer server.Close()
			serverURL, err := url.Parse(server.URL)
			if err != nil {
				t.Fatalf("url.Parse(%q) error: %v", server.URL, err)
			}

			transport := &feedRedirectTransport{server: serverURL}
			v := gitlab.NewFeedTokenValidator()
			v.HTTPC.Transport = transport

			got, err := v.Validate(t.Context(), gitlab.FeedToken{
				Token:    token,
				Hostname: tc.hostname,
			})
			if !cmp.Equal(err, tc.wantErr, cmpopts.EquateErrors()) {
				t.Errorf("Validate() error = %v, want %v", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("Validate() = %v, want %v", got, tc.want)
			}
			if transport.gotHost != tc.wantHost {
				t.Errorf("request host = %q, want %q", transport.gotHost, tc.wantHost)
			}
		})
	}
}
