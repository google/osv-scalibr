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

package deepseekapikey_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	sv "github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
	"github.com/google/osv-scalibr/veles/secrets/deepseekapikey"
	"github.com/google/osv-scalibr/veles/velestest"
)

const validatorTestKey = "sk-15ac903f2e481u3d4f9g2u3ia8e2b73n"

func TestAcceptValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		deepseekapikey.NewAPIValidator(),
		velestest.WithTrueNegatives(deepseekapikey.APIKey{
			Key: "sk-osvscalibrinvaliddeepseekkey0000",
		}),
		velestest.WithBrokenTransport(func(v *sv.Validator[deepseekapikey.APIKey]) {
			v.HTTPC = velestest.BrokenClient
		}),
	)
}

// mockTransport redirects DeepSeek API requests to the test server.
type mockTransport struct {
	testServer *httptest.Server
}

func (m *mockTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "api.deepseek.com" {
		return nil, fmt.Errorf("unexpected host: %s, expected: api.deepseek.com", req.URL.Host)
	}
	cloned := req.Clone(req.Context())
	testURL, err := url.Parse(m.testServer.URL)
	if err != nil {
		return nil, err
	}
	cloned.URL.Scheme = testURL.Scheme
	cloned.URL.Host = testURL.Host
	return m.testServer.Client().Transport.RoundTrip(cloned)
}

// mockDeepSeekServer creates a mock DeepSeek API server for testing.
func mockDeepSeekServer(t *testing.T, expectedKey string, statusCode int) *httptest.Server {
	t.Helper()

	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/user/balance" {
			t.Errorf("unexpected request: %s %s, expected: GET /user/balance",
				r.Method, r.URL.Path)
			http.Error(w, "not found", http.StatusNotFound)
			return
		}

		if accept := r.Header.Get("Accept"); accept != "application/json" {
			t.Errorf("Accept = %q, want application/json", accept)
		}

		expectedAuth := "Bearer " + expectedKey
		if auth := r.Header.Get("Authorization"); auth != expectedAuth {
			t.Errorf("Authorization = %q, want %q", auth, expectedAuth)
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
	}))
}

func TestValidator(t *testing.T) {
	cases := []struct {
		name       string
		statusCode int
		want       veles.ValidationStatus
		wantErr    error
	}{
		{
			name:       "valid_key",
			statusCode: http.StatusOK,
			want:       veles.ValidationValid,
		},
		{
			name:       "invalid_key_unauthorized",
			statusCode: http.StatusUnauthorized,
			want:       veles.ValidationInvalid,
		},
		{
			name:       "rate_limited_but_likely_valid",
			statusCode: http.StatusTooManyRequests,
			want:       veles.ValidationValid,
		},
		{
			name:       "payment_required_but_likely_valid",
			statusCode: http.StatusPaymentRequired,
			want:       veles.ValidationValid,
		},
		{
			name:       "forbidden",
			statusCode: http.StatusForbidden,
			want:       veles.ValidationFailed,
			wantErr:    cmpopts.AnyError,
		},
		{
			name:       "server_error",
			statusCode: http.StatusInternalServerError,
			want:       veles.ValidationFailed,
			wantErr:    cmpopts.AnyError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := mockDeepSeekServer(t, validatorTestKey, tc.statusCode)
			defer server.Close()

			validator := deepseekapikey.NewAPIValidator()
			validator.HTTPC.Transport = &mockTransport{testServer: server}

			key := deepseekapikey.APIKey{Key: validatorTestKey}

			got, err := validator.Validate(t.Context(), key)

			if diff := cmp.Diff(tc.wantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("Validate() error mismatch (-want +got):\n%s", diff)
			}

			if got != tc.want {
				t.Errorf("Validate() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestValidator_DoesNotFollowRedirects(t *testing.T) {
	redirectFollowed := false
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user/balance":
			http.Redirect(w, r, "/redirected", http.StatusFound)
		case "/redirected":
			redirectFollowed = true
			w.WriteHeader(http.StatusOK)
		default:
			http.Error(w, "not found", http.StatusNotFound)
		}
	}))
	defer server.Close()

	validator := deepseekapikey.NewAPIValidator()
	validator.HTTPC.Transport = &mockTransport{testServer: server}

	got, err := validator.Validate(t.Context(), deepseekapikey.APIKey{Key: validatorTestKey})
	if redirectFollowed {
		t.Error("Validate() followed HTTP redirect, want redirects disabled")
	}
	if err == nil {
		t.Error("Validate() error = nil, want non-nil error on redirect response")
	}
	if got != veles.ValidationFailed {
		t.Errorf("Validate() = %v, want %v", got, veles.ValidationFailed)
	}
}
