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

package gitlab

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
)

const (
	httpClientTimeout   = 10 * time.Second
	gitlabOAuthEndpoint = "https://gitlab.com/oauth/token"
	dummyAuthCode       = "INVALID_AUTHORIZATION_CODE_FOR_VALIDATION"
	dummyRedirectURI    = "https://example.com/callback"
)

var (
	_ veles.Validator[OAuthCredentials] = NewOAuthCredentialsValidator()
)

// NewOAuthCredentialsValidator creates a new Validator for GitLab OAuth
// application credentials.
//
// It sends a POST to {hostname}/oauth/token (https://gitlab.com/oauth/token if
// no hostname was found) over HTTPS with the client_id and client_secret, using
// the authorization_code grant with a dummy, never-issued code. GitLab
// (Doorkeeper) authenticates the client before looking at the code, so:
//   - 401 Unauthorized (invalid_client) means the credentials are invalid.
//   - 400 Bad Request with error "invalid_grant" means the client authenticated
//     and only the dummy code was rejected, so the credentials are valid.
//
// Because the code is never valid, no access token is issued and nothing is
// revoked.
func NewOAuthCredentialsValidator() *simplevalidate.Validator[OAuthCredentials] {
	return &simplevalidate.Validator[OAuthCredentials]{
		EndpointFunc: func(secret OAuthCredentials) (string, error) {
			// Validation requires both client_id and client_secret
			if secret.ClientID == "" || secret.ClientSecret == "" {
				return "", errors.New("both ClientID and ClientSecret are required for validation")
			}

			hostname := secret.Hostname
			if hostname == "" {
				return gitlabOAuthEndpoint, nil
			}

			// Add https scheme if no scheme is present.
			if !strings.Contains(hostname, "://") {
				hostname = "https://" + hostname
			}

			u, err := url.Parse(hostname)
			if err != nil {
				return "", fmt.Errorf("invalid hostname %q: %w", secret.Hostname, err)
			}
			if u.Scheme != "https" {
				return "", fmt.Errorf("hostname %q must use https scheme", secret.Hostname)
			}
			if u.Host == "" {
				return "", fmt.Errorf("invalid hostname %q: missing host", secret.Hostname)
			}

			return strings.TrimSuffix(u.String(), "/") + "/oauth/token", nil
		},
		HTTPMethod: http.MethodPost,
		Body: func(secret OAuthCredentials) (string, error) {
			formData := url.Values{
				"client_id":     {secret.ClientID},
				"client_secret": {secret.ClientSecret},
				"code":          {dummyAuthCode},
				"grant_type":    {"authorization_code"},
				"redirect_uri":  {dummyRedirectURI},
			}
			return formData.Encode(), nil
		},
		HTTPHeaders: func(_ OAuthCredentials) map[string]string {
			return map[string]string{
				"Content-Type": "application/x-www-form-urlencoded",
			}
		},
		InvalidResponseCodes:   []int{http.StatusUnauthorized},
		StatusFromResponseBody: oauthStatusFromResponseBody,
		HTTPC: &http.Client{
			Timeout: httpClientTimeout,
			// Go resends the request body, which contains the client_secret, when
			// it follows a 307 or 308 redirect, even to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// oauthStatusFromResponseBody maps the OAuth error of a non-401 response to a
// validation status.
func oauthStatusFromResponseBody(body io.Reader) (veles.ValidationStatus, error) {
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.NewDecoder(body).Decode(&resp); err != nil {
		return veles.ValidationFailed, fmt.Errorf("decoding OAuth error response: %w", err)
	}
	switch resp.Error {
	case "invalid_grant":
		return veles.ValidationValid, nil
	case "invalid_client":
		return veles.ValidationInvalid, nil
	default:
		return veles.ValidationFailed, fmt.Errorf("unexpected OAuth error %q", resp.Error)
	}
}
