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
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
)

// NewSCIMTokenValidator creates a new Validator for GitLab SCIM Tokens.
//
// It sends a GET request to the /Users endpoint of the SCIM API URL found with
// the token, with the token as a bearer token. The request filters for an ID
// that doesn't exist, so that no user data is returned:
//   - 200 OK: the token is valid.
//   - 401 Unauthorized: the token is invalid for this group or instance. GitLab
//     also returns this for tokens that belong to another group
//     (check_access_to_group! in ee/lib/api/scim/group_scim.rb).
//
// Any other response returns ValidationFailed. In particular, GitLab returns
// 403 or 404 without saying whether the token is valid if the group doesn't
// exist or if SAML or SCIM isn't available. Tokens found without a URL return
// ValidationFailed.
func NewSCIMTokenValidator() *simplevalidate.Validator[SCIMToken] {
	return &simplevalidate.Validator[SCIMToken]{
		EndpointFunc: func(s SCIMToken) (string, error) {
			if s.URL == "" {
				return "", errors.New("SCIM API URL is required for validation")
			}
			query := url.Values{"filter": {`id eq "osv-scalibr-nonexistent-id"`}}
			return s.URL + "/Users?" + query.Encode(), nil
		},
		HTTPMethod: http.MethodGet,
		HTTPHeaders: func(s SCIMToken) map[string]string {
			return map[string]string{"Authorization": "Bearer " + s.Token}
		},
		ValidResponseCodes:   []int{http.StatusOK},
		InvalidResponseCodes: []int{http.StatusUnauthorized},
		HTTPC: &http.Client{
			Timeout: 10 * time.Second,
			// Don't follow redirects so the token isn't sent elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}
