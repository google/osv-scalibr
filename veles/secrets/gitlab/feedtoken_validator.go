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

// errPathSpecificFeedToken is returned when validating a path-specific Feed
// Token, which can only be validated against its own feed path.
var errPathSpecificFeedToken = errors.New("path-specific GitLab feed tokens can only be validated against the feed path they were generated for")

// NewFeedTokenValidator creates a new Validator for GitLab Feed Tokens.
//
// It performs a read-only GET request to the dashboard projects Atom feed at
// https://{hostname}/dashboard/projects.atom?feed_token={token}. If the
// request returns HTTP 200, the token is valid. If it returns 401
// Unauthorized or 403 Forbidden, the token is invalid. Other responses
// (including redirects, which are not followed) return ValidationFailed.
//
// If the hostname is empty, it defaults to gitlab.com.
//
// Path-specific feed tokens (`glft-<HMAC-SHA256 hex>-<user ID>`) only work
// for the feed path they were generated for, which isn't known here. For
// them it returns ValidationFailed without sending a request, instead of
// wrongly reporting them as invalid.
func NewFeedTokenValidator() *simplevalidate.Validator[FeedToken] {
	return &simplevalidate.Validator[FeedToken]{
		EndpointFunc: func(secret FeedToken) (string, error) {
			if feedPathSpecificTokenRe.MatchString(secret.Token) {
				return "", errPathSpecificFeedToken
			}
			hostname := secret.Hostname
			if hostname == "" {
				hostname = "gitlab.com"
			}
			u := url.URL{
				Scheme:   "https",
				Host:     hostname,
				Path:     "/dashboard/projects.atom",
				RawQuery: url.Values{"feed_token": {secret.Token}}.Encode(),
			}
			return u.String(), nil
		},
		HTTPMethod: http.MethodGet,
		HTTPHeaders: func(_ FeedToken) map[string]string {
			return map[string]string{
				"Accept": "application/atom+xml",
			}
		},
		ValidResponseCodes:   []int{http.StatusOK},
		InvalidResponseCodes: []int{http.StatusUnauthorized, http.StatusForbidden},
		HTTPC: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}
