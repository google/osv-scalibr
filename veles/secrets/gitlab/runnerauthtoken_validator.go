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
	"net/http"
	"time"

	"github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
)

// NewRunnerAuthTokenValidator creates a new Validator for GitLab Runner
// authentication tokens.
//
// It sends a GET request to the runner Job Router discovery endpoint
// (/api/v4/runners/router/discovery) of the GitLab instance the token was
// found with (gitlab.com if none), passing the token in the Runner-Token
// header. Unlike POST /runners/verify, this endpoint only authenticates the
// runner and doesn't update its contacted_at timestamp or create a runner
// manager, so validation has no side effects.
//
// The endpoint returns 200 if Job Router is enabled and 501 if it isn't, both
// only after successful authentication, so either means the token is valid.
// 403 means it's invalid.
func NewRunnerAuthTokenValidator() *simplevalidate.Validator[RunnerAuthToken] {
	return &simplevalidate.Validator[RunnerAuthToken]{
		EndpointFunc: func(s RunnerAuthToken) (string, error) {
			hostname := s.Hostname
			if hostname == "" {
				hostname = "gitlab.com"
			}
			return "https://" + hostname + "/api/v4/runners/router/discovery", nil
		},
		HTTPMethod: http.MethodGet,
		HTTPHeaders: func(s RunnerAuthToken) map[string]string {
			return map[string]string{"Runner-Token": s.Token}
		},
		ValidResponseCodes:   []int{http.StatusOK, http.StatusNotImplemented},
		InvalidResponseCodes: []int{http.StatusForbidden},
		HTTPC: &http.Client{
			Timeout: 10 * time.Second,
			// Go forwards custom headers such as Runner-Token when it follows a
			// redirect to another host, which would leak the token.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}
