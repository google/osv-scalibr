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
	"time"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
)

var (
	_ veles.Validator[FeatureFlagsClientToken] = NewFeatureFlagsClientTokenValidator()
)

// NewFeatureFlagsClientTokenValidator creates a new Validator for GitLab
// Feature Flags client tokens.
//
// It sends a GET request to the detected Unleash API URL
// (e.g. https://gitlab.com/api/v4/feature_flags/unleash/79858780) with the
// token in the UNLEASH-INSTANCEID header, which is how GitLab authenticates
// Unleash clients (see lib/api/unleash.rb). GitLab documents this endpoint as
// a no-op that returns 200 OK once the token is authorized, so it has no side
// effects and doesn't return any feature flag data.
//   - 200 OK means the token is valid for the project.
//   - 401 Unauthorized means the token is invalid.
func NewFeatureFlagsClientTokenValidator() *simplevalidate.Validator[FeatureFlagsClientToken] {
	return &simplevalidate.Validator[FeatureFlagsClientToken]{
		EndpointFunc: func(secret FeatureFlagsClientToken) (string, error) {
			// The project ID is part of the endpoint and is required by GitLab.
			if secret.Endpoint == "" {
				return "", errors.New("endpoint is required for validation")
			}
			return secret.Endpoint, nil
		},
		HTTPMethod: http.MethodGet,
		HTTPHeaders: func(secret FeatureFlagsClientToken) map[string]string {
			return map[string]string{
				"Unleash-Instanceid": secret.Token,
			}
		},
		ValidResponseCodes:   []int{http.StatusOK},
		InvalidResponseCodes: []int{http.StatusUnauthorized},
		HTTPC: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}
