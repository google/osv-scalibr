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

package deepseekapikey

import (
	"net/http"
	"time"

	sv "github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
)

const (
	// deepseekAPIEndpoint is the DeepSeek user balance API endpoint.
	deepseekAPIEndpoint = "https://api.deepseek.com/user/balance"
	// validationTimeout is the timeout for API validation requests.
	validationTimeout = 10 * time.Second
)

// NewAPIValidator creates a new DeepSeek API key Validator.
// It performs a read-only GET request to the DeepSeek user balance endpoint
// using the API key in the Authorization header. HTTP redirects are disabled.
// If the request returns HTTP 200, 402, or 429, the key is considered valid.
// If 401 Unauthorized, the key is invalid.
// Other errors (including 3xx redirects and 403 Forbidden) return
// ValidationFailed.
func NewAPIValidator() *sv.Validator[APIKey] {
	return &sv.Validator[APIKey]{
		Endpoint:   deepseekAPIEndpoint,
		HTTPMethod: http.MethodGet,
		HTTPHeaders: func(s APIKey) map[string]string {
			return map[string]string{
				"Accept":        "application/json",
				"Authorization": "Bearer " + s.Key,
			}
		},
		ValidResponseCodes: []int{
			http.StatusOK,
			http.StatusPaymentRequired,
			http.StatusTooManyRequests,
		},
		InvalidResponseCodes: []int{http.StatusUnauthorized},
		HTTPC: &http.Client{
			Timeout: validationTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}
