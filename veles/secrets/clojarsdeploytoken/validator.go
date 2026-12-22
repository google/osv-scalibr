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

package clojarsdeploytoken

import (
	"encoding/base64"
	"errors"
	"net/http"
	"time"

	"github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
)

// Validator is a validator for Clojars Deploy Tokens.
type Validator struct {
	HTTPC    *http.Client
	Endpoint string
}

// NewValidator creates a new Validator for Clojars Deploy Tokens.
// It uses a "canary" logic by attempting a non-destructive PUT request
// to a core namespace (e.g., /clojure/clojure).
// This ensures we verify the token without actually modifying any packages.
//
// Returns:
// - veles.ValidationValid if HTTP 403 (Authenticated, but restricted).
// - veles.ValidationInvalid if HTTP 401 (Unauthenticated).
// - veles.ValidationFailed if Username or Token is empty.
func NewValidator() *simplevalidate.Validator[ClojarsDeployToken] {
	return &simplevalidate.Validator[ClojarsDeployToken]{
		EndpointFunc: func(k ClojarsDeployToken) (string, error) {
			if k.Username == "" {
				return "", errors.New("username not present; cannot validate token alone")
			}
			if k.Token == "" {
				return "", errors.New("token not present; cannot validate")
			}
			return "https://repo.clojars.org/clojure/clojure/9.9.9/dummy.pom", nil
		},
		HTTPMethod: http.MethodPut,
		// Body is removed per reviewer feedback as curl confirmed it's not required for 403/401.
		HTTPHeaders: func(k ClojarsDeployToken) map[string]string {
			// Clojars uses Basic Auth: base64(username:token)
			auth := k.Username + ":" + k.Token
			return map[string]string{
				"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(auth)),
				"Content-Type":  "text/plain",
			}
		},
		// 403 is "Valid" because Clojars recognized the user but blocked the specific write.
		ValidResponseCodes:   []int{http.StatusForbidden},
		InvalidResponseCodes: []int{http.StatusUnauthorized},
		HTTPC: &http.Client{
			Timeout: 10 * time.Second,
		},
	}
}
