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
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"time"

	gitlabcommon "github.com/google/osv-scalibr/veles/secrets/common/gitlab"
	"github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
)

// NewDeployTokenValidator creates a new Validator for GitLab Deploy Tokens.
//
// It sends a GET request with Basic Auth (username:token) to the repository's
// info/refs?service=git-upload-pack endpoint, the read-only endpoint Git
// clients use at the start of a clone or fetch:
//   - 200 OK: the token is valid and can read the repository.
//   - 403 Forbidden: the token is valid but can't read the repository, e.g.
//     because it only has registry scopes.
//   - 401 Unauthorized: the username/token pair is invalid for the repository.
//     GitLab also returns this for tokens that belong to another project
//     (deploy_token_check in lib/gitlab/auth.rb).
//
// Any other response returns ValidationFailed. Validation needs both the
// username and the repository URL; tokens found without them return
// ValidationFailed.
func NewDeployTokenValidator() *simplevalidate.Validator[DeployToken] {
	return &simplevalidate.Validator[DeployToken]{
		EndpointFunc: deployTokenEndpoint,
		HTTPMethod:   http.MethodGet,
		HTTPHeaders: func(s DeployToken) map[string]string {
			auth := base64.StdEncoding.EncodeToString([]byte(s.Username + ":" + s.Token))
			return map[string]string{"Authorization": "Basic " + auth}
		},
		ValidResponseCodes:   []int{http.StatusOK, http.StatusForbidden},
		InvalidResponseCodes: []int{http.StatusUnauthorized},
		HTTPC: &http.Client{
			Timeout: 10 * time.Second,
			// Don't follow redirects so the credentials aren't sent elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// deployTokenEndpoint returns the info/refs URL of the token's repository.
// SSH repository URLs are validated over HTTPS on the same host.
func deployTokenEndpoint(s DeployToken) (string, error) {
	if s.Username == "" || s.RepoURL == "" {
		return "", errors.New("username and repository URL are required for validation")
	}
	info := gitlabcommon.ParseRepoURL(s.RepoURL)
	if info == nil {
		return "", fmt.Errorf("failed to parse repository URL %q", s.RepoURL)
	}
	scheme, host := info.Scheme, info.Host
	if scheme != "http" && scheme != "https" {
		// An SSH port isn't the HTTPS port, so drop it.
		scheme = "https"
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
	}
	return fmt.Sprintf("%s://%s/%s.git/info/refs?service=git-upload-pack", scheme, host, info.FullPath), nil
}
