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
	"crypto/rand"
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

// NewPipelineTriggerTokenValidator creates a new Validator for GitLab Pipeline
// Trigger Tokens.
//
// GitLab only accepts trigger tokens on
// POST /api/v4/projects/{project ID}/trigger/pipeline. To avoid starting a
// pipeline, the request asks for a random ref that doesn't exist. GitLab looks
// up the token first and then rejects the missing ref before it creates a
// pipeline (app/services/ci/pipeline_trigger_service.rb,
// lib/gitlab/ci/pipeline/chain/validate/repository.rb):
//   - 400 Bad Request with "Reference not found" means the token is valid.
//   - 401 Unauthorized and 404 Not Found mean the token is invalid for the
//     project.
//   - Other responses, e.g. 400 because pipelines are disabled, return
//     ValidationFailed.
//
// The project ID is required. If the hostname is empty, it defaults to
// gitlab.com.
func NewPipelineTriggerTokenValidator() *simplevalidate.Validator[PipelineTriggerToken] {
	return &simplevalidate.Validator[PipelineTriggerToken]{
		EndpointFunc: func(secret PipelineTriggerToken) (string, error) {
			if secret.ProjectID == "" {
				return "", errors.New("project ID is required for validation")
			}
			hostname := secret.Hostname
			if hostname == "" {
				hostname = "gitlab.com"
			}
			return fmt.Sprintf("https://%s/api/v4/projects/%s/trigger/pipeline",
				hostname, url.PathEscape(secret.ProjectID)), nil
		},
		HTTPMethod: http.MethodPost,
		HTTPHeaders: func(_ PipelineTriggerToken) map[string]string {
			return map[string]string{
				"Content-Type": "application/x-www-form-urlencoded",
			}
		},
		Body: func(secret PipelineTriggerToken) (string, error) {
			return url.Values{
				"token": {secret.Token},
				// Random, so that it can't match an existing branch or tag.
				"ref": {"osv-scalibr-nonexistent-ref-" + rand.Text()},
			}.Encode(), nil
		},
		InvalidResponseCodes:   []int{http.StatusUnauthorized, http.StatusNotFound},
		StatusFromResponseBody: triggerTokenStatusFromBody,
		HTTPC: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// triggerTokenStatusFromBody returns ValidationValid if GitLab accepted the
// token and only rejected the missing ref.
func triggerTokenStatusFromBody(body io.Reader) (veles.ValidationStatus, error) {
	b, err := io.ReadAll(io.LimitReader(body, 10*1<<10))
	if err != nil {
		return veles.ValidationFailed, err
	}
	if strings.Contains(string(b), "Reference not found") {
		return veles.ValidationValid, nil
	}
	return veles.ValidationFailed, errors.New("unexpected response from GitLab")
}
