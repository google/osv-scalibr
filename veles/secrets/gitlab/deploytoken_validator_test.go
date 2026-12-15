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

package gitlab_test

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/osv-scalibr/veles"
	sv "github.com/google/osv-scalibr/veles/secrets/common/simplevalidate"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

func TestAcceptDeployTokenValidator(t *testing.T) {
	velestest.AcceptValidator(
		t,
		gitlab.NewDeployTokenValidator(),
		velestest.WithTrueNegatives(gitlab.DeployToken{
			Token:    "gldt-osvscalibrinvalid0000",
			Username: "gitlab+deploy-token-1",
			RepoURL:  "https://gitlab.com/gitlab-org/gitlab.git",
		}),
		velestest.WithMalformedSecrets(
			gitlab.DeployToken{Token: deployTokenLegacy},
			gitlab.DeployToken{
				Token:    deployTokenLegacy,
				Username: deployUsername,
				RepoURL:  "https://gitlab.com/onlyone.git",
			},
		),
		velestest.WithBrokenTransport(func(v *sv.Validator[gitlab.DeployToken]) {
			v.HTTPC = velestest.BrokenClient
		}),
	)
}

// mockDeployTokenServer returns a server that expects a git-upload-pack
// info/refs request for group/project with the given credentials.
func mockDeployTokenServer(t *testing.T, username, token string, status int) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("r.Method = %q, want %q", r.Method, http.MethodGet)
		}
		if got, want := r.URL.Path, "/group/project.git/info/refs"; got != want {
			t.Errorf("r.URL.Path = %q, want %q", got, want)
		}
		if got, want := r.URL.Query().Get("service"), "git-upload-pack"; got != want {
			t.Errorf("service = %q, want %q", got, want)
		}
		u, p, ok := r.BasicAuth()
		if !ok || u != username || p != token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if status == http.StatusFound {
			w.Header().Set("Location", "/elsewhere")
		}
		w.WriteHeader(status)
	}))
}

func TestDeployTokenValidator(t *testing.T) {
	cases := []struct {
		name     string
		username string
		token    string
		status   int
		repoPath string
		want     veles.ValidationStatus
		wantErr  bool
	}{
		{
			name:     "valid_token",
			username: deployUsername,
			token:    deployTokenLegacy,
			status:   http.StatusOK,
			repoPath: "/group/project.git",
			want:     veles.ValidationValid,
		},
		{
			name:     "valid_token_without_repo_access",
			username: deployUsername,
			token:    deployTokenLegacy,
			status:   http.StatusForbidden,
			repoPath: "/group/project.git",
			want:     veles.ValidationValid,
		},
		{
			name:     "valid_token_url_without_git_suffix",
			username: deployUsername,
			token:    deployTokenLegacy,
			status:   http.StatusOK,
			repoPath: "/group/project",
			want:     veles.ValidationValid,
		},
		{
			name:     "invalid_token",
			username: deployUsername,
			token:    otherDeployTokenLegacy,
			status:   http.StatusOK,
			repoPath: "/group/project.git",
			want:     veles.ValidationInvalid,
		},
		{
			name:     "wrong_username",
			username: "gitlab+deploy-token-1",
			token:    deployTokenLegacy,
			status:   http.StatusOK,
			repoPath: "/group/project.git",
			want:     veles.ValidationInvalid,
		},
		{
			name:     "repository_not_found",
			username: deployUsername,
			token:    deployTokenLegacy,
			status:   http.StatusNotFound,
			repoPath: "/group/project.git",
			want:     veles.ValidationFailed,
			wantErr:  true,
		},
		{
			name:     "redirect_not_followed",
			username: deployUsername,
			token:    deployTokenLegacy,
			status:   http.StatusFound,
			repoPath: "/group/project.git",
			want:     veles.ValidationFailed,
			wantErr:  true,
		},
		{
			name:     "server_error",
			username: deployUsername,
			token:    deployTokenLegacy,
			status:   http.StatusInternalServerError,
			repoPath: "/group/project.git",
			want:     veles.ValidationFailed,
			wantErr:  true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := mockDeployTokenServer(t, deployUsername, deployTokenLegacy, tc.status)
			defer server.Close()

			v := gitlab.NewDeployTokenValidator()
			secret := gitlab.DeployToken{
				Token:    tc.token,
				Username: tc.username,
				RepoURL:  server.URL + tc.repoPath,
			}
			got, err := v.Validate(t.Context(), secret)
			if (err != nil) != tc.wantErr {
				t.Errorf("Validate() error = %v, want error: %t", err, tc.wantErr)
			}
			if got != tc.want {
				t.Errorf("Validate() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDeployTokenValidator_endpoint(t *testing.T) {
	cases := []struct {
		name    string
		repoURL string
		want    string
	}{
		{
			name:    "https_url",
			repoURL: "https://gitlab.com/org/backend/api-service.git",
			want:    "https://gitlab.com/org/backend/api-service.git/info/refs?service=git-upload-pack",
		},
		{
			name:    "https_url_with_port",
			repoURL: "https://gitlab.example.com:8443/group/project.git",
			want:    "https://gitlab.example.com:8443/group/project.git/info/refs?service=git-upload-pack",
		},
		{
			name:    "scp_style_ssh_url",
			repoURL: "git@gitlab.com:group/project.git",
			want:    "https://gitlab.com/group/project.git/info/refs?service=git-upload-pack",
		},
		{
			name:    "ssh_url_with_port",
			repoURL: "ssh://git@gitlab.example.com:2222/group/project.git",
			want:    "https://gitlab.example.com/group/project.git/info/refs?service=git-upload-pack",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got string
			v := gitlab.NewDeployTokenValidator()
			v.HTTPC = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				got = r.URL.String()
				return &http.Response{StatusCode: http.StatusOK, Body: http.NoBody}, nil
			})}
			secret := gitlab.DeployToken{
				Token:    deployTokenLegacy,
				Username: deployUsername,
				RepoURL:  tc.repoURL,
			}
			if _, err := v.Validate(t.Context(), secret); err != nil {
				t.Fatalf("Validate() error: %v", err)
			}
			if got != tc.want {
				t.Errorf("request URL = %q, want %q", got, tc.want)
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}
