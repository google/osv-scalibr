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

// Package gitrepourlparser parses the URLs of Git repositories hosted on
// platforms such as GitLab and GitHub.
package gitrepourlparser

import (
	"net/url"
	"slices"
	"strings"
)

// RepoInfo holds the parts of a Git repository URL.
type RepoInfo struct {
	// Scheme is the URL scheme: "https", "http" or "ssh". It is "ssh" for
	// scp-style URLs.
	Scheme string
	// Host is the hostname, with the port if the URL has one (e.g.,
	// "gitlab.com", "git.example.com:8443").
	Host string
	// Namespace is the path of the owner, group or nested groups (e.g.,
	// "org/backend").
	Namespace string
	// Project is the repository name (e.g., "api-service").
	Project string
	// FullPath is the complete repository path: namespace/project (e.g.,
	// "org/backend/api-service").
	FullPath string
}

// ParseRepoURL extracts the scheme, host, namespace and project from a Git
// repository URL. Supports both HTTP(S) and SSH formats:
//   - HTTPS: https://gitlab.com/org/backend/api-service.git
//   - HTTP: http://git.example.com/org/backend/api-service.git
//   - SSH (scp-style): git@github.com:org/api-service.git
//   - SSH (URL-style): ssh://git@gitlab.com/org/backend/api-service.git
//
// Returns nil if the URL cannot be parsed, has no host, or doesn't contain at
// least a non-empty namespace and project.
func ParseRepoURL(rawURL string) *RepoInfo {
	if scp, ok := strings.CutPrefix(rawURL, "git@"); ok {
		// scp-style URLs separate the host and path with a colon, which url.Parse
		// would read as the start of a port. They can't contain a port.
		host, path, ok := strings.Cut(scp, ":")
		if !ok {
			return nil
		}
		rawURL = "ssh://" + host + "/" + path
	}

	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return nil
	}

	fullPath := strings.TrimPrefix(u.Path, "/")
	fullPath = strings.TrimSuffix(fullPath, "/")
	fullPath = strings.TrimSuffix(fullPath, ".git")

	segments := strings.Split(fullPath, "/")
	if len(segments) < 2 || slices.Contains(segments, "") {
		return nil
	}

	// The last segment is the project, everything before it is the namespace.
	last := len(segments) - 1
	return &RepoInfo{
		Scheme:    u.Scheme,
		Host:      u.Host,
		Namespace: strings.Join(segments[:last], "/"),
		Project:   segments[last],
		FullPath:  fullPath,
	}
}
