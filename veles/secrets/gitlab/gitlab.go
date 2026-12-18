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

// Package gitlab contains Veles Secret types and Detectors for GitLab tokens.
package gitlab

// FeedToken is a Veles Secret that holds relevant information for a
// GitLab Feed Token (prefix `glft-`). Token is a standard, routable or
// path-specific feed token.
type FeedToken struct {
	Token string
	// Hostname is the hostname from a nearby feed URL (e.g. "gitlab.com"), if
	// one was found. It is used to validate tokens of self-managed instances.
	Hostname string
}

// OAuthCredentials is a Veles Secret that holds relevant information for
// GitLab OAuth Application credentials (prefix `gloas-`).
type OAuthCredentials struct {
	// ClientID is the OAuth application ID (64 lowercase hex characters).
	ClientID string
	// ClientSecret is the OAuth application secret (`gloas-` prefix).
	ClientSecret string
	// Hostname is the URL of the GitLab instance found near the credentials.
	// Empty means gitlab.com.
	Hostname string
}
