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

// DeployToken is a Veles Secret that holds relevant information for a
// GitLab Deploy Token (prefix `gldt-`).
type DeployToken struct {
	// Token is the deploy token itself.
	Token string
	// Username is the deploy token username (e.g. gitlab+deploy-token-123).
	// Empty if it wasn't found near the token.
	Username string
	// RepoURL is the URL of a repository the token was found with.
	// Empty if it wasn't found near the token.
	RepoURL string
}
