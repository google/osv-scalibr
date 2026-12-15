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

// RunnerAuthToken is a Veles Secret that holds relevant information for a
// GitLab Runner authentication token (prefix `glrt-`, or `glrtr-` for runners
// registered with a registration token).
type RunnerAuthToken struct {
	// Token is the runner authentication token.
	Token string
	// Hostname is the host (and optional port) of the GitLab instance found
	// near the token. Empty if none was found.
	Hostname string
}
