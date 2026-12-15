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

// SCIMToken is a Veles Secret that holds relevant information for a
// GitLab SCIM Token (prefix `glsoat-`).
type SCIMToken struct {
	// Token is the SCIM token itself.
	Token string
	// URL is the base URL of the SCIM API the token was found with, e.g.
	// https://gitlab.com/api/scim/v2/groups/my-group for a group or
	// https://gitlab.example.com/api/scim/v2/application for an instance.
	// Empty if it wasn't found near the token.
	URL string
}
