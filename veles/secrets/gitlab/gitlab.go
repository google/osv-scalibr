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

// FeatureFlagsClientToken is a Veles Secret that holds relevant information for a
// GitLab Feature Flags client token (prefix `glffct-`), used by Unleash
// clients as the instance ID to read a project's feature flags.
type FeatureFlagsClientToken struct {
	// Token is the Feature Flags client token.
	Token string
	// Endpoint is the Unleash API URL found near the token, e.g.
	// https://gitlab.com/api/v4/feature_flags/unleash/<project ID>.
	Endpoint string
}
