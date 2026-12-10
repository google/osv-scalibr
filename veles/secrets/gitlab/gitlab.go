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

// PipelineTriggerToken is a Veles Secret that holds relevant information for a
// GitLab Pipeline Trigger Token (prefix `glptt-`). Pipeline trigger tokens
// are used to trigger CI/CD pipelines through the API.
type PipelineTriggerToken struct {
	Token string
	// ProjectID is the numeric ID of the project from a nearby GitLab project
	// URL, if one was found.
	ProjectID string
	// Hostname is the hostname from a nearby GitLab project URL, including the
	// port if there is one (e.g. "gitlab.com"), if one was found.
	Hostname string
}
