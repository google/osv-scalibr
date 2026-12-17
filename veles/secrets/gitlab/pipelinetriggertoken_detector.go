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
	"bytes"
	"regexp"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/ntuple"
)

const (
	// triggerTokenPrefixLen is the length of the `glptt-` prefix.
	triggerTokenPrefixLen = 6
	// maxTriggerTokenLen is the length of the longest GitLab Pipeline Trigger
	// Token: the `glptt-` prefix followed by 40 characters.
	maxTriggerTokenLen = triggerTokenPrefixLen + 40
	// maxTriggerURLLen is the maximum length of a GitLab project URL.
	maxTriggerURLLen = 300
	// maxTriggerDistance is the maximum distance between a token and a project
	// URL for them to be paired. Credentials are usually close together in
	// config files and scripts.
	maxTriggerDistance = 10 * 1 << 10 // 10 KiB
)

// triggerTokenRe matches GitLab Pipeline Trigger Tokens.
//
// Current tokens are the `glptt-` prefix followed by `Devise.friendly_token`
// (app/models/ci/trigger.rb, lib/authn/token_field/base.rb): 20 characters
// of URL-safe base64. Older tokens are the prefix followed by 40 hex
// characters, and GitLab's own secret detection pattern
// (secret_detection_patterns.js) accepts 40 characters of the URL-safe base64
// alphabet.
//
// The token alphabet contains `-`, so `\b` can't be used as the right
// boundary. Instead, the regex matches one character more than the longest
// token and findTriggerToken only keeps matches with a valid length. This
// rejects tokens that are followed by further token characters.
var triggerTokenRe = regexp.MustCompile(`\bglptt-[0-9A-Za-z_-]{20,41}`)

// triggerProjectURLRe matches GitLab project URLs, capturing the hostname
// (with the port, if any) and the numeric project ID, e.g.
// https://gitlab.com/api/v4/projects/79858780/trigger/pipeline.
var triggerProjectURLRe = regexp.MustCompile(`https?://([a-zA-Z0-9][-a-zA-Z0-9.]*[a-zA-Z0-9](?::\d+)?)/(?:api/v4/)?projects/(\d+)`)

var _ veles.Detector = NewPipelineTriggerTokenDetector()

// NewPipelineTriggerTokenDetector returns a new Detector that matches GitLab
// Pipeline Trigger Tokens.
//
// If a GitLab project URL is found near the token, its hostname and project
// ID are added to the returned PipelineTriggerToken. Otherwise only the token
// is returned.
func NewPipelineTriggerTokenDetector() veles.Detector {
	return &ntuple.Detector{
		// One more than the longest token, see triggerTokenRe.
		MaxElementLen: max(maxTriggerTokenLen+1, maxTriggerURLLen),
		MaxDistance:   maxTriggerDistance,
		Finders: []ntuple.Finder{
			findTriggerToken,
			ntuple.FindAllMatches(triggerProjectURLRe),
		},
		FromTuple: func(ms []ntuple.Match) (veles.Secret, bool) {
			m := triggerProjectURLRe.FindSubmatch(ms[1].Value)
			if m == nil {
				return nil, false
			}
			return PipelineTriggerToken{
				Token:     string(ms[0].Value),
				Hostname:  string(m[1]),
				ProjectID: string(m[2]),
			}, true
		},
		FromPartial: func(m ntuple.Match) (veles.Secret, bool) {
			// Only a lone token is a secret, a lone project URL isn't. FinderIndex
			// isn't set on partial matches, so check the prefix instead.
			if !bytes.HasPrefix(m.Value, []byte("glptt-")) {
				return nil, false
			}
			return PipelineTriggerToken{Token: string(m.Value)}, true
		},
	}
}

// findTriggerToken returns all Pipeline Trigger Tokens with a valid length.
func findTriggerToken(data []byte) []ntuple.Match {
	var results []ntuple.Match
	for _, m := range triggerTokenRe.FindAllIndex(data, -1) {
		l := m[1] - m[0] - triggerTokenPrefixLen
		if l != 20 && l != 40 {
			continue
		}
		results = append(results, ntuple.Match{
			Start: m[0],
			End:   m[1],
			Value: data[m[0]:m[1]],
		})
	}
	return results
}
