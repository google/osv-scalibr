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
	// maxSCIMTokenLength is the length of a GitLab SCIM Token: "glsoat-" (7)
	// and 20 characters, plus one trailing delimiter character.
	maxSCIMTokenLength = 28
	// maxSCIMURLLength is the maximum length of a SCIM API URL match. Hostnames
	// are limited to 253 characters and GitLab limits group paths to 255.
	maxSCIMURLLength = 600
	// maxSCIMDistance is the maximum distance between the token and the URL for
	// them to be grouped together.
	maxSCIMDistance = 10 * 1 << 10 // 10 KiB
)

var (
	// scimTokenRe matches GitLab SCIM Tokens: the glsoat- prefix followed by 20
	// URL-safe base64 characters. The first group holds the token; the trailing
	// non-token character (or end of input) bounds its length.
	//
	// Based on GitLab's own secret detection patterns:
	// https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/assets/javascripts/lib/utils/secret_detection_patterns.js
	scimTokenRe = regexp.MustCompile(`\b(glsoat-[0-9A-Za-z_-]{20})(?:[^0-9A-Za-z_-]|$)`)
	// scimURLRe matches the base URL of GitLab's SCIM API, for a top-level group
	// (/api/scim/v2/groups/<group>) or a whole instance
	// (/api/scim/v2/application). Any hostname is accepted since self-managed
	// instances can use arbitrary domains, and GitLab can be installed under a
	// relative URL (e.g. https://example.com/gitlab).
	scimURLRe = regexp.MustCompile(`https?://[a-zA-Z0-9](?:[-a-zA-Z0-9.]{0,251}[a-zA-Z0-9])?(?::[0-9]{1,5})?(?:/[a-zA-Z0-9_-]{1,20}){0,2}/api/scim/v2/(?:application\b|groups/[a-zA-Z0-9_.](?:[a-zA-Z0-9_.-]{0,253}[a-zA-Z0-9_-])?)`)
)

var _ veles.Detector = NewSCIMTokenDetector()

// NewSCIMTokenDetector returns a new Detector that matches GitLab SCIM Tokens.
//
// When a token is found together with a SCIM API URL, both are returned in a
// SCIMToken. Otherwise only the token is returned.
func NewSCIMTokenDetector() veles.Detector {
	return &ntuple.Detector{
		MaxElementLen: max(maxSCIMTokenLength, maxSCIMURLLength),
		MaxDistance:   maxSCIMDistance,
		Finders: []ntuple.Finder{
			ntuple.FindAllMatchesGroup(scimTokenRe),
			ntuple.FindAllMatches(scimURLRe),
		},
		FromTuple: func(ms []ntuple.Match) (veles.Secret, bool) {
			return SCIMToken{
				Token: string(ms[0].Value),
				URL:   string(ms[1].Value),
			}, true
		},
		FromPartial: func(m ntuple.Match) (veles.Secret, bool) {
			// A URL without a token isn't a secret.
			if !bytes.HasPrefix(m.Value, []byte("glsoat-")) {
				return nil, false
			}
			return SCIMToken{Token: string(m.Value)}, true
		},
	}
}
