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
	"regexp"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/pair"
)

var (
	// Ensure constructor satisfies the interface at compile time.
	_ veles.Detector = NewFeatureFlagsClientTokenDetector()
)

const (
	// maxFFTokenLength is the length of a GitLab Feature Flags client token:
	// "glffct-" (7) + 20 characters, plus the one delimiter byte consumed by
	// ffTokenRe.
	maxFFTokenLength = 28
	// maxFFEndpointLength is the maximum length of a Feature Flags endpoint URL:
	// scheme (8), hostname (253), port (6), "/api/v4/feature_flags/unleash/"
	// (30) and a project ID (20).
	maxFFEndpointLength = 317
	// maxFFDistance is the maximum distance between elements to be considered for pairing.
	// 10 KiB is a good upper bound as credentials are typically close together in config files.
	maxFFDistance = 10 * 1 << 10 // 10 KiB
)

var (
	// ffTokenRe matches GitLab Feature Flags client tokens.
	//
	// GitLab generates them as "glffct-" + Devise.friendly_token, which is 20
	// URL-safe base64 characters (see app/models/operations/feature_flags_client.rb
	// and lib/authn/token_field/base.rb). GitLab's own secret detection pattern
	// is `glffct-[0-9a-zA-Z_-]{20}`. The token is capture group 1; the trailing
	// group ensures that it is not the start of a longer token.
	ffTokenRe = regexp.MustCompile(`\b(glffct-[0-9a-zA-Z_-]{20})(?:[^0-9a-zA-Z_-]|$)`)

	// ffEndpointRe matches GitLab Feature Flags Unleash API URLs.
	// Example: https://gitlab.com/api/v4/feature_flags/unleash/79858780
	ffEndpointRe = regexp.MustCompile(`https?://[a-zA-Z0-9][-a-zA-Z0-9.]*[a-zA-Z0-9](?::\d+)?/api/v4/feature_flags/unleash/\d+\b`)
)

// NewFeatureFlagsClientTokenDetector returns a new Detector that matches GitLab Feature Flags Client Tokens.
// It uses pair detection to find token and endpoint URL pairs.
// When both are found together, it returns a complete FeatureFlagsClientToken.
// When only the token is found, it returns FeatureFlagsClientToken with only the token field.
func NewFeatureFlagsClientTokenDetector() veles.Detector {
	return &pair.Detector{
		MaxElementLen: max(maxFFTokenLength, maxFFEndpointLength),
		MaxDistance:   maxFFDistance,
		FindA:         findFirstGroupMatches(ffTokenRe),
		FindB:         pair.FindAllMatches(ffEndpointRe),
		FromPair: func(p pair.Pair) (veles.Secret, bool) {
			return FeatureFlagsClientToken{
				Token:    string(p.A.Value),
				Endpoint: string(p.B.Value),
			}, true
		},
		FromPartialPair: func(p pair.Pair) (veles.Secret, bool) {
			// Only return partial match if it's the token (A)
			if p.A != nil {
				return FeatureFlagsClientToken{Token: string(p.A.Value)}, true
			}
			return nil, false
		},
	}
}

// findFirstGroupMatches returns a function that finds all matches of re and
// returns the first capture group of each.
func findFirstGroupMatches(re *regexp.Regexp) func(data []byte) []*pair.Match {
	return func(data []byte) []*pair.Match {
		idxs := re.FindAllSubmatchIndex(data, -1)
		out := make([]*pair.Match, 0, len(idxs))
		for _, m := range idxs {
			out = append(out, &pair.Match{Start: m[2], Value: data[m[2]:m[3]]})
		}
		return out
	}
}
