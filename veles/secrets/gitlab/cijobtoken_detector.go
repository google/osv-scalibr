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
	"github.com/google/osv-scalibr/veles/secrets/common/pair"
)

var (
	// Ensure constructor satisfies the interface at compile time.
	_ veles.Detector = NewCIJobTokenDetector()
)

const (
	// maxTokenLength is the maximum length of a GitLab CI/CD Job Token. JWT
	// tokens are the longest: about 800 to 1,400 characters, depending on the
	// size of the RSA key that the instance signs them with.
	maxTokenLength = 2048
	// maxHostnameLength is the maximum length of a hostname match: the scheme
	// ("https://"), the hostname (up to 253) and a port (":65535").
	maxHostnameLength = 267
	// maxDistance is the maximum distance between hostname and token to be considered for pairing.
	// 10 KiB is a good upper bound as credentials are typically close together in config files.
	maxDistance = 10 * 1 << 10 // 10 KiB
)

var (
	// jwtTokenRe matches JWT-based GitLab CI/CD Job Tokens
	// (glcbt-<header>.<payload>.<signature>). GitLab issues these only when
	// the namespace enables `jwt_ci_cd_job_token_enabled`.
	jwtTokenRe = regexp.MustCompile(`\bglcbt-eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`)

	// partitionedTokenRe matches the default GitLab CI/CD Job Token format:
	// glcbt-<partition ID in lowercase hex>_<20 character token>
	// (see lib/ci/builds/token_prefix.rb in GitLab). The token part is matched
	// greedily and its exact length is checked in findAllTokens, since RE2 has
	// no lookahead and the token can end in a non-word character.
	partitionedTokenRe = regexp.MustCompile(`\bglcbt-[0-9a-f]{1,5}_[0-9A-Za-z_-]{20,}`)
)

// hostnameRe matches hostnames, with an optional port, in http(s) URLs. Any hostname is accepted since
// self-hosted GitLab instances can use arbitrary domains (e.g. code.test.com).
// Examples: https://gitlab.example.com:8443, http://gitlab.com
var hostnameRe = regexp.MustCompile(`https?://([a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+(?::[0-9]{1,5})?)`)

// findAllHostnames returns a function which finds all hostnames in URLs.
// It extracts the hostname from the capture group in the regex match.
func findAllHostnames() func(data []byte) []*pair.Match {
	return func(data []byte) []*pair.Match {
		matches := hostnameRe.FindAllSubmatchIndex(data, -1)
		var results []*pair.Match
		for _, m := range matches {
			// m[0], m[1] = full match positions
			// m[2], m[3] = first capture group positions (the hostname)
			if len(m) >= 4 {
				results = append(results, &pair.Match{
					Start: m[0],            // Use the full match start position
					Value: data[m[2]:m[3]], // Extract the captured hostname
				})
			}
		}
		return results
	}
}

// NewCIJobTokenDetector returns a new Detector that matches GitLab CI/CD Job Tokens.
// It uses pair detection to find hostnames near tokens, enabling validation
// against self-hosted GitLab instances.
func NewCIJobTokenDetector() veles.Detector {
	return &pair.Detector{
		MaxElementLen: max(maxTokenLength, maxHostnameLength),
		MaxDistance:   maxDistance,
		FindA:         findAllHostnames(),
		FindB:         findAllTokens,
		FromPair: func(p pair.Pair) (veles.Secret, bool) {
			return CIJobToken{
				Token:    string(p.B.Value),
				Hostname: string(p.A.Value),
			}, true
		},
		FromPartialPair: func(p pair.Pair) (veles.Secret, bool) {
			// Return token even if hostname is not found (defaults to gitlab.com)
			if p.B != nil {
				return CIJobToken{Token: string(p.B.Value)}, true
			}
			return nil, false
		},
	}
}

// findAllTokens finds GitLab CI/CD Job Tokens in both the JWT and the default
// partitioned format.
func findAllTokens(data []byte) []*pair.Match {
	results := pair.FindAllMatches(jwtTokenRe)(data)
	for _, m := range partitionedTokenRe.FindAllIndex(data, -1) {
		token := data[m[0]:m[1]]
		// The part after the partition ID separator must be exactly 20 chars.
		if len(token)-bytes.IndexByte(token, '_')-1 != 20 {
			continue
		}
		results = append(results, &pair.Match{Start: m[0], Value: token})
	}
	return results
}
