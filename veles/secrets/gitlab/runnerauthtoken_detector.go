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
	"hash/crc32"
	"regexp"
	"strconv"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/pair"
)

var (
	_ veles.Detector = NewRunnerAuthTokenDetector()
)

const (
	// The longest runner token is a routable one: "glrtr-" + up to 300 base64
	// payload chars + ".01." + 2 length chars + 7 CRC chars.
	maxRunnerTokenLength    = 6 + 300 + 4 + 2 + 7
	maxRunnerHostnameLength = 253
	maxRunnerDistance       = 200
)

// Runner authentication tokens come in two formats (see
// app/models/ci/runner.rb and lib/authn/token_field/ in the GitLab source):
//   - legacy: prefix + optional partition prefix ("t1_") + 20 chars
//     (Devise.friendly_token).
//   - routable: prefix + base64url payload + "." + 2-char version + "." +
//     2-char payload length + 7-char base36 CRC32.
//
// The prefix is "glrt-" for runners created in the UI/API and "glrtr-" for
// runners registered with a (legacy) registration token.
var (
	// runnerTokenCandidateRe finds candidates which are then checked against the
	// exact formats below. Go regexps have no lookbehind/lookahead, so the end
	// of the candidate is checked in code.
	runnerTokenCandidateRe = regexp.MustCompile(`\bglrtr?-[0-9A-Za-z_-]{20,300}(?:\.[0-9a-z]{2}\.[0-9a-z]{9})?`)
	runnerTokenLegacyRe    = regexp.MustCompile(`^glrtr?-(?:t[0-9]_)?[0-9A-Za-z_-]{20}$`)
	runnerTokenRoutableRe  = regexp.MustCompile(`^(glrtr?-[0-9A-Za-z_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{2})([0-9a-z]{7})$`)
	runnerHostnameRe       = regexp.MustCompile(`https?://([a-zA-Z0-9][-a-zA-Z0-9.]*(?::[0-9]+)?)`)
)

// NewRunnerAuthTokenDetector returns a new Detector that matches
// GitLab Runner authentication tokens.
func NewRunnerAuthTokenDetector() veles.Detector {
	return &pair.Detector{
		MaxElementLen: max(maxRunnerTokenLength, maxRunnerHostnameLength),
		MaxDistance:   maxRunnerDistance,
		FindA:         findRunnerTokenMatches,
		FindB:         findRunnerHostnameMatches,
		FromPair: func(p pair.Pair) (veles.Secret, bool) {
			return RunnerAuthToken{
				Token:    string(p.A.Value),
				Hostname: string(p.B.Value),
			}, true
		},
		FromPartialPair: func(p pair.Pair) (veles.Secret, bool) {
			if p.A == nil {
				return nil, false
			}
			return RunnerAuthToken{Token: string(p.A.Value)}, true
		},
	}
}

func findRunnerTokenMatches(data []byte) []*pair.Match {
	var res []*pair.Match
	for _, m := range runnerTokenCandidateRe.FindAllIndex(data, -1) {
		// The token must not be immediately followed by another token character.
		if m[1] < len(data) && isRunnerTokenChar(data[m[1]]) {
			continue
		}
		token := data[m[0]:m[1]]
		if !runnerTokenLegacyRe.Match(token) && !isValidRoutableRunnerToken(token) {
			continue
		}
		res = append(res, &pair.Match{Start: m[0], Value: token})
	}
	return res
}

func isRunnerTokenChar(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
		c == '_' || c == '-'
}

// isValidRoutableRunnerToken reports whether token is a routable runner token
// with a valid CRC32. The CRC is computed over everything before it and
// encoded in base36, zero-padded to 7 chars.
func isValidRoutableRunnerToken(token []byte) bool {
	m := runnerTokenRoutableRe.FindSubmatch(token)
	if m == nil {
		return false
	}
	crc := strconv.FormatUint(uint64(crc32.ChecksumIEEE(m[1])), 36)
	for len(crc) < 7 {
		crc = "0" + crc
	}
	return crc == string(m[2])
}

func findRunnerHostnameMatches(data []byte) []*pair.Match {
	var res []*pair.Match
	for _, m := range runnerHostnameRe.FindAllSubmatchIndex(data, -1) {
		res = append(res, &pair.Match{
			Start: m[0],
			Value: data[m[2]:m[3]],
		})
	}
	return res
}
