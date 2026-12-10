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
	"hash/crc32"
	"regexp"
	"slices"
	"strconv"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/ntuple"
)

const (
	// maxDeployTokenLength is the maximum length of a GitLab Deploy Token
	// match: the routable format is "gldt-" (5) + payload (<=300) + "." +
	// version (2) + "." + payload length (2) + CRC32 (7) = 318, plus one
	// trailing delimiter character.
	maxDeployTokenLength = 319
	// maxDeployUsernameLength is the maximum length of a username match,
	// including an optional "username: " style key. GitLab limits deploy
	// token usernames to 255 characters.
	maxDeployUsernameLength = 300
	// maxDeployRepoURLLength is the maximum length of a repository URL match.
	maxDeployRepoURLLength = 500
	// maxDeployTokenDistance is the maximum distance between the token,
	// username and repository URL for them to be grouped together.
	maxDeployTokenDistance = 10 * 1 << 10 // 10 KiB
)

var (
	// deployTokenRe matches GitLab Deploy Tokens in both the routable format
	// (gldt-<payload>.<version>.<payload length><crc32>) and the legacy format
	// (gldt- followed by 20 characters). The first group holds the token; the
	// trailing non-token character (or end of input) bounds its length.
	//
	// Based on GitLab's own secret detection patterns:
	// https://gitlab.com/gitlab-org/gitlab/-/blob/master/app/assets/javascripts/lib/utils/secret_detection_patterns.js
	deployTokenRe = regexp.MustCompile(`\b(gldt-(?:[0-9A-Za-z_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{9}|[0-9A-Za-z_-]{20}))(?:[^0-9A-Za-z_-]|$)`)
	// deployRoutableTokenRe splits a routable Deploy Token into the parts
	// needed for verifying its CRC32 checksum.
	deployRoutableTokenRe = regexp.MustCompile(`^(gldt-[0-9A-Za-z_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{2})([0-9a-z]{7})$`)
	// deployUsernameRe matches a GitLab Deploy Token username, either the
	// default gitlab+deploy-token-<id> form or a custom username assigned to
	// a username/user/login/account key. The first group (if set) holds the
	// username value.
	deployUsernameRe = regexp.MustCompile(`\b(?:gitlab\+deploy-token-\d+\b|(?i:username|user|login|account)["']?[ \t]*[=:][ \t]*["']?([0-9A-Za-z.+_-]{1,255}))`)
	// deployRepoURLRe matches GitLab repository clone URLs with at least a
	// namespace and a project in HTTP(S), SSH and scp-like SSH form.
	deployRepoURLRe = regexp.MustCompile(`(?:(?:https?|ssh)://(?:git@)?[a-zA-Z0-9][-a-zA-Z0-9.]*[a-zA-Z0-9](?::[0-9]{1,5})?/|git@[a-zA-Z0-9][-a-zA-Z0-9.]*[a-zA-Z0-9]:)[a-zA-Z0-9_.-]+(?:/[a-zA-Z0-9_.-]+)+\.git\b`)
)

var _ veles.Detector = NewDeployTokenDetector()

// NewDeployTokenDetector returns a new Detector that matches GitLab Deploy
// Tokens.
//
// When a token is found together with a username and a repository URL, all
// three are returned in a DeployToken. Otherwise only the token is returned.
func NewDeployTokenDetector() veles.Detector {
	return &ntuple.Detector{
		MaxElementLen: max(maxDeployTokenLength, maxDeployUsernameLength, maxDeployRepoURLLength),
		MaxDistance:   maxDeployTokenDistance,
		Finders: []ntuple.Finder{
			findDeployTokens,
			ntuple.FindAllMatchesGroup(deployUsernameRe),
			ntuple.FindAllMatches(deployRepoURLRe),
		},
		FromTuple: func(ms []ntuple.Match) (veles.Secret, bool) {
			return DeployToken{
				Token:    string(ms[0].Value),
				Username: string(ms[1].Value),
				RepoURL:  string(ms[2].Value),
			}, true
		},
		FromPartial: func(m ntuple.Match) (veles.Secret, bool) {
			// Only a lone token is a secret. Overlapping matches are removed by
			// the ntuple Detector, so usernames and URLs can't start with the
			// token prefix.
			if !bytes.HasPrefix(m.Value, []byte("gldt-")) {
				return nil, false
			}
			return DeployToken{Token: string(m.Value)}, true
		},
	}
}

// findDeployTokens finds Deploy Tokens, discarding routable tokens with an
// invalid CRC32 checksum.
func findDeployTokens(b []byte) []ntuple.Match {
	ms := ntuple.FindAllMatchesGroup(deployTokenRe)(b)
	return slices.DeleteFunc(ms, func(m ntuple.Match) bool {
		return !hasValidChecksum(m.Value)
	})
}

// hasValidChecksum reports whether a routable Deploy Token has a valid CRC32
// checksum. Legacy tokens have no checksum and are always accepted.
//
// The CRC32 is calculated on "<prefix><payload>.<version>.<payload length>"
// and encoded in base36, zero-padded to 7 characters.
func hasValidChecksum(token []byte) bool {
	if !bytes.ContainsRune(token, '.') {
		return true
	}
	m := deployRoutableTokenRe.FindSubmatch(token)
	if m == nil {
		return false
	}
	crc := strconv.FormatUint(uint64(crc32.ChecksumIEEE(m[1])), 36)
	return len(crc) <= 7 && string(m[2]) == "0000000"[len(crc):]+crc
}
