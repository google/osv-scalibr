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
	"github.com/google/osv-scalibr/veles/secrets/common/simpletoken"
)

const (
	// workspaceTokenCRCLen is the length of the CRC32 at the end of a token.
	workspaceTokenCRCLen = 7
	// maxWorkspaceTokenLen is the maximum length of a GitLab workspace token:
	// "glwt-" (5), a payload of up to 300 characters, ".<version>." (4), the
	// payload length (2) and the CRC32 (7).
	maxWorkspaceTokenLen = 5 + 300 + 4 + 2 + workspaceTokenCRCLen
)

// workspaceTokenRe matches GitLab workspace tokens:
// glwt-<base64url payload>.<version>.<payload length><CRC32>.
//
// Unlike other GitLab tokens they only exist in this "routable" format (see
// ee/app/models/remote_development/workspace_token.rb and
// lib/authn/token_field/generator/routable_token.rb in GitLab). The bounds are
// those of GitLab's own rule (gitlab_workspace_token in
// https://gitlab.com/gitlab-org/security-products/secret-detection/secret-detection-rules).
//
// Word boundaries aren't needed, because the CRC32 covers the whole token.
var workspaceTokenRe = regexp.MustCompile(`glwt-[0-9A-Za-z_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{9}`)

var _ veles.Detector = NewWorkspaceTokenDetector()

// NewWorkspaceTokenDetector returns a new Detector that matches GitLab
// workspace tokens. Tokens with an incorrect CRC32 are not reported.
func NewWorkspaceTokenDetector() veles.Detector {
	return simpletoken.Detector{
		MaxLen: maxWorkspaceTokenLen,
		Re:     workspaceTokenRe,
		FromMatch: func(b []byte) (veles.Secret, bool) {
			if !hasValidWorkspaceTokenCRC(b) {
				return nil, false
			}
			return WorkspaceToken{Token: string(b)}, true
		},
	}
}

// hasValidWorkspaceTokenCRC reports whether token ends in the CRC32 of
// everything before it, written in base36 and zero-padded to 7 characters.
func hasValidWorkspaceTokenCRC(token []byte) bool {
	i := len(token) - workspaceTokenCRCLen
	want := strconv.FormatUint(uint64(crc32.ChecksumIEEE(token[:i])), 36)
	for len(want) < workspaceTokenCRCLen {
		want = "0" + want
	}
	return string(token[i:]) == want
}
