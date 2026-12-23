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

package github

import (
	"bytes"
	"regexp"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/jwt"
	"github.com/google/osv-scalibr/veles/secrets/common/simpletoken"
	checksum "github.com/google/osv-scalibr/veles/secrets/github/checksum"
)

// s2sTokenPattern matches both formats of Github app server to server tokens:
//   - stateless, the default since October 2026: ghs_APPID_JWT
//   - stateful: ghs_ followed by 36 alphanumeric characters, the last 6 of which
//     are a checksum
//
// See https://github.blog/changelog/2026-10-02-stateless-github-app-installation-tokens-rolled-out/
var s2sTokenPattern = regexp.MustCompile(
	`ghs_(?:[A-Za-z0-9]+_eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+|[A-Za-z0-9]{36})`)

// base64(ghs_) -> Z2hzX (minus the last incomplete byte). Only matches stateful
// tokens: 40 bytes, 56 when base64 encoded.
var s2sTokenBase64Pattern = regexp.MustCompile(`Z2hzX[0-9a-zA-Z+/=]{0,51}`)

// NewAppS2STokenDetector returns a new Veles Detector that finds Github app server to server tokens
func NewAppS2STokenDetector() veles.Detector {
	return simpletoken.Detector{
		// Github documents stateless tokens as about 520 characters long, varying
		// with the data stored in the JWT.
		MaxLen:   jwt.MaxTokenLength,
		Re:       s2sTokenPattern,
		ReBase64: s2sTokenBase64Pattern,
		FromMatch: func(match []byte) (veles.Secret, bool) {
			if !isStatelessS2SToken(match) && !checksum.Validate(match) {
				return nil, false
			}
			return AppServerToServerToken{Token: string(match)}, true
		},
	}
}

// isStatelessS2SToken reports whether a match of s2sTokenPattern carries a
// well-formed JWT. Stateless tokens have no checksum, and Github asks clients
// not to depend on the claims, so only the JWT structure is checked.
func isStatelessS2SToken(match []byte) bool {
	if !bytes.Contains(match, []byte(".")) {
		return false
	}
	tokens, _ := jwt.ExtractTokens(match)
	return len(tokens) == 1
}
