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
	"github.com/google/osv-scalibr/veles/secrets/common/simpletoken"
)

// mailTokenRe matches GitLab Incoming Email Tokens.
//
// GitLab generates them as the `glimt-` prefix followed by a random 128-bit
// number encoded in lowercase base36
// (`SecureRandom.hex.to_i(16).to_s(36)` in app/models/user.rb), which is at
// most 25 characters long. Shorter values occur when the random number has
// leading zeros; anything below 20 characters is astronomically unlikely.
var mailTokenRe = regexp.MustCompile(`\bglimt-[0-9a-z]{20,25}\b`)

var _ veles.Detector = NewMailTokenDetector()

// NewMailTokenDetector returns a new Detector that matches GitLab Incoming
// Email Tokens.
func NewMailTokenDetector() veles.Detector {
	return simpletoken.Detector{
		// glimt- (6) + at most 25 base36 characters.
		MaxLen: 31,
		Re:     mailTokenRe,
		FromMatch: func(b []byte) (veles.Secret, bool) {
			return MailToken{Token: string(b)}, true
		},
	}
}
