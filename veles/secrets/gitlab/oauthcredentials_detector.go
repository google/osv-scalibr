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
	_ veles.Detector = NewOAuthCredentialsDetector()
)

const (
	// maxOAuthClientSecretLength is the length of a `gloas-` secret (6 + 64)
	// plus the one delimiter byte consumed by oauthClientSecretRe.
	maxOAuthClientSecretLength = 71
	// maxOAuthClientIDLength is the maximum length of a client_id match: the
	// "application_id" keyword (14), the optional quote (1), up to 10
	// separator bytes, the 64 hex characters of the ID and one trailing
	// delimiter byte.
	maxOAuthClientIDLength = 90
	// maxOAuthDistance is the maximum distance between the client_id and the
	// client_secret, and between them and the instance URL.
	// 10 KiB is a good upper bound as credentials are typically close together
	// in config files.
	maxOAuthDistance = 10 * 1 << 10 // 10 KiB
)

var (
	// oauthClientSecretRe matches GitLab OAuth application secrets.
	//
	// GitLab generates them as "gloas-" + SecureRandom.hex(32) (see
	// lib/gitlab/doorkeeper_secret_storing/token/unique_application_token.rb).
	// GitLab's own secret detection pattern accepts `gloas-[0-9a-zA-Z_-]{64}`,
	// which is used here. The secret is capture group 1; the trailing group
	// ensures that it is not the start of a longer token.
	oauthClientSecretRe = regexp.MustCompile(`\b(gloas-[0-9a-zA-Z_-]{64})(?:[^0-9a-zA-Z_-]|$)`)

	// oauthClientIDRe matches a GitLab OAuth application ID (the Doorkeeper
	// uid, generated as SecureRandom.hex(32)) preceded by a client/app/
	// application ID keyword, e.g. `client_id: <id>`, `GITLAB_APP_ID=<id>` or
	// `"application_id": "<id>"` or Ruby's `'app_id' => '<id>'`. The ID is
	// capture group 1.
	oauthClientIDRe = regexp.MustCompile(`(?i:(?:client|app|application)[_-]?id)["']?[\s=:>"']{1,10}\b([a-f0-9]{64})(?:[^0-9a-zA-Z_-]|$)`)

	// oauthInstanceURLRe matches URLs, used as the GitLab instance URL
	// (gitlab.com or self-hosted on any domain).
	// Examples: https://gitlab.com, https://code.example.com:8443
	oauthInstanceURLRe = regexp.MustCompile(`https?://[a-zA-Z0-9][-a-zA-Z0-9.]*[a-zA-Z0-9](?::\d+)?`)
)

// NewOAuthCredentialsDetector returns a new Detector that matches GitLab OAuth
// application credentials.
//
// The client_secret is paired with a nearby client_id. If a URL is found near
// the pair, it is stored as the instance Hostname; otherwise Hostname is empty
// and validation uses gitlab.com. A client_secret without a client_id is
// reported on its own.
func NewOAuthCredentialsDetector() veles.Detector {
	return &oauthCredentialsDetector{
		pairs: &pair.Detector{
			MaxElementLen: max(maxOAuthClientSecretLength, maxOAuthClientIDLength),
			MaxDistance:   maxOAuthDistance,
			FindA:         findGroupMatches(oauthClientSecretRe),
			FindB:         findGroupMatches(oauthClientIDRe),
			FromPair: func(p pair.Pair) (veles.Secret, bool) {
				return OAuthCredentials{
					ClientSecret: string(p.A.Value),
					ClientID:     string(p.B.Value),
				}, true
			},
			FromPartialPair: func(p pair.Pair) (veles.Secret, bool) {
				// Only a client_secret is reported on its own.
				if p.A == nil {
					return nil, false
				}
				return OAuthCredentials{ClientSecret: string(p.A.Value)}, true
			},
		},
	}
}

// oauthCredentialsDetector pairs client secrets with client IDs and then
// attaches the closest instance URL, if any, to each pair.
type oauthCredentialsDetector struct {
	pairs *pair.Detector
}

// MaxSecretLen implements veles.Detector.
func (d *oauthCredentialsDetector) MaxSecretLen() uint32 {
	return d.pairs.MaxSecretLen()
}

// Detect implements veles.Detector.
func (d *oauthCredentialsDetector) Detect(b []byte) ([]veles.Secret, []int) {
	secrets, positions := d.pairs.Detect(b)
	urls := oauthInstanceURLRe.FindAllIndex(b, -1)
	used := make([]bool, len(urls))
	for i, s := range secrets {
		c, ok := s.(OAuthCredentials)
		if !ok || c.ClientID == "" {
			continue
		}
		if j := closestInstanceURL(b, positions[i], c, urls, used); j >= 0 {
			c.Hostname = string(b[urls[j][0]:urls[j][1]])
			used[j] = true
		}
		secrets[i] = c
	}
	return secrets, positions
}

// closestInstanceURL returns the index in urls of the URL closest to the span
// covered by the client_id and client_secret starting at pos, or -1 if there
// is none within maxOAuthDistance. URLs not yet used by another pair are
// preferred, so that each set of credentials in a file gets its own URL.
func closestInstanceURL(b []byte, pos int, c OAuthCredentials, urls [][]int, used []bool) int {
	start, end := pos, pos
	for _, v := range []string{c.ClientID, c.ClientSecret} {
		if i := bytes.Index(b[pos:], []byte(v)); i >= 0 {
			end = max(end, pos+i+len(v))
		}
	}
	best, bestUsed, bestDist := -1, true, maxOAuthDistance+1
	for j, m := range urls {
		var dist int
		switch {
		case m[1] <= start:
			dist = start - m[1]
		case m[0] >= end:
			dist = m[0] - end
		default:
			continue // overlaps the credentials
		}
		if dist > maxOAuthDistance {
			continue
		}
		// An unused URL beats a used one; otherwise the closer one wins.
		if (bestUsed && !used[j]) || (bestUsed == used[j] && dist < bestDist) {
			best, bestUsed, bestDist = j, used[j], dist
		}
	}
	return best
}

// findGroupMatches returns a pair finder that yields capture group 1 of re as
// the value, positioned at the start of the full match (as
// ntuple.FindAllMatchesGroup does).
func findGroupMatches(re *regexp.Regexp) func([]byte) []*pair.Match {
	return func(b []byte) []*pair.Match {
		var ms []*pair.Match
		for _, m := range re.FindAllSubmatchIndex(b, -1) {
			ms = append(ms, &pair.Match{Start: m[0], Value: b[m[2]:m[3]]})
		}
		return ms
	}
}
