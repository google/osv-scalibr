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
	// maxOAuthInstanceURLLength is the maximum length of an instance URL match
	// (from the start of the keyword to the end of the URL): the longest
	// keyword such as "gitlab_instance_hostname" (24), the separator with
	// optional quotes and whitespace (1 + 10 + 2 + 10 + 1 = 24), "https://"
	// (8), a 253-byte hostname, and an optional ":port" (6).
	maxOAuthInstanceURLLength = 315
	// maxOAuthDistance is the maximum distance between the client_id and the
	// client_secret, and between them and the instance URL.
	// 10 KiB is a good upper bound as credentials are typically close together
	// in config files.
	maxOAuthDistance = 10 * 1 << 10 // 10 KiB

	oauthGitLabURLKeyRe  = `gitlab(?:[_-]?(?:base|instance|server|site|api|auth|token|oauth))?(?:[_-]?(?:url|uri|hostname|host|instance|endpoint|site|server))?`
	oauthGenericURLKeyRe = `(?:(?:base|instance|server|site)[_-]?)?(?:url|hostname|host|site|instance|endpoint)`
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

	// oauthInstanceURLRe matches an HTTPS GitLab instance URL (gitlab.com or
	// self-hosted on any domain) preceded by an instance-URL keyword, e.g.
	// `gitlab_url: https://code.example.com:8443`, `GITLAB_URL="https://..."`,
	// `site: 'https://gitlab.example.com'`, or `url: https://gitlab.com`.
	// Requiring a keyword and identifier boundary avoids matching unrelated URLs
	// such as `redirect_uri`, `callback_url`, documentation links, or license
	// headers.
	//
	// Group 1 matches a gitlab-prefixed keyword, group 2 matches a standalone
	// instance-URL keyword, and group 3 is the URL (scheme, host, optional port).
	oauthInstanceURLRe = regexp.MustCompile(
		`(?:(?:^|[^a-zA-Z0-9])(?i:(` + oauthGitLabURLKeyRe + `))|(?:^|[^a-zA-Z0-9_-])(?i:(` + oauthGenericURLKeyRe + `)))` +
			`["']?\s{0,10}(?:=>|:=|[:=>])\s{0,10}["']?` +
			`(https://[a-zA-Z0-9][-a-zA-Z0-9.]{0,251}[a-zA-Z0-9](?::\d{1,5})?)`,
	)
)

// NewOAuthCredentialsDetector returns a new Detector that matches GitLab OAuth
// application credentials.
//
// The client_secret is paired with a nearby client_id. If an HTTPS instance URL
// is found near the pair, it is stored as the instance Hostname; otherwise
// Hostname is empty and validation uses gitlab.com. A client_secret without a
// client_id is reported on its own.
func NewOAuthCredentialsDetector() veles.Detector {
	return &oauthCredentialsDetector{
		pairs: &pair.Detector{
			MaxElementLen: max(maxOAuthClientSecretLength, maxOAuthClientIDLength),
			MaxDistance:   maxOAuthDistance,
			FindA:         findGroupMatches(oauthClientSecretRe),
			FindB:         findGroupMatches(oauthClientIDRe),
			FromPair: func(p pair.Pair) (veles.Secret, bool) {
				return matchedOAuthPair{
					creds: OAuthCredentials{
						ClientSecret: string(p.A.Value),
						ClientID:     string(p.B.Value),
					},
					secretStart: p.A.Start,
					idStart:     p.B.Start,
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

type byteSpan struct {
	start int
	end   int
}

func (s byteSpan) overlaps(other byteSpan) bool {
	return s.start < other.end && other.start < s.end
}

type matchedOAuthPair struct {
	creds       OAuthCredentials
	secretStart int
	idStart     int
}

type urlMatch struct {
	span  byteSpan
	value string
}

// oauthCredentialsDetector pairs client secrets with client IDs and then
// attaches the closest instance URL, if any, to each pair.
type oauthCredentialsDetector struct {
	pairs *pair.Detector
}

// MaxSecretLen implements veles.Detector.
func (d *oauthCredentialsDetector) MaxSecretLen() uint32 {
	return d.pairs.MaxSecretLen() + maxOAuthDistance + maxOAuthInstanceURLLength
}

// Detect implements veles.Detector.
func (d *oauthCredentialsDetector) Detect(b []byte) ([]veles.Secret, []int) {
	secrets, positions := d.pairs.Detect(b)
	if len(secrets) == 0 {
		return secrets, positions
	}
	urls := findInstanceURLs(b)
	used := make([]bool, len(urls))
	for i, s := range secrets {
		mp, ok := s.(matchedOAuthPair)
		if !ok {
			continue
		}
		c := mp.creds
		if j := closestInstanceURL(b, mp, urls, used); j >= 0 {
			c.Hostname = urls[j].value
			used[j] = true
			positions[i] = min(positions[i], urls[j].span.start)
		}
		secrets[i] = c
	}
	return secrets, positions
}

// closestInstanceURL returns the index in urls of the URL closest to the
// matched client_id and client_secret, or -1 if there is none within
// maxOAuthDistance. A URL positioned between the two elements (without
// overlapping either) has distance 0. URLs not yet used by another pair are
// preferred, so that each set of credentials in a file gets its own URL.
func closestInstanceURL(b []byte, mp matchedOAuthPair, urls []urlMatch, used []bool) int {
	secretSpan := byteSpan{
		start: mp.secretStart,
		end:   mp.secretStart + len(mp.creds.ClientSecret),
	}
	idSpan := byteSpan{
		start: mp.idStart,
		end:   mp.idStart + len(mp.creds.ClientID),
	}
	if i := bytes.Index(b[mp.idStart:], []byte(mp.creds.ClientID)); i >= 0 {
		idSpan.end = mp.idStart + i + len(mp.creds.ClientID)
	}
	start := min(secretSpan.start, idSpan.start)
	end := max(secretSpan.end, idSpan.end)

	best, bestUsed, bestDist := -1, true, maxOAuthDistance+1
	for j, u := range urls {
		if u.span.overlaps(secretSpan) || u.span.overlaps(idSpan) {
			continue
		}
		var dist int
		switch {
		case u.span.end <= start:
			dist = start - u.span.end
		case u.span.start >= end:
			dist = u.span.start - end
		default:
			// Between client_id and client_secret without overlapping either.
			dist = 0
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

func findInstanceURLs(b []byte) []urlMatch {
	var urls []urlMatch
	for _, m := range oauthInstanceURLRe.FindAllSubmatchIndex(b, -1) {
		start := m[2]
		if start < 0 {
			start = m[4]
		}
		urls = append(urls, urlMatch{
			span:  byteSpan{start: start, end: m[7]},
			value: string(b[m[6]:m[7]]),
		})
	}
	return urls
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
