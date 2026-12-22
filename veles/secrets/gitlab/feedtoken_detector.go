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
	"github.com/google/osv-scalibr/veles/secrets/common/ntuple"
)

const (
	// feedTokenMaxLen is the maximum length of a GitLab Feed Token: a routable
	// token with the `glft-` prefix (5), a base64 payload of up to 300
	// characters, `.01.` (4), the payload length (2) and the CRC32 (7).
	feedTokenMaxLen = 5 + 300 + 4 + 2 + 7
	// feedURLMaxLen is an upper bound on the length of a matched feed URL
	// (scheme, hostname, optional port, and feed path/query prefix).
	feedURLMaxLen = 512
	// feedMaxDistance is the maximum distance between a token and a feed URL
	// for them to be paired.
	feedMaxDistance = 500
)

// feedTokenRe matches the three formats of GitLab Feed Tokens. The token is
// capture group 1.
//
//   - Routable: `glft-<base64 payload>.01.<payload length><CRC32>`, generated
//     when the `routable_feed_token` feature flag is on (app/models/user.rb,
//     lib/authn/token_field/generator/routable_token.rb). The CRC32 is checked
//     by findFeedTokens.
//   - Path-specific: `glft-<HMAC-SHA256 hex>-<user ID>`, embedded in every
//     RSS, Atom and ICS link GitLab shows (app/helpers/feed_token_helper.rb).
//     Each one only works for the feed path it was generated for.
//   - Standard: the `glft-` prefix followed by `Devise.friendly_token`
//     (lib/authn/token_field/base.rb): 20 characters of URL-safe base64.
//
// The token alphabet contains `-`, so `\b` can't be used as the right
// boundary. Instead, the token must be followed by a character outside the
// alphabet or the end of the input. This rejects longer values instead of
// reporting a truncated token.
var feedTokenRe = regexp.MustCompile(`\b(glft-(?:[0-9A-Za-z_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{9}|[0-9a-f]{64}-[0-9]{1,19}|[0-9A-Za-z_-]{20}))(?:[^0-9A-Za-z_-]|$)`)

// feedRoutableTokenRe splits a routable Feed Token into the checksummed part
// (group 1) and its CRC32 in base36 (group 2).
var feedRoutableTokenRe = regexp.MustCompile(`^(glft-[0-9A-Za-z_-]{27,300}\.[0-9a-z]{2}\.[0-9a-z]{2})([0-9a-z]{7})$`)

// feedPathSpecificTokenRe matches path-specific Feed Tokens.
var feedPathSpecificTokenRe = regexp.MustCompile(`^glft-[0-9a-f]{64}-[0-9]{1,19}$`)

// feedHostnameRe matches HTTP(S) URLs referencing a feed endpoint (`.atom`,
// `.rss`, `.ics`, or a `format=atom|rss|ics` query parameter) or carrying a
// `feed_token=` query parameter, so tokens are not paired with unrelated
// nearby URLs. Capture group 1 is the hostname; capture group 2 is the
// optional trailing delimiter for feed-endpoint matches.
var feedHostnameRe = regexp.MustCompile(
	`https?://([a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+)(?::[0-9]{1,5})?` +
		`(?:` +
		`(?:/[^\s"'<>()?#]*)?\?(?:[^\s"'<>()?#]*?&)??feed_token=` +
		`|` +
		`(?:/[^\s"'<>()?#]+\.(?:atom|rss|ics)|(?:/[^\s"'<>()?#]*)?\?(?:[^\s"'<>()?#]*?&)??format=(?:atom|rss|ics))([^a-zA-Z0-9._/-]|$)` +
		`)`,
)

var _ veles.Detector = NewFeedTokenDetector()

// NewFeedTokenDetector returns a new Detector that matches GitLab Feed Tokens.
//
// If a feed URL is found near the token, its hostname is added to the returned
// FeedToken. Otherwise only the token is returned.
func NewFeedTokenDetector() veles.Detector {
	return &ntuple.Detector{
		// One more than the token length, see feedTokenRe.
		MaxElementLen: max(feedTokenMaxLen+1, feedURLMaxLen),
		MaxDistance:   feedMaxDistance,
		Finders:       []ntuple.Finder{findFeedTokens, findFeedHostnames},
		FromTuple: func(ms []ntuple.Match) (veles.Secret, bool) {
			return FeedToken{
				Token:    string(ms[0].Value),
				Hostname: string(ms[1].Value),
			}, true
		},
		FromPartial: func(m ntuple.Match) (veles.Secret, bool) {
			if m.FinderIndex != 0 {
				return nil, false
			}
			return FeedToken{Token: string(m.Value)}, true
		},
	}
}

// findFeedTokens returns all Feed Tokens. Routable tokens are only kept if
// their CRC32 is valid.
func findFeedTokens(data []byte) []ntuple.Match {
	var results []ntuple.Match
	for _, m := range feedTokenRe.FindAllSubmatchIndex(data, -1) {
		token := data[m[2]:m[3]]
		if sub := feedRoutableTokenRe.FindSubmatch(token); sub != nil &&
			!validFeedTokenCRC(sub[1], sub[2]) {
			continue
		}
		results = append(results, ntuple.Match{
			Start:       m[2],
			End:         m[3],
			Value:       token,
			FinderIndex: 0,
		})
	}
	return results
}

// validFeedTokenCRC reports whether crc is the CRC32 of payload, written in
// base36 and zero-padded to 7 characters, as GitLab generates it.
func validFeedTokenCRC(payload, crc []byte) bool {
	want := strconv.FormatUint(uint64(crc32.ChecksumIEEE(payload)), 36)
	for len(want) < 7 {
		want = "0" + want
	}
	return want == string(crc)
}

// findFeedHostnames returns the hostnames of all feed URLs.
func findFeedHostnames(data []byte) []ntuple.Match {
	var results []ntuple.Match
	for _, m := range feedHostnameRe.FindAllSubmatchIndex(data, -1) {
		end := m[1]
		if m[4] >= 0 {
			end = m[4]
		}
		results = append(results, ntuple.Match{
			Start: m[0],
			End:   end,
			Value: data[m[2]:m[3]],
			// ntuple.Detector does not populate FinderIndex on leftover matches
			// passed to FromPartial, so set it explicitly.
			FinderIndex: 1,
		})
	}
	return results
}
