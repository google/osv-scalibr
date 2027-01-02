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

package gcpoauth2client

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"regexp"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/flatjson"
)

const (
	// maxIDLength is the maximum length of a valid client ID.
	// There is no documented maximum length, but real examples are ~75 characters.
	maxIDLength = 200

	// maxSecretLength is the exact length of a modern GOCSPX- client secret
	// ("GOCSPX-" + 28 characters).
	maxSecretLength = 35

	// maxDistance is the maximum byte gap between a client ID and a GOCSPX- secret
	// for non-JSON proximity pairing.
	maxDistance = 4 * 1024

	// maxJSONLen is the maximum length of a JSON object examined in Tier 1.
	maxJSONLen = 4 * 1024

	// maxB64Len is the maximum length of a base64-encoded JSON blob examined in Tier 1
	// (up to 4-byte prefix + 4096 body characters + up to 2 '=' padding bytes).
	maxB64Len = 4 + 4096 + 2

	// maxSecretLen is the upper bound returned by MaxSecretLen for streaming chunk
	// overlap. It covers Tier 1 JSON objects, Tier 1 base64 blobs, and Tier 2
	// pairs separated by maxDistance.
	maxSecretLen = maxDistance + maxIDLength + maxSecretLength

	clientIDPattern     = `[0-9]{1,20}(?:-[a-zA-Z0-9_]+={0,2})?\.(?:apps|project)\.googleusercontent\.com`
	clientSecretPattern = `GOCSPX-[a-zA-Z0-9_-]{28}`
)

var (
	// clientIDRe matches GCP OAuth2 client IDs. Official docs show examples ending
	// in .apps.googleusercontent.com, and default/project variants also exist:
	// - https://developers.google.com/identity/protocols/oauth2/web-server
	// Callers must enforce left/right boundaries and maxIDLength.
	clientIDRe = regexp.MustCompile(clientIDPattern)

	// clientIDFullRe matches a complete GCP OAuth2 client ID value inside JSON.
	clientIDFullRe = regexp.MustCompile(`^` + clientIDPattern + `$`)

	// clientSecretRe matches modern GOCSPX- GCP OAuth2 client secrets.
	// Callers must enforce left/right boundaries.
	clientSecretRe = regexp.MustCompile(clientSecretPattern)

	// clientSecretFullRe matches a complete modern GOCSPX- client secret value.
	clientSecretFullRe = regexp.MustCompile(`^` + clientSecretPattern + `$`)

	// legacySecretFullRe matches a complete legacy 24-character client secret.
	// It is accepted only inside structured JSON objects paired with a valid client_id.
	legacySecretFullRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{24}$`)

	// reJSON matches flat JSON objects containing "client_secret" with no nested braces.
	// This isolates inner "web"/"installed" objects in client_secrets.json and flat
	// credential JSON objects without cross-pairing adjacent objects.
	reJSON = regexp.MustCompile(`\{[^{}]*client_secret[^{}]*\}`)

	// reBase64 matches standard base64-encoded JSON objects starting with "{", "{\n",
	// or "{\r\n". Upper length is checked in Go because RE2 caps repeat counts at 1000.
	reBase64 = regexp.MustCompile(`(?:eyJ|ewog|ew0K)[A-Za-z0-9+/]{77,}={0,2}`)

	// reChoppedLeadingField matches a leading JSON field whose key was sliced by a chunk cutoff.
	reChoppedLeadingField = regexp.MustCompile(`^([a-z_]{0,13})[\\"]*":\s*[\\"]*"([^"]*)[\\"]*"`)

	// reTrailingJSONVal matches a leading JSON string value whose key and optional colon
	// were sliced off with no remaining credential key in the fragment, ending at '}' or
	// the next JSON key. Used only to compute the Tier 2 exclusion range.
	reTrailingJSONVal = regexp.MustCompile(`^:?\s*\\*"?([^"\\,}\s]+)\\*"\s*(?:\}|,\s*\\*"[^"]+\\*":)`)

	requiredJSONKeys = []string{"client_id", "client_secret"}
)

var _ veles.Detector = NewDetector()

type detector struct {
	ex     *flatjson.Extractor
	fragEx *flatjson.Extractor
}

// NewDetector returns a detector that matches GCP OAuth2 client credentials.
func NewDetector() veles.Detector {
	ex := flatjson.NewExtractor(requiredJSONKeys, nil)
	ex.MaxMatches = -1
	fragEx := flatjson.NewExtractor(nil, requiredJSONKeys)
	fragEx.MaxMatches = -1
	return &detector{
		ex:     ex,
		fragEx: fragEx,
	}
}

type byteSpan struct {
	start int
	end   int
}

type detectionHit struct {
	cred Credentials
	pos  int
}

// MaxSecretLen returns the maximum byte span required to detect a credential
// across streaming chunk boundaries.
func (d *detector) MaxSecretLen() uint32 {
	return maxSecretLen
}

// Detect finds GCP OAuth2 client credentials using a two-tier strategy:
//  1. Structured JSON objects (raw or escaped) and standard base64-encoded JSON objects,
//     supporting both modern GOCSPX- secrets and legacy 24-character secrets.
//  2. Bounded local proximity pairing for non-JSON GOCSPX- secrets and client IDs
//     outside matched Tier 1 JSON objects within maxDistance bytes.
func (d *detector) Detect(data []byte) ([]veles.Secret, []int) {
	hits, matchedJSON := d.detectTier1(data)
	hits = append(hits, d.detectTier2(data, matchedJSON)...)
	return finalizeHits(hits)
}

func (d *detector) detectTier1(data []byte) ([]detectionHit, []byteSpan) {
	var matchedJSON []byteSpan
	if fragRange, ok := d.isLeadingJSONFragment(data); ok {
		matchedJSON = append(matchedJSON, fragRange)
	}
	hits, objRanges := d.extractJSONObjects(data)
	matchedJSON = append(matchedJSON, objRanges...)
	hits = append(hits, d.detectBase64JSON(data)...)
	return hits, matchedJSON
}

// isLeadingJSONFragment reports whether data begins with a truncated Tier 1 JSON
// object whose opening '{' was sliced off by a streaming chunk boundary. It never
// emits hits (the previous chunk already emits the full object at '{' because
// maxJSONLen <= MaxSecretLen()), and returns an exclusion span covering bytes
// [0, firstClose] (using start = -1 for strict containment checks) so detectTier2
// cannot cross-pair exposed credentials with adjacent tokens.
func (d *detector) isLeadingJSONFragment(data []byte) (byteSpan, bool) {
	firstClose := bytes.IndexByte(data, '}')
	if firstClose < 0 || firstClose >= maxJSONLen || bytes.IndexByte(data[:firstClose], '{') >= 0 {
		return byteSpan{}, false
	}
	frag := data[:firstClose+1]
	fragRange := byteSpan{start: -1, end: firstClose + 1}

	kv := d.fragEx.Extract(frag)
	if isValidClientID(kv["client_id"]) || isValidJSONSecret(kv["client_secret"]) {
		return fragRange, true
	}
	if m := reChoppedLeadingField.FindSubmatch(frag); m != nil {
		keySuffix := string(m[1])
		val := strings.Trim(string(m[2]), `\`)
		if (isKeySuffix(keySuffix, "client_id") && isValidClientID(val)) ||
			(isKeySuffix(keySuffix, "client_secret") && isValidJSONSecret(val)) {
			return fragRange, true
		}
	}
	if m := reTrailingJSONVal.FindSubmatch(frag); m != nil {
		val := string(m[1])
		if isValidClientID(val) || isValidJSONSecret(val) {
			return fragRange, true
		}
	}
	return byteSpan{}, false
}

func (d *detector) extractJSONObjects(data []byte) ([]detectionHit, []byteSpan) {
	var hits []detectionHit
	var matchedRanges []byteSpan
	for _, m := range reJSON.FindAllIndex(data, -1) {
		l, r := m[0], m[1]
		if r-l > maxJSONLen {
			continue
		}
		kv := d.ex.Extract(data[l:r])
		if kv == nil {
			continue
		}
		id, secret := kv["client_id"], kv["client_secret"]
		if !isValidClientID(id) || !isValidJSONSecret(secret) {
			continue
		}
		hits = append(hits, detectionHit{
			cred: Credentials{ID: id, Secret: secret},
			pos:  l,
		})
		matchedRanges = append(matchedRanges, byteSpan{start: l, end: r})
	}
	return hits, matchedRanges
}

func (d *detector) detectBase64JSON(data []byte) []detectionHit {
	var hits []detectionHit
	for _, m := range reBase64.FindAllIndex(data, -1) {
		l, r := m[0], m[1]
		if r-l > maxB64Len {
			continue
		}
		if l > 0 && isBase64BodyByte(data[l-1]) {
			continue
		}
		buf := data[l:r]
		dec := make([]byte, base64.StdEncoding.DecodedLen(len(buf)))
		n, err := base64.StdEncoding.Decode(dec, buf)
		if err != nil {
			continue
		}
		objHits, _ := d.extractJSONObjects(dec[:n])
		for _, h := range objHits {
			hits = append(hits, detectionHit{
				cred: h.cred,
				pos:  l,
			})
		}
	}
	return hits
}

func (d *detector) detectTier2(data []byte, matchedJSON []byteSpan) []detectionHit {
	var secrets []byteSpan
	secretRangeCursor := 0
	for _, m := range clientSecretRe.FindAllIndex(data, -1) {
		l, r := m[0], m[1]
		if !hasSecretBoundaries(data, l, r) {
			continue
		}
		s := byteSpan{start: l, end: r}
		if isStrictlyInsideCursor(s, matchedJSON, &secretRangeCursor) {
			continue
		}
		secrets = append(secrets, s)
	}
	if len(secrets) == 0 {
		return nil
	}

	var ids []byteSpan
	idRangeCursor := 0
	for _, m := range clientIDRe.FindAllIndex(data, -1) {
		l, r := m[0], m[1]
		if !hasClientIDBoundaries(data, l, r) {
			continue
		}
		id := byteSpan{start: l, end: r}
		if isStrictlyInsideCursor(id, matchedJSON, &idRangeCursor) {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil
	}

	type bestID struct {
		span byteSpan
		gap  int
	}

	var hits []detectionHit
	lo := 0
	for _, s := range secrets {
		secretVal := string(data[s.start:s.end])
		for lo < len(ids) && s.start-ids[lo].end > maxDistance {
			lo++
		}
		bestByID := make(map[string]bestID)
		for j := lo; j < len(ids); j++ {
			id := ids[j]
			if id.start-s.end > maxDistance {
				break
			}
			gap := spanGap(id, s)
			idVal := string(data[id.start:id.end])
			prev, exists := bestByID[idVal]
			if !exists || gap < prev.gap || (gap == prev.gap && id.start < prev.span.start) {
				bestByID[idVal] = bestID{span: id, gap: gap}
			}
		}
		for idVal, best := range bestByID {
			hits = append(hits, detectionHit{
				cred: Credentials{ID: idVal, Secret: secretVal},
				pos:  min(best.span.start, s.start),
			})
		}
	}
	return hits
}

func finalizeHits(hits []detectionHit) ([]veles.Secret, []int) {
	if len(hits) == 0 {
		return nil, nil
	}
	slices.SortFunc(hits, func(a, b detectionHit) int {
		if c := cmp.Compare(a.pos, b.pos); c != 0 {
			return c
		}
		if c := cmp.Compare(a.cred.ID, b.cred.ID); c != 0 {
			return c
		}
		return cmp.Compare(a.cred.Secret, b.cred.Secret)
	})
	secrets := make([]veles.Secret, 0, len(hits))
	positions := make([]int, 0, len(hits))
	var prev detectionHit
	for i, h := range hits {
		if i > 0 && h == prev {
			continue
		}
		prev = h
		secrets = append(secrets, h.cred)
		positions = append(positions, h.pos)
	}
	return secrets, positions
}

func isKeySuffix(suffix, fullKey string) bool {
	return strings.HasSuffix(fullKey, suffix)
}

func isValidClientID(s string) bool {
	return len(s) <= maxIDLength && clientIDFullRe.MatchString(s)
}

func isValidJSONSecret(s string) bool {
	return clientSecretFullRe.MatchString(s) || legacySecretFullRe.MatchString(s)
}

func hasClientIDBoundaries(data []byte, start, end int) bool {
	if end-start > maxIDLength {
		return false
	}
	if start > 0 && isWordOrHyphen(data[start-1]) {
		return false
	}
	if end < len(data) && (isWordOrHyphen(data[end]) || data[end] == '.') {
		return false
	}
	return true
}

func hasSecretBoundaries(data []byte, start, end int) bool {
	if start > 0 && isWordOrHyphen(data[start-1]) {
		return false
	}
	if end < len(data) && isWordOrHyphen(data[end]) {
		return false
	}
	return true
}

func isWordOrHyphen(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '_' || b == '-'
}

func isBase64BodyByte(b byte) bool {
	return (b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z') ||
		(b >= '0' && b <= '9') ||
		b == '+' || b == '/'
}

func isStrictlyInsideCursor(s byteSpan, ranges []byteSpan, cursor *int) bool {
	for *cursor < len(ranges) && ranges[*cursor].end <= s.start {
		*cursor++
	}
	return *cursor < len(ranges) && s.start > ranges[*cursor].start && s.end < ranges[*cursor].end
}

func spanGap(a, b byteSpan) int {
	if a.end <= b.start {
		return b.start - a.end
	}
	if b.end <= a.start {
		return a.start - b.end
	}
	return 0
}
