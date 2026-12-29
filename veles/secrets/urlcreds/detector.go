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

package urlcreds

import (
	"net/url"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/simpletoken"
)

const (
	// maxURLLength is an upper bound value for the length of a URL to be considered.
	// This helps limit the buffer size required for scanning.
	maxURLLength = 1_000
)

var (
	// urlPattern matches URLs containing credentials.
	// Format (per RFC 3986):
	//   scheme://username[:password]@host[/path][?query][#fragment]
	urlPattern = regexp.MustCompile(`\b[a-zA-Z0-9+.-]+:\/\/[^\s\?@#\/]+@[^\s"'<>]+`)
)

// NewDetector creates and returns a new instance of the URL with credentials detector.
func NewDetector() veles.Detector {
	return simpletoken.Detector{
		MaxLen: maxURLLength,
		Re:     urlPattern,
		FromMatch: func(b []byte) (veles.Secret, bool) {
			raw := trimTrailingPunctuation(string(b))
			u, err := parseCredentialURL(raw)
			if err != nil {
				return nil, false
			}
			if !hasValidCredentials(u) {
				return nil, false
			}
			return Credentials{FullURL: raw}, true
		},
	}
}

// trimTrailingPunctuation strips enclosing or sentence punctuation from the end
// of a regex-matched URL while preserving trailing slashes and matched IPv6 brackets.
func trimTrailingPunctuation(s string) string {
	for len(s) > 0 {
		switch s[len(s)-1] {
		case ',', '.', ';', ')', '}', '`':
			s = s[:len(s)-1]
		case ']':
			if strings.Count(s, "]") > strings.Count(s, "[") {
				s = s[:len(s)-1]
				continue
			}
			return s
		default:
			return s
		}
	}
	return s
}

// parseCredentialURL parses URLs for all supported schemes, not just AMQP.
// Both url.Parse and amqp.ParseURI reject hostnames such as ho%61st. If parsing
// an AMQP URL fails, this function decodes the hostname (ho%61st becomes hoast)
// and retries. The caller stores the original URL, not the decoded version.
func parseCredentialURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err == nil {
		return u, nil
	}
	scheme, _, ok := strings.Cut(raw, "://")
	if !ok || (!strings.EqualFold(scheme, "amqp") && !strings.EqualFold(scheme, "amqps")) {
		return nil, err
	}
	start := len(scheme) + 3
	end := start + strings.IndexAny(raw[start:]+"/", "/?#")
	at := strings.LastIndex(raw[start:end], "@")
	if at < 0 {
		return nil, err
	}
	start += at + 1
	host, decodeErr := url.PathUnescape(raw[start:end])
	if decodeErr != nil || strings.ContainsAny(host, "/?#@") {
		return nil, err
	}
	return url.Parse(raw[:start] + host + raw[end:])
}

// hasValidCredentials returns true if a given url has valid credentials
func hasValidCredentials(u *url.URL) bool {
	if u.User == nil || u.Hostname() == "" {
		return false
	}
	_, hasPassword := u.User.Password()
	// ParseURI supplies defaults and accepts multi-segment paths, so detection
	// checks for explicit credentials, a host, and a single vhost segment.
	if strings.EqualFold(u.Scheme, "amqp") || strings.EqualFold(u.Scheme, "amqps") {
		return hasPassword && u.User.Username() != "" &&
			!strings.Contains(strings.TrimPrefix(u.EscapedPath(), "/"), "/")
	}
	return hasPassword || u.User.Username() != ""
}
