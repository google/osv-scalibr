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

package ibmclouduserkey

import (
	"regexp"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/pair"
)

const (
	// maxTokenLength is the maximum length of a valid IBM Cloud API User key.
	// it consists of 44 chars including lower and upper case alphanumeric characters plus hyphen and underscore.
	maxTokenLength = 44

	// maxDistance is the maximum distance between IBM Cloud API User key and IBM keyword to be considered for pairing (repurposed for finding close keywords that might show it is a IBM Cloud API User key).
	// 20 is a good upper bound as we want to search for near keywords.
	maxDistance = 20
)

var (
	// tokenRe matches maximal runs of IBM Cloud API User key characters of at least
	// 44 bytes so findTokenMatches can select runs of exact length 44, matching keys
	// that start or end with '-' while rejecting substrings of longer tokens and
	// preserving delimiters shared by adjacent tokens.
	tokenRe = regexp.MustCompile(`[A-Za-z0-9_-]{44,}`)

	// keywordRe matches IBM Cloud / API key context keywords with word boundaries
	// to avoid matching unrelated substrings such as "libm".
	keywordRe = regexp.MustCompile(`(?i)\bibm(?:[_-]?cloud)?(?:[_-]?(?:(?:user|iam)[_-]?)?(?:api[_-]?)?(?:key|token|secret))?\b|\b(?:iam\.)?cloud\.ibm\.com\b`)
)

func findTokenMatches(data []byte) []*pair.Match {
	matches := tokenRe.FindAllIndex(data, -1)
	var results []*pair.Match
	for _, m := range matches {
		if m[1]-m[0] != maxTokenLength {
			continue
		}
		results = append(results, &pair.Match{
			Start: m[0],
			Value: data[m[0]:m[1]],
		})
	}
	return results
}

// NewDetector returns a detector that matches IBM keyword, and an IBM Cloud API User secret.
func NewDetector() veles.Detector {
	return &pair.Detector{
		MaxElementLen: maxTokenLength, MaxDistance: maxDistance,
		FindA: findTokenMatches,
		FindB: pair.FindAllMatches(keywordRe),
		FromPair: func(p pair.Pair) (veles.Secret, bool) {
			return IBMCloudUserSecret{Key: string(p.A.Value)}, true
		},
	}
}
