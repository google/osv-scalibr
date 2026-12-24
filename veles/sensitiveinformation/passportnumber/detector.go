// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//	http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package passportnumber implements logic for detecting generic, UK, and US passport numbers.
package passportnumber

import (
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/sensitiveinformation"
	"github.com/google/osv-scalibr/veles/sensitiveinformation/common/simpleregex"
)

const (
	passportNumber    = "PASSPORT_NUMBER"
	ukPassportNumber  = "UK_PASSPORT_NUMBER"
	oldPassportNumber = "OLD_US_PASSPORT_NUMBER"
	newPassportNumber = "NEW_US_PASSPORT_NUMBER"

	maxPassportNumberLen = 9
	maxKeywordLen        = 20
	contextWindowSize    = 32
)

type passportCountry int

const (
	passportCountryGeneric passportCountry = iota
	passportCountryUK
	passportCountryUS
)

var (
	ukSpecifierKeywords = []string{
		`uk`,
		`gb`,
		`gbr`,
		`hmpo`,
		`kingdom`,
		`british`,
		`britain`,
	}
	usSpecifierKeywords = []string{
		`us`,
		`usa`,
		`u\.s`,
		`u\.s\.a`,
		`states`,
		`american`,
	}
	baseKeywords = []string{
		`passport`,
		`travel`,
		`document`,
	}

	keywordsRe       *regexp.Regexp
	ukSpecifierRe    = getSpecifierRe(ukSpecifierKeywords)
	usSpecifierRe    = getSpecifierRe(usSpecifierKeywords)
	passportNumberRe = regexp.MustCompile(`\b(?:[A-Za-z][0-9]{8}|[0-9]{9})\b`)
)

// specifierBoundary works like \b, but also accepts "_" as a separator. Thus
// "uk_passport" and "passport_us" also give a country.
const specifierBoundary = `(?:\b|_)`

func getSpecifierPattern(specifiers []string) string {
	return specifierBoundary + `(?:` + strings.Join(specifiers, "|") + `)` + specifierBoundary
}

func getSpecifierRe(specifiers []string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)` + getSpecifierPattern(specifiers))
}

func getMatchingCountry(matchedKeywords [][]byte) passportCountry {
	var hasUSSpecifier, hasUKSpecifier bool
	for _, keyword := range matchedKeywords {
		hasUSSpecifier = hasUSSpecifier || usSpecifierRe.Match(keyword)
		hasUKSpecifier = hasUKSpecifier || ukSpecifierRe.Match(keyword)
	}

	switch {
	case hasUSSpecifier && !hasUKSpecifier:
		return passportCountryUS
	case hasUKSpecifier && !hasUSSpecifier:
		return passportCountryUK
	default:
		return passportCountryGeneric
	}
}

func getInfoTypeName(blob []byte, country passportCountry) string {
	switch country {
	case passportCountryUK:
		return ukPassportNumber
	case passportCountryUS:
		if isAlpha(blob[0]) {
			return newPassportNumber
		}
		return oldPassportNumber
	default:
		return passportNumber
	}
}

func isAlpha(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

func init() {
	specifierKeywords := append([]string{}, ukSpecifierKeywords...)
	specifierKeywords = append(specifierKeywords, usSpecifierKeywords...)
	specifierOrRePattern := getSpecifierPattern(specifierKeywords)
	var keywordsRePattern []string
	for _, keyword := range baseKeywords {
		keywordsRePattern = append(keywordsRePattern,
			fmt.Sprintf(`(?:%s.*?)?%s(?:.*%s)?`, specifierOrRePattern, keyword, specifierOrRePattern))
	}

	keywordsRe = simpleregex.KeywordsRe(keywordsRePattern)
}

// NewDetector returns a detector that finds generic, UK, and US passport numbers.
func NewDetector() veles.Detector {
	return simpleregex.Detector{
		MaxLen:              max(maxKeywordLen, maxPassportNumberLen),
		Re:                  passportNumberRe,
		KeywordsRe:          keywordsRe,
		ContextWindowBefore: contextWindowSize,
		ContextWindowAfter:  contextWindowSize,
		FromMatch: func(blob []byte, matchedKeywords [][]byte) (sensitiveinformation.SensitiveInformation, bool) {
			country := getMatchingCountry(matchedKeywords)
			likelihood := sensitiveinformation.LikelihoodUnlikely
			if len(matchedKeywords) > 0 {
				likelihood = sensitiveinformation.LikelihoodLikely
				if country != passportCountryGeneric {
					likelihood = sensitiveinformation.LikelihoodVeryLikely
				}
			}

			return sensitiveinformation.SensitiveInformation{
				InfoType: sensitiveinformation.InfoType{
					Name:        getInfoTypeName(blob, country),
					Sensitivity: sensitiveinformation.SensitivityLevelHigh,
				},
				Likelihood: likelihood,
				Raw:        bytes.Clone(blob),
			}, true
		},
	}
}
