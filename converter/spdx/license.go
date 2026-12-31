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

package spdx

import (
	"fmt"
	"strings"

	"bitbucket.org/creachadair/stringset"
	"github.com/spdx/tools-golang/spdx/v2/v2_3"
)

const (
	// See https://docs.deps.dev/faq/#how-are-licenses-determined for more license info.

	// NonStandardLicense refers to a non-spdx-compliant license.
	NonStandardLicense = "non-standard"

	// UnknownLicense refers to a license we can't identify.
	UnknownLicense = "unknown"

	// LicenseRefPrefix is the prefix for non-standard licenses.
	LicenseRefPrefix = "LicenseRef-"
)

// LicenseExpression takes an array of licenses and transforms it into an SPDX-compliant license
// expression. These licenses can have come from anywhere, so we don't assume anything about their
// values.
// We parse licenses that are singular expressions (e.g. "MIT") and those that are basic expressions
// (e.g. "MIT AND LGPL").
func LicenseExpression(licenses []string) (string, stringset.Set) {
	cleanLicenses := cleanLicenseExpression(licenses)
	if len(cleanLicenses) == 0 {
		return NoAssertion, stringset.Set{}
	}
	licenseExpressionSet := stringset.New()
	customLicenses := stringset.New()
	for _, l := range cleanLicenses {
		expr, ok := formatLicenseSubExpression(l, customLicenses, false)
		if !ok {
			return NoAssertion, stringset.Set{}
		}
		if expr != "" {
			licenseExpressionSet.Add(expr)
		}
	}
	if licenseExpressionSet.Empty() {
		return NoAssertion, stringset.Set{}
	}
	return strings.Join(licenseExpressionSet.Elements(), " AND "), customLicenses
}

// cleanLicenseExpression preparses the licenses to allow extraction, by
// 1. Removing empty licenses
// 2. Stripping off enclosing outer parentheses
// 3. Flattening top-level AND clauses into separate licenses
func cleanLicenseExpression(licenses []string) []string {
	cleanLicenses := []string{}
	for _, l := range licenses {
		cleanLicenses = appendSplitAND(cleanLicenses, l)
	}
	return cleanLicenses
}

func appendSplitAND(dst []string, expr string) []string {
	expr = stripEnclosingParens(expr)
	if expr == "" {
		return dst
	}
	expr = strings.ReplaceAll(expr, " and ", " AND ")
	parts := splitTopLevel(expr, " AND ")
	if len(parts) == 1 {
		return append(dst, parts[0])
	}
	for _, part := range parts {
		dst = appendSplitAND(dst, part)
	}
	return dst
}

func formatLicenseSubExpression(
	l string,
	customLicenses stringset.Set,
	nestedInOr bool,
) (string, bool) {
	l = stripEnclosingParens(l)
	if l == "" {
		return "", true
	}
	// If there is a nonstandard placeholder value, then we just mark the whole
	// block as NOASSERTION, as we can't construct a license expression with it.
	if strings.EqualFold(l, UnknownLicense) || strings.EqualFold(l, NonStandardLicense) {
		return "", false
	}

	// If we have a top-level OR, validate every branch and wrap the combined
	// expression in parentheses so it remains distinct from surrounding ANDs.
	orNormalized := strings.ReplaceAll(l, " or ", " OR ")
	if orParts := splitTopLevel(orNormalized, " OR "); len(orParts) > 1 {
		orLicenses := make([]string, 0, len(orParts))
		for _, ols := range orParts {
			subExpr, ok := formatLicenseSubExpression(ols, customLicenses, true)
			if !ok {
				return "", false
			}
			if subExpr != "" {
				orLicenses = append(orLicenses, subExpr)
			}
		}
		if len(orLicenses) == 0 {
			return "", true
		}
		if len(orLicenses) == 1 {
			return orLicenses[0], true
		}
		joined := strings.Join(orLicenses, " OR ")
		if nestedInOr {
			return joined, true
		}
		return fmt.Sprintf("(%s)", joined), true
	}

	andNormalized := strings.ReplaceAll(l, " and ", " AND ")
	if andParts := splitTopLevel(andNormalized, " AND "); len(andParts) > 1 {
		andSet := stringset.New()
		for _, part := range andParts {
			subExpr, ok := formatLicenseSubExpression(part, customLicenses, false)
			if !ok {
				return "", false
			}
			if subExpr != "" {
				andSet.Add(subExpr)
			}
		}
		if andSet.Empty() {
			return "", true
		}
		joined := strings.Join(andSet.Elements(), " AND ")
		if nestedInOr && len(andSet) > 1 {
			return fmt.Sprintf("(%s)", joined), true
		}
		return joined, true
	}

	spdxL, customL := spdxAndCustomLicenses(l)
	if customL != "" {
		customLicenses.Add(customL)
	}
	return spdxL, true
}

// spdxAndCustomLicenses takes a single license, and returns just it (if it is a valid spdx license)
// or the cleaned version of it for the reference, and the actual text
func spdxAndCustomLicenses(l string) (string, string) {
	if shortID, ok := ShortIdentifier(l); ok {
		return shortID, ""
	}
	return spdxLicenceRef(l), l
}

// splitTopLevel splits s by sep only at parenthesis depth 0.
func splitTopLevel(s, sep string) []string {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
		case ')':
			if depth > 0 {
				depth--
			}
		default:
			if depth == 0 && strings.HasPrefix(s[i:], sep) {
				parts = append(parts, s[start:i])
				i += len(sep) - 1
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// stripEnclosingParens removes redundant outer parentheses that enclose the
// entire expression, without splitting matched sub-expressions such as
// "(MIT) OR (Apache-2.0)".
func stripEnclosingParens(s string) string {
	s = strings.TrimSpace(s)
	for len(s) >= 2 && s[0] == '(' && s[len(s)-1] == ')' && hasEnclosingParens(s) {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	return s
}

func hasEnclosingParens(s string) bool {
	depth := 0
	for i := range len(s) {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
			if depth < 0 {
				return false
			}
		}
	}
	return depth == 0
}

// ToOtherLicenses converts a stringset to an SPDX OtherLicense field.
func ToOtherLicenses(otherLicenses stringset.Set) []*v2_3.OtherLicense {
	if otherLicenses.Empty() {
		return nil
	}
	elems := otherLicenses.Elements()
	res := make([]*v2_3.OtherLicense, 0, len(elems))
	for _, l := range elems {
		res = append(res, &v2_3.OtherLicense{LicenseIdentifier: spdxLicenceRef(l), ExtractedText: l})
	}
	return res
}

func spdxLicenceRef(l string) string {
	return LicenseRefPrefix + replaceSPDXIDInvalidChars(l)
}
