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

package semantic

import (
	"regexp"
	"strconv"
	"strings"
)

var (
	packagistVersionSeperatorFinder = regexp.MustCompile(`[-_+]`)
	packagistNonDigitToDigitFinder  = regexp.MustCompile(`([^\d.])(\d)`)
	packagistDigitToNonDigitFinder  = regexp.MustCompile(`(\d)([^\d.])`)
)

func canonicalizePackagistVersion(v string) string {
	// todo: decide how to handle this - without it, we're 1:1 with the native
	//   PHP version_compare function, but composer removes it; arguably this
	//   should be done before the version is passed in (by the dev), except
	//   the ecosystem is named "Packagist" not "php version_compare", though
	//   packagist itself doesn't seem to enforce this (its composer that does
	//   the trimming...)
	v = strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V")

	v = packagistVersionSeperatorFinder.ReplaceAllString(v, ".")
	v = packagistNonDigitToDigitFinder.ReplaceAllString(v, "$1.$2")
	v = packagistDigitToNonDigitFinder.ReplaceAllString(v, "$1.$2")

	return v
}

func weighPackagistBuildCharacter(str string) int {
	if strings.HasPrefix(str, "RC") {
		return 3
	}

	specials := []string{"dev", "a", "b", "rc", "#", "p"}

	for i, special := range specials {
		if strings.HasPrefix(str, special) {
			return i
		}
	}

	return 0
}

func comparePackagistSpecialVersions(a, b string) int {
	av := weighPackagistBuildCharacter(a)
	bv := weighPackagistBuildCharacter(b)

	if av > bv {
		return 1
	} else if av < bv {
		return -1
	}

	return 0
}

func comparePackagistComponents(a, b []string) int {
	minLength := min(len(a), len(b))

	var compare int

	for i := range minLength {
		ai, aErr := convertToUnsignedBigInt(a[i])
		bi, bErr := convertToUnsignedBigInt(b[i])

		switch {
		case aErr == nil && bErr == nil:
			compare = ai.Cmp(bi)
		case aErr != nil && bErr != nil:
			compare = comparePackagistSpecialVersions(a[i], b[i])
		case aErr == nil:
			compare = comparePackagistSpecialVersions("#", b[i])
		default:
			compare = comparePackagistSpecialVersions(a[i], "#")
		}

		if compare != 0 {
			if compare > 0 {
				return 1
			}

			return -1
		}
	}

	if len(a) > len(b) {
		next := a[len(b)]

		if _, err := strconv.Atoi(next); err == nil {
			return 1
		}

		return comparePackagistComponents(a[len(b):], []string{"#"})
	}

	if len(a) < len(b) {
		next := b[len(a)]

		if _, err := strconv.Atoi(next); err == nil {
			return -1
		}

		return comparePackagistComponents([]string{"#"}, b[len(a):])
	}

	return 0
}

// PackagistVersion is the representation of a version of a package that is held
// in the Packagist ecosystem.
type PackagistVersion struct {
	original   string
	components []string
}

var _ Version = PackagistVersion{}

// ParsePackagistVersion parses the given string as a Packagist version.
func ParsePackagistVersion(str string) PackagistVersion {
	return PackagistVersion{
		str,
		padPackagistComponents(
			strings.Split(canonicalizePackagistVersion(str), "."),
		),
	}
}

// padPackagistComponents adds "0" components after the leading numbers until
// there are four numbers, so that "3.8" is the same as "3.8.0" and "3.8.0.0".
// Composer does the same in VersionParser::normalize before it compares
// versions. Like Composer, this is not done if the first number has more than
// five digits, as Composer reads these as dates:
// https://github.com/composer/semver/blob/b3f93f75858c53e9f064d1eacc6a8a00949ea643/src/VersionParser.php#L157-L168
//
// Composer also reads some versions with a shorter first number as dates,
// such as "2023-12", and does not pad them. This is not checked here, because
// "-" is already replaced with "." at this point.
func padPackagistComponents(components []string) []string {
	numbers := 0
	for _, c := range components {
		if !isPackagistNumber(c) {
			break
		}
		numbers++
	}

	if numbers == 0 || numbers >= 4 || len(components[0]) > 5 {
		return components
	}

	padded := make([]string, 0, len(components)+4-numbers)
	padded = append(padded, components[:numbers]...)
	for range 4 - numbers {
		padded = append(padded, "0")
	}

	return append(padded, components[numbers:]...)
}

// isPackagistNumber reports whether the component is a number. "#" counts as
// a number too, because comparePackagistComponents uses it as a stand-in for
// a number.
func isPackagistNumber(str string) bool {
	if str == "#" {
		return true
	}
	if str == "" {
		return false
	}
	for _, r := range str {
		if !isASCIIDigit(r) {
			return false
		}
	}

	return true
}

func (v PackagistVersion) compare(w PackagistVersion) int {
	return comparePackagistComponents(v.components, w.components)
}

// Compare compares the given version to the receiver.
func (v PackagistVersion) Compare(w Version) (int, error) {
	if w, ok := w.(PackagistVersion); ok {
		return v.compare(w), nil
	}
	return 0, ErrNotSameEcosystem
}

// CompareStr compares the given string to the receiver.
func (v PackagistVersion) CompareStr(str string) (int, error) {
	return v.compare(ParsePackagistVersion(str)), nil
}
