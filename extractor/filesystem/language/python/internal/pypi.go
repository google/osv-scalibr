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

// Package internal provides shared utilities for Python inventory extractors.
package internal

import (
	"regexp"
	"strings"
)

var (
	// reNormName matches separator runs in a Python package name per PEP 503.
	reNormName = regexp.MustCompile(`[-_.]+`)
	// reValidPkg validates a Python package name per PEP 508 / PyPA spec.
	// https://packaging.python.org/en/latest/specifications/name-normalization/
	reValidPkg = regexp.MustCompile(`(?i)^([A-Z0-9]|[A-Z0-9][A-Z0-9._-]*[A-Z0-9])$`)
	// reUnsupportedConstraints matches version constraints that cannot be resolved
	// to a single concrete version: wildcards (*), exclusive < or > ranges,
	// not-equal (!=), or compound (comma-separated) constraints.
	reUnsupportedConstraints = regexp.MustCompile(`\*|<([^=]|$)|>([^=]|$)|,|!=`)
)

// NormalizeName normalizes a Python package name per PEP 503:
// lowercases and replaces any run of [-_.] with a single "-".
func NormalizeName(name string) string {
	return strings.ToLower(reNormName.ReplaceAllLiteralString(name, "-"))
}

// IsValidName reports whether name is a valid Python package name per PEP 508.
func IsValidName(name string) bool {
	return reValidPkg.MatchString(name)
}

// HasUnsupportedConstraint reports whether spec contains version constraints
// that cannot be cleanly resolved to a single version.
func HasUnsupportedConstraint(spec string) bool {
	return reUnsupportedConstraints.MatchString(spec)
}

// ParseVersionSpec parses the version-spec portion of a Pipfile dependency value
// (e.g. "===1.0", "==2.31.0", ">=1.0", "~=4.2.0", "4.0.0", "*") and returns the
// bare version string and comparator operator.
//
// For wildcards ("*"), empty strings, malformed operator-only inputs (e.g. ">=",
// "=1.0", "<"), or unsupported constraints (compound constraints with commas,
// exclusive "<" or ">", or not-equal "!="), both returned strings are empty so
// callers can still emit the package for resolution with the full constraint in
// Metadata.Requirement.
//
// For a bare version with no operator (e.g. "4.0.0"), equality is inferred so
// VersionComparator and Metadata.Requirement agree.
func ParseVersionSpec(spec string) (version, comparator string) {
	spec = strings.TrimSpace(spec)
	if spec == "" || spec == "*" || HasUnsupportedConstraint(spec) {
		return "", ""
	}
	for _, sep := range []string{"===", "==", ">=", "<=", "~="} {
		if v, ok := strings.CutPrefix(spec, sep); ok {
			v = strings.TrimSpace(v)
			if v == "" || strings.ContainsAny(v, "=<>!~") {
				return "", ""
			}
			return v, sep
		}
	}
	if strings.ContainsAny(spec, "=<>!~") {
		return "", ""
	}
	// Bare version (no operator) — infer equality so VersionComparator and
	// Requirement agree (e.g. "4.0.0" -> version="4.0.0", comparator="==").
	return spec, "=="
}

// BuildRequirement constructs a PEP 508 requirement string from a normalized
// package name, optional extras, and a raw version spec (which may include a
// "; <env marker>" suffix).
func BuildRequirement(name string, extras []string, spec string) string {
	base := name
	if len(extras) > 0 {
		base += "[" + strings.Join(extras, ",") + "]"
	}

	spec = strings.TrimSpace(spec)
	verSpec, marker, _ := strings.Cut(spec, ";")
	verSpec = strings.TrimSpace(verSpec)
	marker = strings.TrimSpace(marker)

	req := base
	if verSpec != "" && verSpec != "*" {
		if formatted := formatVersionClauses(verSpec); formatted != "" {
			req += formatted
		}
	}
	if marker != "" {
		req += "; " + marker
	}
	return req
}

func formatVersionClauses(verSpec string) string {
	if !strings.Contains(verSpec, ",") && !strings.ContainsAny(verSpec, "=<>!~") {
		// Bare version — assume equality.
		return "==" + verSpec
	}
	for clause := range strings.SplitSeq(verSpec, ",") {
		if !isValidClause(strings.TrimSpace(clause)) {
			return ""
		}
	}
	return verSpec
}

func isValidClause(clause string) bool {
	if clause == "" {
		return false
	}
	for _, sep := range []string{"===", "==", ">=", "<=", "~=", "!=", ">", "<"} {
		if v, ok := strings.CutPrefix(clause, sep); ok {
			v = strings.TrimSpace(v)
			return v != "" && !strings.ContainsAny(v, "=<>!~")
		}
	}
	return false
}
