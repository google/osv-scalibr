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
	reUnsupportedConstraints = regexp.MustCompile(`\*|<[^=]|>[^=]|,|!=`)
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

// ParseVersionSpec parses a Python version specifier (e.g. "===1.0", "==2.31.0",
// ">=1.0", "~=4.2.0", "4.0.0", "*") and returns the bare version string and
// comparator operator. Any trailing "; <env marker>" suffix is ignored.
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
	spec, _, _ = strings.Cut(spec, ";")
	spec = strings.TrimSpace(spec)
	if spec == "" || HasUnsupportedConstraint(spec) {
		return "", ""
	}
	if comp, ver, ok := splitClause(spec); ok {
		return ver, comp
	}
	if hasInvalidVersionChars(spec) {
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
	req := name
	var validExtras []string
	for _, extra := range extras {
		if trimmed := strings.TrimSpace(extra); IsValidName(trimmed) {
			validExtras = append(validExtras, trimmed)
		}
	}
	if len(validExtras) > 0 {
		req += "[" + strings.Join(validExtras, ",") + "]"
	}

	verSpec, marker, _ := strings.Cut(spec, ";")
	req += formatVersionClauses(strings.TrimSpace(verSpec))
	if marker = strings.TrimSpace(marker); marker != "" {
		req += "; " + marker
	}
	return req
}

func formatVersionClauses(verSpec string) string {
	if verSpec == "" || verSpec == "*" {
		return ""
	}
	if !strings.Contains(verSpec, ",") && !hasInvalidVersionChars(verSpec) {
		// Bare version — assume equality.
		return "==" + verSpec
	}
	for clause := range strings.SplitSeq(verSpec, ",") {
		if _, _, ok := splitClause(strings.TrimSpace(clause)); !ok {
			return ""
		}
	}
	return verSpec
}

func splitClause(clause string) (comp, ver string, ok bool) {
	for _, sep := range []string{"===", "==", ">=", "<=", "~=", "!=", ">", "<"} {
		if v, found := strings.CutPrefix(clause, sep); found {
			v = strings.TrimSpace(v)
			return sep, v, v != "" && !hasInvalidVersionChars(v)
		}
	}
	return "", "", false
}

func hasInvalidVersionChars(s string) bool {
	return strings.ContainsAny(s, "=<>~ \t") || strings.Contains(s, "!=") || strings.HasPrefix(s, "!")
}
