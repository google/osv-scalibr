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

package spdx_test

import (
	"testing"

	"bitbucket.org/creachadair/stringset"
	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/converter/spdx"
	"github.com/spdx/tools-golang/spdx/v2/v2_3"
)

func TestLicenseExpression(t *testing.T) {
	tests := []struct {
		name              string
		licenses          []string
		wantExpr          string
		wantOtherLicenses stringset.Set
	}{
		{
			name:              "empty licenses list",
			licenses:          []string{},
			wantExpr:          spdx.NoAssertion,
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "just empty string licenses",
			licenses:          []string{"", "", ""},
			wantExpr:          spdx.NoAssertion,
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "has non-standard",
			licenses:          []string{"NON-STANDARD", "MIT"},
			wantExpr:          spdx.NoAssertion,
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "has unknown",
			licenses:          []string{"UNKNOWN", "MIT"},
			wantExpr:          spdx.NoAssertion,
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "MIT",
			licenses:          []string{"MIT"},
			wantExpr:          "MIT",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "MIT in parens",
			licenses:          []string{"(MIT)"},
			wantExpr:          "MIT",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "nested_parens_around_single_license",
			licenses:          []string{"((MIT))"},
			wantExpr:          "MIT",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "whitespace_inside_parens",
			licenses:          []string{"( MIT ) OR ( Apache-2.0 )"},
			wantExpr:          "(MIT OR Apache-2.0)",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "empty_parens",
			licenses:          []string{"()"},
			wantExpr:          spdx.NoAssertion,
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "parenthesized_or_operands",
			licenses:          []string{"(MIT) OR (Apache-2.0)"},
			wantExpr:          "(MIT OR Apache-2.0)",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "parenthesized_and_operands",
			licenses:          []string{"(MIT OR BSD-3-Clause) AND (Apache-2.0)"},
			wantExpr:          "(MIT OR BSD-3-Clause) AND Apache-2.0",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "nested_and_group",
			licenses:          []string{"(MIT AND Apache-2.0) AND BSD-3-Clause"},
			wantExpr:          "Apache-2.0 AND BSD-3-Clause AND MIT",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "nested_or_group",
			licenses:          []string{"(MIT OR Apache-2.0) OR BSD-3-Clause"},
			wantExpr:          "(MIT OR Apache-2.0 OR BSD-3-Clause)",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "and_group_inside_or",
			licenses:          []string{"(MIT AND Apache-2.0) OR BSD-3-Clause"},
			wantExpr:          "((Apache-2.0 AND MIT) OR BSD-3-Clause)",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "Multiple values",
			licenses:          []string{"MIT", "LGPL-2.0-only"},
			wantExpr:          "LGPL-2.0-only AND MIT",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "OR value",
			licenses:          []string{"MIT OR LGPL-2.0-only"},
			wantExpr:          "(MIT OR LGPL-2.0-only)",
			wantOtherLicenses: stringset.New(),
		},
		{
			name:              "non-spdx license",
			licenses:          []string{"MADE UP"},
			wantExpr:          "LicenseRef-MADE-UP",
			wantOtherLicenses: stringset.New("MADE UP"),
		},
		{
			name:              "OR with non-spdx license",
			licenses:          []string{"MADE UP OR MIT"},
			wantExpr:          "(LicenseRef-MADE-UP OR MIT)",
			wantOtherLicenses: stringset.New("MADE UP"),
		},
		{
			name:              "Complicated expression",
			licenses:          []string{"MADE UP OR MIT", "(CC0-1.0 and AGPL-1.0-only)", "(MIT or LGPL-2.0-only)", "??", "CC0-1.0"},
			wantExpr:          "(LicenseRef-MADE-UP OR MIT) AND (MIT OR LGPL-2.0-only) AND AGPL-1.0-only AND CC0-1.0 AND LicenseRef---",
			wantOtherLicenses: stringset.New("MADE UP", "??"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gotExpr, gotOtherLicenses := spdx.LicenseExpression(tc.licenses)
			if gotExpr != tc.wantExpr {
				t.Errorf("expr err - licenseExpression(%v) = %q, want %q", tc.licenses, gotExpr, tc.wantExpr)
			}
			if diff := cmp.Diff(tc.wantOtherLicenses, gotOtherLicenses, cmpopts.SortSlices(func(a, b *v2_3.OtherLicense) bool { return a.LicenseIdentifier < b.LicenseIdentifier })); diff != "" {
				t.Errorf("custom err - licenseExpression(%v) returned unexpected diff (-want +got):\n%s", tc.licenses, diff)
			}
		})
	}
}

func TestToOtherLicenses(t *testing.T) {
	tests := []struct {
		name  string
		input stringset.Set
		want  []*v2_3.OtherLicense
	}{
		{
			name:  "empty_set",
			input: stringset.New(),
			want:  nil,
		},
		{
			name:  "multiple_custom_licenses",
			input: stringset.New("MADE UP", "??"),
			want: []*v2_3.OtherLicense{
				{LicenseIdentifier: "LicenseRef---", ExtractedText: "??"},
				{LicenseIdentifier: "LicenseRef-MADE-UP", ExtractedText: "MADE UP"},
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := spdx.ToOtherLicenses(tc.input)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ToOtherLicenses(%v) returned unexpected diff (-want +got):\n%s", tc.input, diff)
			}
		})
	}
}
