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

package internal_test

import (
	"testing"

	pyinternal "github.com/google/osv-scalibr/extractor/filesystem/language/python/internal"
)

func TestNormalizeName(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{name: "lowercase", in: "requests", want: "requests"},
		{name: "mixed_case", in: "PyCrypto", want: "pycrypto"},
		{name: "underscores", in: "under_score", want: "under-score"},
		{name: "dots", in: "pkg.dot.name", want: "pkg-dot-name"},
		{name: "mixed_separator_runs", in: "Test.__-With_Mixed_.--Run", want: "test-with-mixed-run"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pyinternal.NormalizeName(tt.in); got != tt.want {
				t.Errorf("NormalizeName(%q) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}
}

func TestIsValidName(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{name: "empty", in: "", want: false},
		{name: "single_char", in: "r", want: true},
		{name: "standard", in: "requests", want: true},
		{name: "mixed_separators", in: "pkg_name.v2-beta", want: true},
		{name: "leading_dash", in: "-foo", want: false},
		{name: "trailing_dot", in: "foo.", want: false},
		{name: "contains_space", in: "foo bar", want: false},
		{name: "contains_slash", in: "foo/bar", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pyinternal.IsValidName(tt.in); got != tt.want {
				t.Errorf("IsValidName(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestHasUnsupportedConstraint(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want bool
	}{
		{name: "equality", in: "==1.0.0", want: false},
		{name: "arbitrary_equality", in: "===1.0.0", want: false},
		{name: "gte", in: ">=1.0.0", want: false},
		{name: "lte", in: "<=1.0.0", want: false},
		{name: "compatible", in: "~=1.0.0", want: false},
		{name: "wildcard", in: "==1.0.*", want: true},
		{name: "exclusive_lt", in: "<2.0.0", want: true},
		{name: "single_lt", in: "<", want: false},
		{name: "exclusive_gt", in: ">2.0.0", want: true},
		{name: "single_gt", in: ">", want: false},
		{name: "not_equal", in: "!=1.5.0", want: true},
		{name: "compound", in: ">=1.0,<2.0", want: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pyinternal.HasUnsupportedConstraint(tt.in); got != tt.want {
				t.Errorf("HasUnsupportedConstraint(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

func TestParseVersionSpec(t *testing.T) {
	tests := []struct {
		name     string
		in       string
		wantVer  string
		wantComp string
	}{
		{name: "empty", in: "", wantVer: "", wantComp: ""},
		{name: "wildcard", in: "*", wantVer: "", wantComp: ""},
		{name: "wildcard_in_version", in: "==1.0.*", wantVer: "", wantComp: ""},
		{name: "whitespace_trimmed", in: "  == 2.31.0  ", wantVer: "2.31.0", wantComp: "=="},
		{name: "arbitrary_equality", in: "===1.0", wantVer: "1.0", wantComp: "==="},
		{name: "gte", in: ">=1.2.3", wantVer: "1.2.3", wantComp: ">="},
		{name: "lte", in: "<=1.2.3", wantVer: "1.2.3", wantComp: "<="},
		{name: "compatible_release", in: "~=4.2.0", wantVer: "4.2.0", wantComp: "~="},
		{name: "bare_version", in: "4.0.0", wantVer: "4.0.0", wantComp: "=="},
		{name: "epoch_version", in: "==1!2.0.0", wantVer: "1!2.0.0", wantComp: "=="},
		{name: "bare_epoch_version", in: "1!2.0.0", wantVer: "1!2.0.0", wantComp: "=="},
		{name: "with_env_marker", in: "==306; sys_platform == 'win32'", wantVer: "306", wantComp: "=="},
		{name: "exclusive_gt", in: ">2.0.0", wantVer: "", wantComp: ""},
		{name: "exclusive_lt", in: "<2.0.0", wantVer: "", wantComp: ""},
		{name: "not_equal", in: "!=1.5.0", wantVer: "", wantComp: ""},
		{name: "compound", in: ">=1.0,<2.0", wantVer: "", wantComp: ""},
		{name: "compound_epochs", in: ">=1!1.0,<2!0.0", wantVer: "", wantComp: ""},
		{name: "operator_only_gte", in: ">=", wantVer: "", wantComp: ""},
		{name: "operator_only_eq", in: "==", wantVer: "", wantComp: ""},
		{name: "repeated_eq", in: "====1.0", wantVer: "", wantComp: ""},
		{name: "single_lt", in: "<", wantVer: "", wantComp: ""},
		{name: "single_gt", in: ">", wantVer: "", wantComp: ""},
		{name: "single_eq", in: "=1.0", wantVer: "", wantComp: ""},
		{name: "single_tilde", in: "~1.0", wantVer: "", wantComp: ""},
		{name: "leading_bang", in: "!1.0", wantVer: "", wantComp: ""},
		{name: "whitespace_in_version", in: "==1.0 extra", wantVer: "", wantComp: ""},
		{name: "malformed_tokens", in: "foo bar", wantVer: "", wantComp: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotVer, gotComp := pyinternal.ParseVersionSpec(tt.in)
			if gotVer != tt.wantVer || gotComp != tt.wantComp {
				t.Errorf("ParseVersionSpec(%q) = (%q, %q), want (%q, %q)", tt.in, gotVer, gotComp, tt.wantVer, tt.wantComp)
			}
		})
	}
}

func TestBuildRequirement(t *testing.T) {
	tests := []struct {
		name   string
		pkg    string
		extras []string
		spec   string
		want   string
	}{
		{name: "empty_spec", pkg: "flask", spec: "", want: "flask"},
		{name: "wildcard", pkg: "flask", spec: "*", want: "flask"},
		{name: "wildcard_in_version", pkg: "foo", spec: "==1.0.*", want: "foo==1.0.*"},
		{name: "whitespace_trimmed", pkg: "requests", spec: "  ==2.31.0  ", want: "requests==2.31.0"},
		{name: "arbitrary_equality", pkg: "yolo", spec: "===1.0", want: "yolo===1.0"},
		{name: "exclusive_gt", pkg: "foo", spec: ">2.0.0", want: "foo>2.0.0"},
		{name: "compound", pkg: "foo", spec: ">=1.0,<2.0", want: "foo>=1.0,<2.0"},
		{name: "compound_spaced", pkg: "foo", spec: ">= 1.0, < 2.0", want: "foo>= 1.0, < 2.0"},
		{name: "epoch_version", pkg: "foo", spec: "==1!2.0.0", want: "foo==1!2.0.0"},
		{name: "compound_epochs", pkg: "foo", spec: ">=1!1.0,<2!0.0", want: "foo>=1!1.0,<2!0.0"},
		{name: "bare_version", pkg: "anyio", spec: "4.0.0", want: "anyio==4.0.0"},
		{name: "with_extras", pkg: "urllib3", extras: []string{"socks"}, spec: "==2.0.7", want: "urllib3[socks]==2.0.7"},
		{name: "with_extras_unversioned", pkg: "urllib3", extras: []string{"socks", "brotli"}, spec: "*", want: "urllib3[socks,brotli]"},
		{name: "with_invalid_extras_filtered", pkg: "urllib3", extras: []string{"socks", "bad]==0.1.0", "${SECRET}", "brotli"}, spec: "==2.0.7", want: "urllib3[socks,brotli]==2.0.7"},
		{name: "with_extras_and_marker", pkg: "urllib3", extras: []string{"socks"}, spec: "==2.0.7; python_version >= '3.8'", want: "urllib3[socks]==2.0.7; python_version >= '3.8'"},
		{name: "with_marker", pkg: "pywin32", spec: "==306; sys_platform == 'win32'", want: "pywin32==306; sys_platform == 'win32'"},
		{name: "wildcard_with_marker", pkg: "pywin32", spec: "*; sys_platform == 'win32'", want: "pywin32; sys_platform == 'win32'"},
		{name: "trailing_empty_marker", pkg: "pkg", spec: "==1.0; ", want: "pkg==1.0"},
		{name: "trailing_comma", pkg: "pkg", spec: ">=1.0,", want: "pkg"},
		{name: "repeated_eq", pkg: "pkg", spec: "====1.0", want: "pkg"},
		{name: "operator_only_gte", pkg: "pkg", spec: ">=", want: "pkg"},
		{name: "single_lt", pkg: "pkg", spec: "<", want: "pkg"},
		{name: "single_eq", pkg: "pkg", spec: "=1.0", want: "pkg"},
		{name: "malformed_tokens", pkg: "pkg", spec: "foo bar", want: "pkg"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := pyinternal.BuildRequirement(tt.pkg, tt.extras, tt.spec); got != tt.want {
				t.Errorf("BuildRequirement(%q, %v, %q) = %q, want %q", tt.pkg, tt.extras, tt.spec, got, tt.want)
			}
		})
	}
}
