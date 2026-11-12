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

// Package osvecosystem_test contains tests for the osvecosystem package.
package osvecosystem_test

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/google/osv-scalibr/inventory/osvecosystem"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

type testCase struct {
	string string
	parsed osvecosystem.Parsed
}

func buildCases(t *testing.T) []testCase {
	t.Helper()

	return []testCase{
		{
			string: "crates.io",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemCratesIO,
				Suffix:    "",
			},
		},
		{
			string: "GIT",
			parsed: osvecosystem.Parsed{
				Ecosystem: "GIT",
				Suffix:    "",
			},
		},
		{
			string: "npm",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemNPM,
				Suffix:    "",
			},
		},
		{
			string: "Debian: ",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemDebian,
				Suffix:    " ",
			},
		},
		{
			string: "Debian::",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemDebian,
				Suffix:    ":",
			},
		},
		{
			string: "Alpine",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemAlpine,
				Suffix:    "",
			},
		},
		{
			string: "Alpine:v",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemAlpine,
				Suffix:    "v",
			},
		},
		{
			string: "Alpine:v3.16",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemAlpine,
				Suffix:    "v3.16",
			},
		},
		{
			string: "Alpine:3.16",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemAlpine,
				Suffix:    "3.16",
			},
		},
		{
			string: "Maven",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemMaven,
				Suffix:    "",
			},
		},
		{
			string: "Maven:https://maven.google.com",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemMaven,
				Suffix:    "https://maven.google.com",
			},
		},
		{
			string: "Photon OS",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemPhotonOS,
				Suffix:    "",
			},
		},
		{
			string: "Photon OS:abc",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemPhotonOS,
				Suffix:    "abc",
			},
		},
		{
			string: "Photon OS:3.0",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemPhotonOS,
				Suffix:    "3.0",
			},
		},
		{
			string: "Red Hat",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemRedHat,
				Suffix:    "",
			},
		},
		{
			string: "Red Hat:abc",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemRedHat,
				Suffix:    "abc",
			},
		},
		{
			string: "Red Hat:rhel_aus:8.4::appstream",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemRedHat,
				Suffix:    "rhel_aus:8.4::appstream",
			},
		},
		{
			string: "Ubuntu",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemUbuntu,
				Suffix:    "",
			},
		},
		{
			string: "Ubuntu:Pro",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemUbuntu,
				Suffix:    "Pro",
			},
		},
		{
			string: "Ubuntu:Pro:18.04:LTS",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemUbuntu,
				Suffix:    "Pro:18.04:LTS",
			},
		},
		{
			string: "Docker Hardened Images",
			parsed: osvecosystem.Parsed{
				Ecosystem: osvconstants.EcosystemDockerHardenedImages,
				Suffix:    "",
			},
		},
	}
}

func TestParsed_UnmarshalJSON(t *testing.T) {
	tests := buildCases(t)
	for _, tt := range tests {
		t.Run(tt.string, func(t *testing.T) {
			var got osvecosystem.Parsed

			if err := json.Unmarshal([]byte(`"`+tt.string+`"`), &got); err != nil {
				t.Fatalf("Unmarshal() = %v; want no error", err)
			}

			// ensure that the string is unmarshalled into a struct
			if !reflect.DeepEqual(got, tt.parsed) {
				t.Errorf("Unmarshal() = %v; want %v", got, tt.parsed)
			}
		})
	}
}

func TestParsed_UnmarshalJSON_Errors(t *testing.T) {
	tests := []struct {
		input string
		err   string
	}{
		{"1", "json: cannot unmarshal number into Go value of type string"},
		{"{}", "json: cannot unmarshal object into Go value of type string"},
		{"{\"ecosystem\": \"npm\"}", "json: cannot unmarshal object into Go value of type string"},
		{"{\"ecosystem\": \"npm\", \"suffix\": \"\"}", "json: cannot unmarshal object into Go value of type string"},
		{"{\"Ecosystem\": \"npm\", \"Suffix\": \"\"}", "json: cannot unmarshal object into Go value of type string"},
		{"[]", "json: cannot unmarshal array into Go value of type string"},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			var got osvecosystem.Parsed
			err := json.Unmarshal([]byte(tt.input), &got)

			if err == nil {
				t.Fatalf("Unmarshal() = %v; want an error", err)
			}

			if err.Error() != tt.err {
				t.Fatalf("Unmarshal() = %v; want %v", err.Error(), tt.err)
			}

			if got != (osvecosystem.Parsed{}) {
				t.Fatalf("Unmarshal() = %v; want %v", got, osvecosystem.Parsed{})
			}
		})
	}
}

func TestParsed_MarshalJSON(t *testing.T) {
	tests := buildCases(t)
	for _, tt := range tests {
		t.Run(tt.string, func(t *testing.T) {
			got, err := json.Marshal(tt.parsed)

			if err != nil {
				t.Fatalf("Marshal() = %v; want no error", err)
			}

			// ensure that the struct is marshaled as a string
			want := `"` + tt.string + `"`
			if string(got) != want {
				t.Errorf("Marshal() = %v; want %v", string(got), want)
			}
		})
	}
}

func TestParsed_NormalizePackageName(t *testing.T) {
	tests := []struct {
		name string
		want string
		eco  osvconstants.Ecosystem
	}{
		{
			name: "Microsoft.OpenApi.Kiota",
			want: "microsoft.openapi.kiota",
			eco:  osvconstants.EcosystemNuGet,
		},
		{
			name: "Newtonsoft_Json",
			want: "newtonsoft_json",
			eco:  osvconstants.EcosystemNuGet,
		},
		{
			name: "Newtonsoft.Json",
			want: "newtonsoft.json",
			eco:  osvconstants.EcosystemNuGet,
		},
		{
			name: "Foo_Bar-Baz",
			want: "foo_bar-baz",
			eco:  osvconstants.EcosystemNuGet,
		},
		{
			name: "lol_html",
			want: "lol-html",
			eco:  osvconstants.EcosystemCratesIO,
		},
		{
			name: "Serde_Json",
			want: "serde-json",
			eco:  osvconstants.EcosystemCratesIO,
		},
		{
			name: "serde_json",
			want: "serde-json",
			eco:  osvconstants.EcosystemCratesIO,
		},
		{
			name: "serde-json",
			want: "serde-json",
			eco:  osvconstants.EcosystemCratesIO,
		},
		{
			name: "jquery-querybuilder",
			want: "jquery-querybuilder",
			eco:  osvconstants.EcosystemNPM,
		},
		{
			name: "jQuery-QueryBuilder",
			want: "jQuery-QueryBuilder",
			eco:  osvconstants.EcosystemNPM,
		},
		{
			name: "requests",
			want: "requests",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "pip",
			want: "pip",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "a",
			want: "a",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "python-dateutil",
			want: "python-dateutil",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "scikit-learn",
			want: "scikit-learn",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "nvidia-cudnn-cu12",
			want: "nvidia-cudnn-cu12",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "Django",
			want: "django",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "PyYAML",
			want: "pyyaml",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "MarkupSafe",
			want: "markupsafe",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "typing_extensions",
			want: "typing-extensions",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "opencv_python_headless",
			want: "opencv-python-headless",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "zope.interface",
			want: "zope-interface",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "ruamel.yaml.clib",
			want: "ruamel-yaml-clib",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "Flask_SQLAlchemy",
			want: "flask-sqlalchemy",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "Sphinx_RTD.Theme",
			want: "sphinx-rtd-theme",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "foo__bar",
			want: "foo-bar",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "foo--bar",
			want: "foo-bar",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "Foo._-Bar",
			want: "foo-bar",
			eco:  osvconstants.EcosystemPyPI,
		},
		{
			name: "Foo_Bar",
			want: "Foo_Bar",
			eco:  "",
		},
	}
	for _, tt := range tests {
		t.Run(string(tt.eco)+"/"+tt.name, func(t *testing.T) {
			parsed := osvecosystem.FromEcosystem(tt.eco)

			got := parsed.NormalizePackageName(tt.name)

			if got != tt.want {
				t.Errorf("%s.NormalizePackageName() = %v, want %v", tt.eco, got, tt.want)
			}

			if again := parsed.NormalizePackageName(got); again != got {
				t.Errorf("%s.NormalizePackageName(%q) is not idempotent: got %q", tt.eco, got, again)
			}
		})
	}
}

func TestParsed_String(t *testing.T) {
	tests := buildCases(t)
	for _, tt := range tests {
		t.Run(tt.string, func(t *testing.T) {
			if got := tt.parsed.String(); got != tt.string {
				t.Errorf("String() = %v, want %v", got, tt.string)
			}
		})
	}
}

func TestParse(t *testing.T) {
	tests := buildCases(t)
	for _, tt := range tests {
		t.Run(tt.string, func(t *testing.T) {
			if got := osvecosystem.MustParse(tt.string); !reflect.DeepEqual(got, tt.parsed) {
				t.Errorf("Parse() = %v, want %v", got, tt.parsed)
			}
		})
	}
}

func TestParsed_Equal(t *testing.T) {
	tests := []struct {
		a    string
		b    string
		want bool
	}{
		{"Ubuntu:24.04", "Ubuntu:24.04", true},
		{"Ubuntu:24.04", "Ubuntu:24.04:LTS", true},
		{"Ubuntu:24.04", "Ubuntu:Pro:24.04:LTS", true},
		{"Ubuntu:24.04:LTS", "Ubuntu:Pro:24.04:LTS", true},
		{"Ubuntu:24.04", "Ubuntu:Pro", true},
		{"Ubuntu:24.04", "Ubuntu", true},
		{"Ubuntu:24.04:LTS", "Ubuntu:22.04:LTS", false},
		{"Ubuntu:24.04", "Debian:12", false},
		{"Echo", "Echo", true},
		{"Echo:PyPI", "Echo:PyPI", true},
		{"Echo", "Echo:npm", false},
		{"Echo:npm", "Echo", false},
		{"Echo:PyPI", "Echo:npm", false},
	}
	for _, tt := range tests {
		t.Run(tt.a+"=="+tt.b, func(t *testing.T) {
			a := osvecosystem.MustParse(tt.a)
			b := osvecosystem.MustParse(tt.b)
			if got := a.Equal(b); got != tt.want {
				t.Errorf("MustParse(%q).Equal(MustParse(%q)) = %v, want %v", tt.a, tt.b, got, tt.want)
			}
		})
	}
}
