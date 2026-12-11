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

package pom_test

import (
	"bytes"
	"testing"

	"deps.dev/util/maven"
	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/internal/mavenutil/pom"
)

func TestNewDecoder(t *testing.T) {
	tests := []struct {
		name  string
		input []byte
		want  string
	}{
		{
			name:  "utf8",
			input: []byte(`<?xml version="1.0" encoding="UTF-8"?><project><name>example</name></project>`),
			want:  "example",
		},
		{
			name:  "iso_8859_1_charset",
			input: []byte("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><project><name>caf\xe9</name></project>"),
			want:  "café",
		},
		{
			name:  "html_entity",
			input: []byte(`<project><name>foo&nbsp;bar&copy;</name></project>`),
			want:  "foo\u00a0bar©",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var proj struct {
				Name string `xml:"name"`
			}
			if err := pom.NewDecoder(bytes.NewReader(tc.input)).Decode(&proj); err != nil {
				t.Fatalf("NewDecoder().Decode() returned unexpected error: %v", err)
			}
			if proj.Name != tc.want {
				t.Errorf("decoded name = %q, want %q", proj.Name, tc.want)
			}
		})
	}
}

func TestProjectKey(t *testing.T) {
	tests := []struct {
		name string
		proj maven.Project
		want maven.ProjectKey
	}{
		{
			name: "explicit_group_and_version",
			proj: maven.Project{
				ProjectKey: maven.ProjectKey{
					GroupID:    "com.example",
					ArtifactID: "app",
					Version:    "1.2.3",
				},
				Parent: maven.Parent{
					ProjectKey: maven.ProjectKey{
						GroupID:    "com.parent",
						ArtifactID: "parent",
						Version:    "9.9.9",
					},
				},
			},
			want: maven.ProjectKey{
				GroupID:    "com.example",
				ArtifactID: "app",
				Version:    "1.2.3",
			},
		},
		{
			name: "inherit_group_from_parent",
			proj: maven.Project{
				ProjectKey: maven.ProjectKey{
					ArtifactID: "app",
					Version:    "1.2.3",
				},
				Parent: maven.Parent{
					ProjectKey: maven.ProjectKey{
						GroupID:    "com.parent",
						ArtifactID: "parent",
						Version:    "9.9.9",
					},
				},
			},
			want: maven.ProjectKey{
				GroupID:    "com.parent",
				ArtifactID: "app",
				Version:    "1.2.3",
			},
		},
		{
			name: "inherit_version_from_parent",
			proj: maven.Project{
				ProjectKey: maven.ProjectKey{
					GroupID:    "com.example",
					ArtifactID: "app",
				},
				Parent: maven.Parent{
					ProjectKey: maven.ProjectKey{
						GroupID:    "com.parent",
						ArtifactID: "parent",
						Version:    "9.9.9",
					},
				},
			},
			want: maven.ProjectKey{
				GroupID:    "com.example",
				ArtifactID: "app",
				Version:    "9.9.9",
			},
		},
		{
			name: "inherit_both_from_parent",
			proj: maven.Project{
				ProjectKey: maven.ProjectKey{
					ArtifactID: "app",
				},
				Parent: maven.Parent{
					ProjectKey: maven.ProjectKey{
						GroupID:    "com.parent",
						ArtifactID: "parent",
						Version:    "9.9.9",
					},
				},
			},
			want: maven.ProjectKey{
				GroupID:    "com.parent",
				ArtifactID: "app",
				Version:    "9.9.9",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := pom.ProjectKey(tc.proj)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ProjectKey() returned unexpected diff (-want +got):\n%s", diff)
			}
		})
	}
}
