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

package linefinder

import (
	"testing"

	"github.com/tidwall/gjson"
)

func TestJSONLineFinder(t *testing.T) {
	tests := []struct {
		name     string
		json     string
		path     string
		wantLine int
	}{
		{
			name:     "simple flat json",
			json:     "{\n  \"foo\": \"bar\",\n  \"baz\": 123\n}",
			path:     "baz",
			wantLine: 3,
		},
		{
			name: "nested json",
			json: `{
  "foo": {
    "bar": "baz",
    "qux": [
      1,
      2
    ]
  }
}`,
			path:     "foo.qux",
			wantLine: 4,
		},
		{
			name: "escaped key",
			json: `{
  "foo.bar": "baz"
}`,
			path:     "foo\\.bar",
			wantLine: 2,
		},
		{
			name:     "non-existent path",
			json:     "{\n  \"foo\": \"bar\"\n}",
			path:     "invalid",
			wantLine: 0,
		},
		{
			name:     "value at line start",
			json:     "{\n\"baz\":\n123\n}",
			path:     "baz",
			wantLine: 3,
		},
		{
			name:     "value on last line",
			json:     "{\"baz\":\n123}",
			path:     "baz",
			wantLine: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			finder := NewJSONLineFinder([]byte(tc.json))
			got := finder.LineOf(tc.path)
			if got != tc.wantLine {
				t.Errorf("LineOf(%q) = %d, want %d", tc.path, got, tc.wantLine)
			}
		})
	}
}

// A finder reuses what it has scanned, so check that later lookups still agree
// with gjson.Get, including for keys that need escaping.
func TestJSONLineFinder_RepeatedLookups(t *testing.T) {
	json := "{\n\"a\": {\n\"x.y\": 1,\n\"x\": {\"y\":\n2},\n\"\": 3,\n\"q*\\\"\": 4,\n\"d\": 5,\n\"d\": {\"e\": 9}\n},\n\"l\": [\n7,\n{\"name\":\n8}\n]\n}"
	paths := []string{
		"a", `a.x\.y`, "a.x", "a.x.y", "a.", "a." + gjson.Escape(`q*"`), "a.d", "a.missing",
		"a.d.e", "d.e", "l", "l.0", "l.1.name", "l.2", "l.name", "l.#", "a.x*", "", "missing.x",
	}

	finder := NewJSONLineFinder([]byte(json))
	for range 2 {
		for _, path := range paths {
			want := 0
			if res := gjson.Get(json, path); res.Exists() {
				want = NewOffsetFinder([]byte(json)).LineOfOffset(res.Index)
			}
			if got := finder.LineOf(path); got != want {
				t.Errorf("LineOf(%q) = %d, want %d", path, got, want)
			}
		}
	}
}
