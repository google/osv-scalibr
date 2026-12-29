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

package pnpmlock

import "testing"

func TestSnapshotKeyFor(t *testing.T) {
	for _, tt := range []struct {
		name, version, want string
	}{
		{"wrangler", "https://pkg.pr.new/wrangler@982b806", "wrangler@https://pkg.pr.new/wrangler@982b806"},
		{"lib", "git+ssh://git@example.org/org/lib.git", "lib@git+ssh://git@example.org/org/lib.git"},
		{"@scope/local", "file:../@scope/local", "@scope/local@file:../@scope/local"},
		{"alias", "pkg@https://example.org/pkg@rev", "pkg@https://example.org/pkg@rev"},
		{"alias", "@scope/pkg@1.0.0", "@scope/pkg@1.0.0"},
		{"pkg", "1.0.0(peer@2.0.0)", "pkg@1.0.0(peer@2.0.0)"},
		{"workspace", "link:../workspace", ""},
		{"missing", "", ""},
	} {
		if got := snapshotKeyFor(tt.name, tt.version); got != tt.want {
			t.Errorf("snapshotKeyFor(%q, %q) = %q, want %q", tt.name, tt.version, got, tt.want)
		}
	}
}
