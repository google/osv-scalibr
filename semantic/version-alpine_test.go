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

package semantic_test

import (
	"testing"

	"github.com/google/osv-scalibr/semantic"
)

// TestAlpineVersion_Compare_MissingSuffix checks that a missing suffix sorts
// strictly below "_cvs", as specified by apk-package(5):
// alpha < beta < pre < rc < <no suffix> < cvs < svn < git < hg < p.
// See https://github.com/google/osv-scalibr/issues/2785.
func TestAlpineVersion_Compare_MissingSuffix(t *testing.T) {
	tests := []struct {
		v1   string
		v2   string
		want int
	}{
		{v1: "1.0", v2: "1.0_cvs", want: -1},
		{v1: "1.0", v2: "1.0_cvs0", want: -1},
		{v1: "1.0_alpha", v2: "1.0_alpha_cvs", want: -1},
		{v1: "1.0-r1", v2: "1.0_cvs-r0", want: -1},
		{v1: "1.0", v2: "1.0_svn", want: -1},
		// 1.0_rc < 1.0 < 1.0_cvs
		{v1: "1.0_rc", v2: "1.0", want: -1},
		{v1: "1.0", v2: "1.0", want: 0},
	}

	for _, tt := range tests {
		t.Run(tt.v1+" vs "+tt.v2, func(t *testing.T) {
			v1, err := semantic.ParseAlpineVersion(tt.v1)
			if err != nil {
				t.Fatalf("ParseAlpineVersion(%q) returned error: %v", tt.v1, err)
			}

			got, err := v1.CompareStr(tt.v2)
			if err != nil {
				t.Fatalf("CompareStr(%q) returned error: %v", tt.v2, err)
			}

			if got != tt.want {
				t.Errorf("Compare(%q, %q) = %d, want %d", tt.v1, tt.v2, got, tt.want)
			}

			// The reverse comparison must be symmetric.
			v2, err := semantic.ParseAlpineVersion(tt.v2)
			if err != nil {
				t.Fatalf("ParseAlpineVersion(%q) returned error: %v", tt.v2, err)
			}

			gotRev, err := v2.CompareStr(tt.v1)
			if err != nil {
				t.Fatalf("CompareStr(%q) returned error: %v", tt.v1, err)
			}

			if gotRev != -tt.want {
				t.Errorf("Compare(%q, %q) = %d, want %d", tt.v2, tt.v1, gotRev, -tt.want)
			}
		})
	}
}
