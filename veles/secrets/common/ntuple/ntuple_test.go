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

package ntuple_test

import (
	"regexp"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/common/ntuple"
)

type mockSecret struct {
	Value string
}

// implement veles.Secret
func (m mockSecret) ValueBytes() []byte { return []byte(m.Value) }

// full tuple converter
func mockSecretFromTuple(ms []ntuple.Match) (veles.Secret, bool) {
	var a ntuple.Match
	var b ntuple.Match
	var c ntuple.Match

	for j := range ms {
		switch ms[j].FinderIndex {
		case 0:
			a = ms[j]
		case 1:
			b = ms[j]
		default:
			c = ms[j]
		}
	}

	if len(ms) == 3 {
		return mockSecret{
			Value: string(a.Value) + "-" + string(b.Value) + "-" + string(c.Value),
		}, true
	}
	return nil, false
}

// partial tuple converter
func mockSecretFromPartial(m ntuple.Match) (veles.Secret, bool) {
	return mockSecret{Value: string(m.Value)}, true
}

// partial tuple converter that records which Finder produced the match
func mockSecretFromPartialWithIndex(m ntuple.Match) (veles.Secret, bool) {
	return mockSecret{Value: strconv.Itoa(m.FinderIndex) + ":" + string(m.Value)}, true
}

func TestNTupleDetection(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		maxDistance uint32
		fromPartial func(ntuple.Match) (veles.Secret, bool)
		want        []veles.Secret
		wantPos     []int
	}{
		{
			name:        "simple_triple",
			input:       "a1 b1 c1",
			maxDistance: 1000,
			want: []veles.Secret{
				mockSecret{Value: "a1-b1-c1"},
			},
			wantPos: []int{0},
		},
		{
			name:        "multiple_triples",
			input:       "a1 b1 c1   a2 b2 c2",
			maxDistance: 1000,
			want: []veles.Secret{
				mockSecret{Value: "a1-b1-c1"},
				mockSecret{Value: "a2-b2-c2"},
			},
			wantPos: []int{0, 11},
		},
		{
			name:        "missing_c - no full tuple",
			input:       "a1 b1",
			maxDistance: 1000,
			want:        nil,
		},
		{
			name:        "far_apart - no tuple",
			input:       "a1           b1          c1",
			maxDistance: 5,
			want:        nil,
		},
		{
			name:        "partial_allowed",
			input:       "a1",
			maxDistance: 1000,
			fromPartial: mockSecretFromPartial,
			want: []veles.Secret{
				mockSecret{Value: "a1"},
			},
			wantPos: []int{0},
		},
		{
			name:        "partial_keeps_finder_index",
			input:       "b1 c1",
			maxDistance: 1000,
			fromPartial: mockSecretFromPartialWithIndex,
			want: []veles.Secret{
				mockSecret{Value: "1:b1"},
				mockSecret{Value: "2:c1"},
			},
			wantPos: []int{0, 3},
		},
		{
			name:        "overlap_resolution",
			input:       " b2 ab1 c1",
			maxDistance: 1000,
			fromPartial: mockSecretFromPartial,
			want: []veles.Secret{
				mockSecret{Value: "ab1-b2-c1"},
			},
			wantPos: []int{1},
		},
		{
			name:        "closest_pairing",
			input:       " a2 a1 b1 c1",
			maxDistance: 1000,
			want: []veles.Secret{
				mockSecret{Value: "a1-b1-c1"},
			},
			wantPos: []int{4},
		},
		{
			name:        "zero_distance",
			input:       "a1",
			maxDistance: 0,
			fromPartial: mockSecretFromPartial,
			want: []veles.Secret{
				mockSecret{Value: "a1"},
			},
			wantPos: []int{0},
		},
		{
			name:        "no_reuse_after_tuple_consumed",
			input:       "a1 b1 c1  a2 b1 c2",
			maxDistance: 2,
			want: []veles.Secret{
				mockSecret{Value: "a1-b1-c1"},
				mockSecret{Value: "a2-b1-c2"},
			},
			wantPos: []int{0, 10},
		},
	}

	aPattern := regexp.MustCompile(`a[a-z]*[0-9]`)
	bPattern := regexp.MustCompile(`b[a-z]*[0-9]`)
	cPattern := regexp.MustCompile(`c[a-z]*[0-9]`)

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &ntuple.Detector{
				MaxElementLen: 10,
				MaxDistance:   tt.maxDistance,
				Finders: []ntuple.Finder{
					ntuple.FindAllMatches(aPattern),
					ntuple.FindAllMatches(bPattern),
					ntuple.FindAllMatches(cPattern),
				},
				FromTuple:   mockSecretFromTuple,
				FromPartial: tt.fromPartial,
			}

			got, pos := d.Detect([]byte(tt.input))

			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("Secrets mismatch (-want +got):\n%s", diff)
			}
			if diff := cmp.Diff(tt.wantPos, pos); diff != "" {
				t.Errorf("Positions mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
