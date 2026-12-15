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

package requirements_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	metadata "github.com/google/osv-scalibr/extractor/filesystem/language/python/requirements"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	pb "github.com/google/osv-scalibr/binary/proto/scan_result_go_proto"
)

var (
	metadataStruct1 = &metadata.Metadata{
		HashCheckingModeValues: []string{"hash-checking-mode-value"},
		VersionComparator:      "version-comparator",
		Requirement:            "requirement",
		DepGroupVals:           []string{"dev"},
	}
	metadataProto1 = &pb.PythonRequirementsMetadata{
		HashCheckingModeValues: []string{"hash-checking-mode-value"},
		VersionComparator:      "version-comparator",
		Requirement:            "requirement",
		DepGroupVals:           []string{"dev"},
	}
)

func TestToProto(t *testing.T) {
	testCases := []struct {
		desc string
		m    *metadata.Metadata
		want *pb.PythonRequirementsMetadata
	}{
		{
			desc: "set_metadata",
			m:    metadataStruct1,
			want: metadataProto1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			got := metadata.ToProto(tc.m)
			opts := []cmp.Option{
				protocmp.Transform(),
			}
			if diff := cmp.Diff(tc.want, got, opts...); diff != "" {
				t.Errorf("metadata.ToProto(%+v): (-want +got):\n%s", tc.m, diff)
			}

			// Test wire serialization round-trip to catch stale protobuf descriptors.
			raw, err := proto.Marshal(got)
			if err != nil {
				t.Fatalf("proto.Marshal(%+v): %v", got, err)
			}
			var unmarshaled pb.PythonRequirementsMetadata
			if err := proto.Unmarshal(raw, &unmarshaled); err != nil {
				t.Fatalf("proto.Unmarshal(): %v", err)
			}

			// Test the reverse conversion for completeness.
			gotStruct := metadata.ToStruct(&unmarshaled)
			if diff := cmp.Diff(tc.m, gotStruct); diff != "" {
				t.Errorf("ToStruct(%+v): (-want +got):\n%s", &unmarshaled, diff)
			}
		})
	}
}

func TestDepGroups(t *testing.T) {
	tests := []struct {
		desc string
		m    *metadata.Metadata
		want []string
	}{
		{
			desc: "populated",
			m:    &metadata.Metadata{DepGroupVals: []string{"dev"}},
			want: []string{"dev"},
		},
		{
			desc: "empty",
			m:    &metadata.Metadata{DepGroupVals: []string{}},
			want: []string{},
		},
		{
			desc: "nil_field",
			m:    &metadata.Metadata{},
			want: nil,
		},
		{
			desc: "nil_receiver",
			m:    nil,
			want: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			if diff := cmp.Diff(tc.want, tc.m.DepGroups()); diff != "" {
				t.Errorf("DepGroups() (-want +got):\n%s", diff)
			}
		})
	}
}

func TestToStruct(t *testing.T) {
	testCases := []struct {
		desc string
		m    *pb.PythonRequirementsMetadata
		want *metadata.Metadata
	}{

		{
			desc: "all_fields",
			m:    metadataProto1,
			want: metadataStruct1,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			got := metadata.ToStruct(tc.m)
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("ToStruct(%+v): (-want +got):\n%s", tc.m, diff)
			}

			// Test the reverse conversion for completeness.
			gotProto := metadata.ToProto(got)
			opts := []cmp.Option{
				protocmp.Transform(),
			}
			if diff := cmp.Diff(tc.m, gotProto, opts...); diff != "" {
				t.Errorf("metadata.ToProto(%+v): (-want +got):\n%s", got, diff)
			}
		})
	}
}
