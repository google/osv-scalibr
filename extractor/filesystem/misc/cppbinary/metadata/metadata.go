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

// Package metadata defines a metadata struct for C/C++ application binaries.
package metadata

import (
	"github.com/google/osv-scalibr/binary/proto/metadata"

	pb "github.com/google/osv-scalibr/binary/proto/scan_result_go_proto"
)

func init() {
	metadata.Register(ToStruct, ToProto)
}

// Metadata holds vendor and product metadata for a C/C++ application binary.
type Metadata struct {
	Vendor  string
	Product string
}

// IsProtoable marks the struct as a metadata type.
func (m *Metadata) IsProtoable() {}

// ToProto converts the Metadata struct to a CppBinaryMetadata proto.
func ToProto(m *Metadata) *pb.CppBinaryMetadata {
	if m == nil {
		return nil
	}
	return &pb.CppBinaryMetadata{
		Vendor:  m.Vendor,
		Product: m.Product,
	}
}

// ToStruct converts the CppBinaryMetadata proto to a Metadata struct.
func ToStruct(m *pb.CppBinaryMetadata) *Metadata {
	if m == nil {
		return nil
	}
	return &Metadata{
		Vendor:  m.GetVendor(),
		Product: m.GetProduct(),
	}
}
