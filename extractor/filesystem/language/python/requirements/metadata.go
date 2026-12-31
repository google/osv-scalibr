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

package requirements

import (
	"github.com/google/osv-scalibr/binary/proto/metadata"
	pb "github.com/google/osv-scalibr/binary/proto/scan_result_go_proto"
	"github.com/google/osv-scalibr/extractor/filesystem/osv"
)

func init() {
	metadata.Register(ToStruct, ToProto)
}

// Metadata contains additional information from a package in a requirements file.
type Metadata struct {
	// The values from the --hash flags, as in https://pip.pypa.io/en/stable/topics/secure-installs/#hash-checking-mode.
	// These are the hashes of the distributions of the package.
	HashCheckingModeValues []string
	// The comparator used to compare the package version, e.g. ==, ~=, >=
	VersionComparator string
	// The dependency requirement to used for dependency resolution
	Requirement string
	// DepGroupVals contains the dependency group(s) this package belongs to,
	// e.g. ["dev"] for dev-only packages or [] for production packages.
	DepGroupVals []string
}

var _ osv.DepGroups = (*Metadata)(nil)

// DepGroups returns the dependency groups for the package.
func (m *Metadata) DepGroups() []string {
	if m == nil {
		return nil
	}
	return m.DepGroupVals
}

// ToProto converts the Metadata struct to a PythonRequirementsMetadata proto.
func ToProto(m *Metadata) *pb.PythonRequirementsMetadata {
	return &pb.PythonRequirementsMetadata{
		HashCheckingModeValues: m.HashCheckingModeValues,
		VersionComparator:      m.VersionComparator,
		Requirement:            m.Requirement,
		DepGroupVals:           m.DepGroupVals,
	}
}

// IsProtoable marks the struct as a metadata type.
func (m *Metadata) IsProtoable() {}

// ToStruct converts the PythonRequirementsMetadata proto to a Metadata struct.
func ToStruct(m *pb.PythonRequirementsMetadata) *Metadata {
	return &Metadata{
		HashCheckingModeValues: m.GetHashCheckingModeValues(),
		VersionComparator:      m.GetVersionComparator(),
		Requirement:            m.GetRequirement(),
		DepGroupVals:           m.GetDepGroupVals(),
	}
}
