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

// Package metadata defines a metadata struct for rpm packages.
package metadata

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/binary/proto/metadata"
	pb "github.com/google/osv-scalibr/binary/proto/scan_result_go_proto"
)

func init() {
	metadata.Register(ToStruct, ToProto)
}

var (
	// Only the name can contain hyphens in name-version-release.[no]src.rpm.
	sourceRPMRegexp = regexp.MustCompile(`^([^/\s]+)-[^/\s-]+-[^/\s-]+\.(?:no)?src\.rpm$`)

	// pattern to match: openEuler version (qualifier)
	// where (qualifier) is optional. Those without qualifier are considered innovation versions.
	// version: YY.MM format. e.g. 24.03
	// qualifier: currently supported are LTS, LTS SPd. e.g. LTS, LTS-SP1, LTS-SP2
	openEulerPrettyNameRegexp = regexp.MustCompile(`^openEuler\s+([0-9]{2}\.[0-9]{2})(?:\s*\((LTS(?:[- ]SP\d+)?)\))?$`)
)

// Metadata holds parsing information for an rpm package.
type Metadata struct {
	PackageName  string
	SourceRPM    string
	Epoch        int
	OSName       string
	OSCPEName    string
	OSPrettyName string
	OSID         string
	OSVersionID  string
	OSBuildID    string
	Vendor       string
	Architecture string
}

// SourcePackageName returns the package name from the source RPM filename,
// or an empty string if the filename is missing or malformed.
func (m *Metadata) SourcePackageName() string {
	match := sourceRPMRegexp.FindStringSubmatch(m.SourceRPM)
	if match == nil {
		return ""
	}
	return match[1]
}

// ToNamespace extracts the PURL namespace from the metadata.
func (m *Metadata) ToNamespace() string {
	switch m.OSID {
	case "sles":
		return "suse"
	case "azurelinux", "mariner":
		return "azurelinux"
	case "":
		return ""
	default:
		return m.OSID
	}
}

// ToDistro extracts the OS distro from the metadata.
func (m *Metadata) ToDistro() string {
	v := m.OSVersionID
	if v == "" {
		v = m.OSBuildID
		if v == "" {
			return ""
		}
	}

	id := m.OSID
	if id == "" {
		return v
	}
	return fmt.Sprintf("%s-%s", id, v)
}

// ToProto converts the Metadata struct to a RPMPackageMetadata proto.
func ToProto(m *Metadata) *pb.RPMPackageMetadata {
	return &pb.RPMPackageMetadata{
		PackageName:  m.PackageName,
		SourceRpm:    m.SourceRPM,
		Epoch:        int32(m.Epoch),
		OsName:       m.OSName,
		OsCpeName:    m.OSCPEName,
		OsPrettyName: m.OSPrettyName,
		OsId:         m.OSID,
		OsVersionId:  m.OSVersionID,
		OsBuildId:    m.OSBuildID,
		Vendor:       m.Vendor,
		Architecture: m.Architecture,
	}
}

// IsProtoable marks the struct as a metadata type.
func (m *Metadata) IsProtoable() {}

// ToStruct converts the RPMPackageMetadata proto to a Metadata struct.
func ToStruct(m *pb.RPMPackageMetadata) *Metadata {
	return &Metadata{
		PackageName:  m.GetPackageName(),
		SourceRPM:    m.GetSourceRpm(),
		Epoch:        int(m.GetEpoch()),
		OSName:       m.GetOsName(),
		OSCPEName:    m.GetOsCpeName(),
		OSPrettyName: m.GetOsPrettyName(),
		OSID:         m.GetOsId(),
		OSVersionID:  m.GetOsVersionId(),
		OSBuildID:    m.GetOsBuildId(),
		Vendor:       m.GetVendor(),
		Architecture: m.GetArchitecture(),
	}
}

// OpenEulerEcosystemSuffix returns the normalized ecosystem suffix for openEuler RPMs with uses of pretty name.
// e.g. openEuler 24.03 (LTS) -> 24.03-LTS
func (m *Metadata) OpenEulerEcosystemSuffix() string {
	if m == nil {
		return ""
	}

	prettyName := strings.TrimSpace(m.OSPrettyName)
	if prettyName != "" {
		if matches := openEulerPrettyNameRegexp.FindStringSubmatch(prettyName); len(matches) > 0 {
			version := matches[1]
			qualifier := strings.TrimSpace(matches[2])
			if qualifier == "" {
				return version
			}

			qualifier = strings.ReplaceAll(qualifier, " ", "-")
			qualifier = strings.Trim(qualifier, "-")
			if qualifier == "" {
				return version
			}

			return version + "-" + qualifier
		}
	}

	versionID := strings.TrimSpace(m.OSVersionID)
	return versionID
}
