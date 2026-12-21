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

// Package common provides shared helpers for .NET extractors.
package common

import (
	"encoding/xml"
	"io"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/purl"
)

// reNuGetVersion matches concrete NuGet versions: 1 to 4 numeric components
// with optional SemVer 2.0 prerelease and build metadata segments.
// See https://learn.microsoft.com/en-us/nuget/concepts/package-versioning.
var reNuGetVersion = regexp.MustCompile(
	`^[0-9]+(\.[0-9]+){0,3}(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`,
)

// PackageReference represents a single <PackageReference> element in an MSBuild XML file.
type PackageReference struct {
	Include string `xml:"Include,attr"`
	Version string `xml:"Version,attr"`
}

// ItemGroup represents an <ItemGroup> element containing package references.
type ItemGroup struct {
	PackageReferences []PackageReference `xml:"PackageReference"`
}

// Project represents the top-level <Project> element in an MSBuild XML file.
type Project struct {
	XMLName    xml.Name    `xml:"Project"`
	ItemGroups []ItemGroup `xml:"ItemGroup"`
}

// ExtractPackagesFromMSBuildXML decodes an MSBuild-style XML document from r and
// returns the NuGet packages declared as <PackageReference> elements.
// Exact NuGet version ranges (e.g. "[1.2.3]") are unwrapped to "1.2.3".
// Entries whose name is missing or contains an MSBuild expression are skipped.
// Entries whose version is missing or not a concrete NuGet version (such as an
// MSBuild expression, wildcard, or non-exact range) are emitted with an empty
// version. The filePath is recorded in each package's Location field.
func ExtractPackagesFromMSBuildXML(r io.Reader, filePath string) ([]*extractor.Package, error) {
	var proj Project
	decoder := xml.NewDecoder(r)
	if err := decoder.Decode(&proj); err != nil {
		log.Errorf("Error parsing MSBuild XML file %s: %v", filePath, err)
		return nil, err
	}

	var result []*extractor.Package
	for _, ig := range proj.ItemGroups {
		for _, pkg := range ig.PackageReferences {
			name := strings.TrimSpace(pkg.Include)
			if name == "" || containsMSBuildExpression(name) {
				log.Warnf("Skipping package with missing or unresolved name: %+v", pkg)
				continue
			}

			rawVersion := strings.TrimSpace(pkg.Version)
			version := normalizeNuGetVersion(rawVersion)
			if version == "" {
				if rawVersion == "" {
					log.Debugf("Package %q has missing version in %q; emitting empty version", name, filePath)
				} else {
					log.Warnf("Package %q has non-concrete version %q in %q; emitting empty version", name, rawVersion, filePath)
				}
			}

			result = append(result, &extractor.Package{
				Name:     name,
				Version:  version,
				PURLType: purl.TypeNuget,
				Location: extractor.LocationFromPath(filePath),
			})
		}
	}

	return result, nil
}

// normalizeNuGetVersion trims whitespace, unwraps exact-version range syntax
// (e.g. "[1.2.3]" -> "1.2.3"), and returns an empty string when the result is
// not a concrete NuGet version (such as an MSBuild expression, wildcard, or
// non-exact version range).
func normalizeNuGetVersion(raw string) string {
	v := strings.TrimSpace(raw)
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") && !strings.Contains(v, ",") {
		v = strings.TrimSpace(v[1 : len(v)-1])
	}
	if !reNuGetVersion.MatchString(v) {
		return ""
	}
	return v
}

// containsMSBuildExpression reports whether s contains an MSBuild property,
// item, or metadata reference such as $(Prop), @(Item), or %(Meta).
func containsMSBuildExpression(s string) bool {
	for _, prefix := range []string{"$(", "@(", "%("} {
		if i := strings.Index(s, prefix); i != -1 && strings.Contains(s[i+2:], ")") {
			return true
		}
	}
	return false
}
