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

package common_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/dotnet/common"
	"github.com/google/osv-scalibr/purl"
)

func TestExtractPackagesFromMSBuildXML(t *testing.T) {
	tests := []struct {
		name         string
		xml          string
		filePath     string
		wantPackages []*extractor.Package
		wantErr      bool
	}{
		{
			name: "single package reference",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="LiteDB" Version="5.0.12" />
  </ItemGroup>
</Project>`,
			filePath: "project.csproj",
			wantPackages: []*extractor.Package{
				{
					Name:     "LiteDB",
					Version:  "5.0.12",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
			},
		},
		{
			name: "multiple package references",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="LiteDB" Version="5.0.12" />
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
  </ItemGroup>
</Project>`,
			filePath: "project.csproj",
			wantPackages: []*extractor.Package{
				{
					Name:     "LiteDB",
					Version:  "5.0.12",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
				{
					Name:     "Newtonsoft.Json",
					Version:  "13.0.1",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
			},
		},
		{
			name: "multiple item groups",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="LiteDB" Version="5.0.12" />
  </ItemGroup>
  <ItemGroup>
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
  </ItemGroup>
</Project>`,
			filePath: "project.csproj",
			wantPackages: []*extractor.Package{
				{
					Name:     "LiteDB",
					Version:  "5.0.12",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
				{
					Name:     "Newtonsoft.Json",
					Version:  "13.0.1",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
			},
		},
		{
			name:    "invalid xml",
			xml:     "not\nxml",
			wantErr: true,
		},
		{
			name: "empty include attribute",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="" Version="5.0.12" />
  </ItemGroup>
</Project>`,
			filePath:     "project.csproj",
			wantPackages: nil,
		},
		{
			name: "missing include attribute",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Version="5.0.12" />
  </ItemGroup>
</Project>`,
			filePath:     "project.csproj",
			wantPackages: nil,
		},
		{
			name: "empty version attribute",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="LiteDB" Version="" />
  </ItemGroup>
</Project>`,
			filePath: "project.csproj",
			wantPackages: []*extractor.Package{
				{
					Name:     "LiteDB",
					Version:  "",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
			},
		},
		{
			name: "missing version attribute",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="LiteDB" />
  </ItemGroup>
</Project>`,
			filePath: "project.csproj",
			wantPackages: []*extractor.Package{
				{
					Name:     "LiteDB",
					Version:  "",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
			},
		},
		{
			name: "no package references",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
  </ItemGroup>
</Project>`,
			filePath:     "project.csproj",
			wantPackages: nil,
		},
		{
			name: "empty project",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
</Project>`,
			filePath:     "project.csproj",
			wantPackages: nil,
		},
		{
			name: "skips invalid entries but keeps valid ones",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="LiteDB" Version="5.0.12" />
    <PackageReference Include="" Version="1.0.0" />
    <PackageReference Include="Newtonsoft.Json" Version="13.0.1" />
    <PackageReference Include="MissingVersion" />
  </ItemGroup>
</Project>`,
			filePath: "project.csproj",
			wantPackages: []*extractor.Package{
				{
					Name:     "LiteDB",
					Version:  "5.0.12",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
				{
					Name:     "MissingVersion",
					Version:  "",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
				{
					Name:     "Newtonsoft.Json",
					Version:  "13.0.1",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
			},
		},
		{
			name: "skips_unresolved_msbuild_expression_in_include",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="$(PkgName)" Version="1.0.0" />
    <PackageReference Include="Prefix.@(ItemPkg)" Version="1.0.0" />
    <PackageReference Include="%(MetaPkg)" Version="1.0.0" />
    <PackageReference Include="   " Version="1.0.0" />
    <PackageReference Include="LiteDB" Version="5.0.12" />
  </ItemGroup>
</Project>`,
			filePath: "project.csproj",
			wantPackages: []*extractor.Package{
				{
					Name:     "LiteDB",
					Version:  "5.0.12",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
			},
		},
		{
			name: "unwraps_exact_version_ranges_and_trims_whitespace",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="YamlDotNet" Version="[18.1.0]" />
    <PackageReference Include="Spaced" Version=" [ 1.2.3-rc.1+sha.abc ] " />
    <PackageReference Include="FourPart" Version=" 1.2.3.4 " />
    <PackageReference Include="MajorOnly" Version="2" />
    <PackageReference Include=" TrimmedName " Version="1.0.0-preview.1.24080.9" />
  </ItemGroup>
</Project>`,
			filePath: "project.csproj",
			wantPackages: []*extractor.Package{
				{
					Name:     "FourPart",
					Version:  "1.2.3.4",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
				{
					Name:     "MajorOnly",
					Version:  "2",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
				{
					Name:     "Spaced",
					Version:  "1.2.3-rc.1+sha.abc",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
				{
					Name:     "TrimmedName",
					Version:  "1.0.0-preview.1.24080.9",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
				{
					Name:     "YamlDotNet",
					Version:  "18.1.0",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("project.csproj"),
				},
			},
		},
		{
			name: "emits_empty_version_for_msbuild_expressions_wildcards_and_ranges",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="PropExpr" Version="$(RefitPackageVersion)" />
    <PackageReference Include="PartialProp" Version="1.0.$(Patch)" />
    <PackageReference Include="BracketedProp" Version="[$(RefitPackageVersion)]" />
    <PackageReference Include="ItemExpr" Version="@(SomeVersion)" />
    <PackageReference Include="MetaExpr" Version="%(SomeVersion)" />
    <PackageReference Include="UnclosedProp" Version="$(Unclosed" />
    <PackageReference Include="FloatAny" Version="*" />
    <PackageReference Include="FloatPrerelease" Version="*-*" />
    <PackageReference Include="FloatMinor" Version="3.6.*" />
    <PackageReference Include="FloatPreSuffix" Version="1.0.0-beta.*" />
    <PackageReference Include="BracketedFloat" Version="[1.0.*]" />
    <PackageReference Include="HalfOpenRange" Version="[1.0.0, 2.0.0)" />
    <PackageReference Include="ClosedRange" Version="[1.0.0,2.0.0]" />
    <PackageReference Include="OpenRange" Version="(1.0.0,2.0.0)" />
    <PackageReference Include="UpperBoundOnly" Version="(,1.0.0]" />
    <PackageReference Include="LowerBoundOnly" Version="[1.0.0,)" />
    <PackageReference Include="EmptyBrackets" Version="[]" />
    <PackageReference Include="DoubleBrackets" Version="[[1.0.0]]" />
    <PackageReference Include="ParensOnly" Version="(1.0.0)" />
    <PackageReference Include="WhitespaceVersion" Version="   " />
    <PackageReference Include="TrailingDash" Version="1.0.0-" />
    <PackageReference Include="TrailingPlus" Version="1.0.0+" />
    <PackageReference Include="FiveParts" Version="1.2.3.4.5" />
    <PackageReference Include="LeadingV" Version="v1.0.0" />
    <PackageReference Include="NonVersion" Version="not-a-version" />
  </ItemGroup>
</Project>`,
			filePath: "project.csproj",
			wantPackages: []*extractor.Package{
				{Name: "BracketedFloat", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "BracketedProp", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "ClosedRange", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "DoubleBrackets", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "EmptyBrackets", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "FiveParts", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "FloatAny", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "FloatMinor", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "FloatPreSuffix", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "FloatPrerelease", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "HalfOpenRange", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "ItemExpr", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "LeadingV", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "LowerBoundOnly", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "MetaExpr", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "NonVersion", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "OpenRange", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "ParensOnly", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "PartialProp", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "PropExpr", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "TrailingDash", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "TrailingPlus", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "UnclosedProp", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "UpperBoundOnly", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
				{Name: "WhitespaceVersion", Version: "", PURLType: purl.TypeNuget, Location: extractor.LocationFromPath("project.csproj")},
			},
		},
		{
			name: "file path is recorded in locations",
			xml: `<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="LiteDB" Version="5.0.12" />
  </ItemGroup>
</Project>`,
			filePath: "path/to/Directory.Packages.props",
			wantPackages: []*extractor.Package{
				{
					Name:     "LiteDB",
					Version:  "5.0.12",
					PURLType: purl.TypeNuget,
					Location: extractor.LocationFromPath("path/to/Directory.Packages.props"),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := strings.NewReader(tt.xml)
			got, err := common.ExtractPackagesFromMSBuildXML(r, tt.filePath)

			if tt.wantErr {
				if err == nil {
					t.Fatalf("ExtractPackagesFromMSBuildXML() expected error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("ExtractPackagesFromMSBuildXML() unexpected error: %v", err)
			}

			less := func(a, b *extractor.Package) bool { return a.Name < b.Name }
			if diff := cmp.Diff(tt.wantPackages, got, cmpopts.SortSlices(less)); diff != "" {
				t.Errorf("ExtractPackagesFromMSBuildXML() diff (-want +got):\n%s", diff)
			}
		})
	}
}
