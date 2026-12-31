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

package npmsource_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cpy/cpy"
	"github.com/google/osv-scalibr/annotator"
	"github.com/google/osv-scalibr/annotator/misc/npmsource"
	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/language/javascript/packagejson/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/testing/fakefs"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"
)

func TestAnnotate_AbsolutePackagePath(t *testing.T) {
	copier := cpy.New(
		cpy.Func(proto.Clone),
		cpy.IgnoreAllUnexported(),
	)

	lockfiles := map[string]string{
		"testproject/package-lock.json": "testdata/package-lock.v1.json",
	}

	root := setupNPMLockfiles(t, lockfiles)

	inputPackage := &extractor.Package{
		Name:     "wrappy",
		PURLType: "npm",
		// Locations is the absolute path of the package.json file.
		Location: extractor.LocationFromPath(filepath.Join(root, "testproject/node_modules/dependency-1/package.json")),
	}
	inv := &inventory.Inventory{Packages: []*extractor.Package{copier.Copy(inputPackage).(*extractor.Package)}}

	input := &annotator.ScanInput{
		ScanRoot: fakefs.RealFSScanRoot(t, root),
	}

	wantPackage := &extractor.Package{
		Name:     "wrappy",
		PURLType: "npm",
		Location: extractor.LocationFromPath(filepath.Join(root, "testproject/node_modules/dependency-1/package.json")),
		Metadata: &metadata.JavascriptPackageJSONMetadata{
			// We want to assert that the package was resolved from the NPM repository which means that
			// the lockfile was read from the relative path in the scan root.
			Source: metadata.PublicRegistry,
		},
	}

	anno, err := npmsource.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatal(err)
	}

	err = anno.Annotate(t.Context(), input, inv)
	if err != nil {
		t.Errorf("Annotate(%v) error: %v; want error presence = false", inputPackage, err)
	}

	want := &inventory.Inventory{Packages: []*extractor.Package{wantPackage}}
	if diff := cmp.Diff(want, inv, protocmp.Transform()); diff != "" {
		t.Errorf("Annotate(%v): unexpected diff (-want +got):\n%s", inputPackage, diff)
	}
}

func TestAnnotate_LockfileV1(t *testing.T) {
	copier := cpy.New(
		cpy.Func(proto.Clone),
		cpy.IgnoreAllUnexported(),
	)

	testCases := []struct {
		name         string
		lockfiles    map[string]string
		inputPackage *extractor.Package
		wantPackage  *extractor.Package
		wantAnyErr   bool
	}{
		{
			name: "unfound_dependency_in_lockfile",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.v1.json",
			},
			inputPackage: &extractor.Package{
				Name:     "abandoned-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/abandoned-package/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "abandoned-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/abandoned-package/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Unknown,
				},
			},
		},
		{
			name: "dependency_from_private_registry",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.v1.json",
			},
			inputPackage: &extractor.Package{
				Name:     "supports-color",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/supports-color/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "supports-color",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/supports-color/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Other,
				},
			},
		},
		{
			name: "custom_package_from_github_(private_registry)",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.v1.json",
			},
			inputPackage: &extractor.Package{
				Name:     "custom-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/custom-package/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "custom-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/custom-package/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Other,
				},
			},
		},
		{
			name: "local_package",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.v1.json",
			},
			inputPackage: &extractor.Package{
				Name:     "local-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/local-package/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "local-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/local-package/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Local,
				},
			},
		},
		{
			name: "nested_dependency",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.v1.json",
			},
			inputPackage: &extractor.Package{
				Name:     "wrappy",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "wrappy",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.PublicRegistry,
				},
			},
		},
		{
			name: "alias_package",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.v1.json",
			},
			inputPackage: &extractor.Package{
				Name:     "string-width",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "string-width",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.PublicRegistry,
				},
			},
		},
		{
			name: "duplicated_dependency",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.v1.json",
			},
			inputPackage: &extractor.Package{
				Name:     "@babel/highlight",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "@babel/highlight",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.PublicRegistry,
				},
			},
		},
		{
			name: "same_package_different_group",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.v1.json",
			},
			inputPackage: &extractor.Package{
				Name:     "ajv",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "ajv",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.PublicRegistry,
				},
			},
		},
		{
			name:      "no lockfile present",
			lockfiles: map[string]string{},
			inputPackage: &extractor.Package{
				Name:     "abandoned-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/abandoned-package/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "abandoned-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/abandoned-package/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Unknown,
				},
			},
			wantAnyErr: false,
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			packages := []*extractor.Package{copier.Copy(tt.inputPackage).(*extractor.Package)}
			inv := &inventory.Inventory{Packages: packages}

			root := setupNPMLockfiles(t, tt.lockfiles)
			input := &annotator.ScanInput{
				ScanRoot: fakefs.RealFSScanRoot(t, root),
			}

			anno, err := npmsource.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatal(err)
			}

			err = anno.Annotate(t.Context(), input, inv)
			gotErr := err != nil
			if gotErr != tt.wantAnyErr {
				t.Errorf("Annotate_LockfileV1(%v) error: %v; want error presence = %v", tt.inputPackage, err, tt.wantAnyErr)
			}

			want := &inventory.Inventory{Packages: []*extractor.Package{tt.wantPackage}}
			if diff := cmp.Diff(want, inv, protocmp.Transform()); diff != "" {
				t.Errorf("Annotate_LockfileV1(%v): unexpected diff (-want +got):\n%s", tt.inputPackage, diff)
			}
		})
	}
}

func TestAnnotate_LockfileV2(t *testing.T) {
	copier := cpy.New(
		cpy.Func(proto.Clone),
		cpy.IgnoreAllUnexported(),
	)

	testCases := []struct {
		name         string
		lockfiles    map[string]string
		inputPackage *extractor.Package
		wantPackage  *extractor.Package
		wantAnyErr   bool
	}{
		{
			name: "unfound_package_in_lockfile",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			inputPackage: &extractor.Package{
				Name:     "abandoned-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/abandoned-package/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "abandoned-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/abandoned-package/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Unknown,
				},
			},
		},
		{
			name: "dependency_from_private_registry",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			inputPackage: &extractor.Package{
				Name:     "supports-color",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/supports-color/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "supports-color",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/supports-color/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Other,
				},
			},
		},
		{
			name: "local_package",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			inputPackage: &extractor.Package{
				Name:     "local-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/local-package/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "local-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/local-package/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Local,
				},
			},
		},
		{
			name: "scoped_packages_from_npm_repository",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			inputPackage: &extractor.Package{
				Name:     "@babel/code-frame",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "@babel/code-frame",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.PublicRegistry,
				},
			},
		},
		{
			name: "alias_package",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			inputPackage: &extractor.Package{
				Name:     "string-width",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "string-width",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.PublicRegistry,
				},
			},
		},
		{
			name: "custom_package_from_github_(private_registry)",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			inputPackage: &extractor.Package{
				Name:     "custom-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/custom-package/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "custom-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/custom-package/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Other,
				},
			},
		},
		{
			name: "nested_packages",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			inputPackage: &extractor.Package{
				Name:     "wrappy",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "wrappy",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.PublicRegistry,
				},
			},
		},
		{
			name: "duplicated_packages",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			inputPackage: &extractor.Package{
				Name:     "@babel/highlight",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "@babel/highlight",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.PublicRegistry,
				},
			},
		},
		{
			name: "same_package_different_group",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			inputPackage: &extractor.Package{
				Name:     "ajv",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "ajv",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.PublicRegistry,
				},
			},
		},
		{
			name:      "no lockfile present",
			lockfiles: map[string]string{},
			inputPackage: &extractor.Package{
				Name:     "abandoned-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/abandoned-package/package.json"),
			},
			wantPackage: &extractor.Package{
				Name:     "abandoned-package",
				PURLType: "npm",
				Location: extractor.LocationFromPath("testproject/node_modules/abandoned-package/package.json"),
				Metadata: &metadata.JavascriptPackageJSONMetadata{
					Source: metadata.Unknown,
				},
			},
			wantAnyErr: false,
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			packages := []*extractor.Package{copier.Copy(tt.inputPackage).(*extractor.Package)}
			inv := &inventory.Inventory{Packages: packages}

			root := setupNPMLockfiles(t, tt.lockfiles)
			input := &annotator.ScanInput{
				ScanRoot: fakefs.RealFSScanRoot(t, root),
			}

			anno, err := npmsource.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatal(err)
			}

			err = anno.Annotate(t.Context(), input, inv)
			gotErr := err != nil
			if gotErr != tt.wantAnyErr {
				t.Errorf("Annotate_LockfileV1(%v) error: %v; want error presence = %v", tt.inputPackage, err, tt.wantAnyErr)
			}

			want := &inventory.Inventory{Packages: []*extractor.Package{tt.wantPackage}}
			if diff := cmp.Diff(want, inv, protocmp.Transform()); diff != "" {
				t.Errorf("Annotate_LockfileV2(%v): unexpected diff (-want +got):\n%s", tt.inputPackage, diff)
			}
		})
	}
}

func TestMapNPMProjectRootsToPackages(t *testing.T) {
	testCases := []struct {
		name          string
		inputPackages []*extractor.Package
		want          map[string][]*extractor.Package
	}{
		{
			name: "maps_root_directory_to_package_from_node_modules/../package.json",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				},
			},
			want: map[string][]*extractor.Package{
				"testproject": []*extractor.Package{
					{
						Name:     "acorn",
						Version:  "1.0.0",
						PURLType: "npm",
						Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
					},
				},
			},
		},
		{
			name: "maps_root_directory_to_package_from_node_modules/../package.json",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				},
			},
			want: map[string][]*extractor.Package{
				"testproject": []*extractor.Package{
					{
						Name:     "acorn",
						Version:  "1.0.0",
						PURLType: "npm",
						Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
					},
				},
			},
		},
		{
			name: "no_map_for_non-npm_packages",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "pypi",
					Location: extractor.LocationFromPath("testproject/node_modules/dependency-1/package.json"),
				},
			},
			want: make(map[string][]*extractor.Package),
		},
		{
			name: "no_map_for_non-package.json",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("testproject/node_modules/dependency-2/package2.json"),
				},
			},
			want: make(map[string][]*extractor.Package),
		},
		{
			name: "no_map_for_non-node_modules_directory",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("testproject/package.json"),
				},
			},
			want: make(map[string][]*extractor.Package),
		},
		{
			name: "no_map_for_empty_locations",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath(""),
				},
			},
			want: make(map[string][]*extractor.Package),
		},
		{
			name: "maps_scan_root_node_modules",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("node_modules/acorn/package.json"),
				},
			},
			want: map[string][]*extractor.Package{
				".": {
					{
						Name:     "acorn",
						Version:  "1.0.0",
						PURLType: "npm",
						Location: extractor.LocationFromPath("node_modules/acorn/package.json"),
					},
				},
			},
		},
		{
			name: "maps_posix_root_node_modules",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("/node_modules/acorn/package.json"),
				},
			},
			want: map[string][]*extractor.Package{
				"/": {
					{
						Name:     "acorn",
						Version:  "1.0.0",
						PURLType: "npm",
						Location: extractor.LocationFromPath("/node_modules/acorn/package.json"),
					},
				},
			},
		},
		{
			name: "maps_windows_drive_root_node_modules",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("C:/node_modules/acorn/package.json"),
				},
			},
			want: map[string][]*extractor.Package{
				filepath.FromSlash("C:/"): {
					{
						Name:     "acorn",
						Version:  "1.0.0",
						PURLType: "npm",
						Location: extractor.LocationFromPath("C:/node_modules/acorn/package.json"),
					},
				},
			},
		},
		{
			name: "ignores_substring_node_modules_directory",
			inputPackages: []*extractor.Package{
				{
					Name:     "acorn",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("my_node_modules_backup/acorn/package.json"),
				},
				{
					Name:     "lodash",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("proj/my_node_modules/lodash/package.json"),
				},
				{
					Name:     "escaped",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("proj/node_modules/../package.json"),
				},
			},
			want: make(map[string][]*extractor.Package),
		},
		{
			name: "maps_nested_monorepo_node_modules_to_first_root",
			inputPackages: []*extractor.Package{
				{
					Name:     "b",
					Version:  "1.0.0",
					PURLType: "npm",
					Location: extractor.LocationFromPath("apps/web/node_modules/a/node_modules/b/package.json"),
				},
			},
			want: map[string][]*extractor.Package{
				"apps/web": {
					{
						Name:     "b",
						Version:  "1.0.0",
						PURLType: "npm",
						Location: extractor.LocationFromPath("apps/web/node_modules/a/node_modules/b/package.json"),
					},
				},
			},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			got := npmsource.MapNPMProjectRootsToPackages(tt.inputPackages)
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("MapNPMProjectRootsToPackages(%v): unexpected diff (-want +got): %v", tt.inputPackages, diff)
			}
		})
	}
}

func TestResolvedFromLockfile(t *testing.T) {
	testCases := []struct {
		name        string
		lockfiles   map[string]string
		wantDeps    map[string]metadata.NPMPackageSource
		wantAnyErr  bool
		skipWindows bool
	}{
		// All 3 lockfiles have the same file structure.
		{
			name: "parse_package-lock.json",
			lockfiles: map[string]string{
				"testproject/package-lock.json": "testdata/package-lock.json",
			},
			wantDeps: map[string]metadata.NPMPackageSource{
				"acorn":             metadata.PublicRegistry,
				"wrappy":            metadata.PublicRegistry,
				"custom-package":    metadata.Other,
				"supports-color":    metadata.Other,
				"ajv":               metadata.PublicRegistry,
				"@babel/highlight":  metadata.PublicRegistry,
				"@babel/code-frame": metadata.PublicRegistry,
				"string-width":      metadata.PublicRegistry,
				"@parcel/watcher":   metadata.Unknown,
				"local-package":     metadata.Local,
			},
			skipWindows: true,
		},
		{
			name: "parse_npm-shrinkwrap.json",
			lockfiles: map[string]string{
				"testproject/npm-shrinkwrap.json": "testdata/package-lock.json",
			},
			wantDeps: map[string]metadata.NPMPackageSource{
				"acorn":             metadata.PublicRegistry,
				"wrappy":            metadata.PublicRegistry,
				"custom-package":    metadata.Other,
				"supports-color":    metadata.Other,
				"ajv":               metadata.PublicRegistry,
				"@babel/highlight":  metadata.PublicRegistry,
				"@babel/code-frame": metadata.PublicRegistry,
				"string-width":      metadata.PublicRegistry,
				"@parcel/watcher":   metadata.Unknown,
				"local-package":     metadata.Local,
			},
			skipWindows: true,
		},
		{
			name: "parse_hidden_package-lock.json_in_/node_modules",
			lockfiles: map[string]string{
				"testproject/node_modules/.package-lock.json": "testdata/package-lock.json",
			},
			wantDeps: map[string]metadata.NPMPackageSource{
				"acorn":             metadata.PublicRegistry,
				"wrappy":            metadata.PublicRegistry,
				"custom-package":    metadata.Other,
				"supports-color":    metadata.Other,
				"ajv":               metadata.PublicRegistry,
				"@babel/highlight":  metadata.PublicRegistry,
				"@babel/code-frame": metadata.PublicRegistry,
				"string-width":      metadata.PublicRegistry,
				"@parcel/watcher":   metadata.Unknown,
				"local-package":     metadata.Local,
			},
			skipWindows: true,
		},
		{
			name:        "parse with no lockfiles returns nothing",
			lockfiles:   map[string]string{},
			wantDeps:    nil,
			wantAnyErr:  false,
			skipWindows: false,
		},
		{
			name: "parse_empty_lockfiles_returns_error",
			lockfiles: map[string]string{
				"testproject/node_modules/.package-lock.json": "empty-file.json",
			},
			wantDeps:    nil,
			wantAnyErr:  true,
			skipWindows: true,
		},
		{
			name: "parse_lockfiles_without_dependencies_and_packages_returns_nothing",
			lockfiles: map[string]string{
				"testproject/node_modules/.package-lock.json": "testdata/no-dep-list-package-lock.json",
			},
			wantDeps:    map[string]metadata.NPMPackageSource{},
			wantAnyErr:  false,
			skipWindows: true,
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			root := setupNPMLockfiles(t, tt.lockfiles)
			fsys := fakefs.DirFS(t, root)

			got, err := npmsource.ResolvedFromLockfile("testproject", fsys)
			gotErr := err != nil
			if gotErr != tt.wantAnyErr {
				t.Errorf("ResolvedFromLockfile(testproject) error: %v; want error presence = %v", err, tt.wantAnyErr)
			}
			if diff := cmp.Diff(tt.wantDeps, got); diff != "" {
				t.Errorf("ResolvedFromLockfile(testproject): unexpected diff (-want +got): %v", diff)
			}
		})
	}
}

func setupNPMLockfiles(t *testing.T, dbPaths map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for dbPath, contentFile := range dbPaths {
		dbDir := filepath.Join(root, filepath.Dir(dbPath))
		if err := os.MkdirAll(dbDir, 0777); err != nil {
			t.Fatalf("Error creating directory %q: %v", dbDir, err)
		}

		if contentFile != "empty-file.json" {
			content, err := os.ReadFile(contentFile)
			if err != nil {
				t.Fatalf("Error reading content file %q: %v", contentFile, err)
			}
			writeFile(t, filepath.Join(root, dbPath), content)
		} else {
			writeFile(t, filepath.Join(root, dbPath), []byte{})
		}
	}
	return root
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0644); err != nil {
		t.Fatalf("Error creating file %q: %v", path, err)
	}
}

func setupInlineFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for relPath, content := range files {
		fullPath := filepath.Join(root, filepath.FromSlash(relPath))
		if err := os.MkdirAll(filepath.Dir(fullPath), 0755); err != nil {
			t.Fatalf("os.MkdirAll(%q): %v", filepath.Dir(fullPath), err)
		}
		writeFile(t, fullPath, []byte(content))
	}
	return root
}

func TestNPMPackageSource(t *testing.T) {
	testCases := []struct {
		name     string
		resolved string
		want     metadata.NPMPackageSource
	}{
		{
			name:     "empty_resolved_returns_unknown",
			resolved: "",
			want:     metadata.Unknown,
		},
		{
			name:     "local_file_scheme",
			resolved: "file:../local-pkg",
			want:     metadata.Local,
		},
		{
			name:     "local_file_uri",
			resolved: "file:///tmp/local-pkg.tgz",
			want:     metadata.Local,
		},
		{
			name:     "local_file_windows_path",
			resolved: `file:C:\local\pkg`,
			want:     metadata.Local,
		},
		{
			name:     "local_link_scheme",
			resolved: "link:packages/shared",
			want:     metadata.Local,
		},
		{
			name:     "local_workspace_scheme",
			resolved: "workspace:packages/shared",
			want:     metadata.Local,
		},
		{
			name:     "local_portal_scheme",
			resolved: "portal:../shared",
			want:     metadata.Local,
		},
		{
			name:     "public_npmjs_https",
			resolved: "https://registry.npmjs.org/wrappy/-/wrappy-1.0.2.tgz",
			want:     metadata.PublicRegistry,
		},
		{
			name:     "public_npmjs_https_443",
			resolved: "https://registry.npmjs.org:443/wrappy/-/wrappy-1.0.2.tgz",
			want:     metadata.PublicRegistry,
		},
		{
			name:     "public_npmjs_uppercase_host",
			resolved: "HTTPS://REGISTRY.NPMJS.ORG/wrappy/-/wrappy-1.0.2.tgz",
			want:     metadata.PublicRegistry,
		},
		{
			name:     "public_yarnpkg_https",
			resolved: "https://registry.yarnpkg.com/etag/-/etag-1.8.1.tgz#41ae2eeb65efa62268aebfea83ac7d79299b0887",
			want:     metadata.PublicRegistry,
		},
		{
			name:     "public_yarnpkg_https_443",
			resolved: "https://registry.yarnpkg.com:443/etag/-/etag-1.8.1.tgz",
			want:     metadata.PublicRegistry,
		},
		{
			name:     "spoof_cleartext_http_npmjs",
			resolved: "http://registry.npmjs.org/wrappy/-/wrappy-1.0.2.tgz",
			want:     metadata.Other,
		},
		{
			name:     "spoof_cleartext_http_yarnpkg",
			resolved: "http://registry.yarnpkg.com/etag/-/etag-1.8.1.tgz",
			want:     metadata.Other,
		},
		{
			name:     "spoof_nonstandard_port_npmjs",
			resolved: "https://registry.npmjs.org:8443/wrappy/-/wrappy-1.0.2.tgz",
			want:     metadata.Other,
		},
		{
			name:     "spoof_subdomain_npmjs",
			resolved: "https://registry.npmjs.org.evil.example/wrappy/-/wrappy-1.0.2.tgz",
			want:     metadata.Other,
		},
		{
			name:     "spoof_userinfo_npmjs",
			resolved: "https://registry.npmjs.org@evil.example/wrappy/-/wrappy-1.0.2.tgz",
			want:     metadata.Other,
		},
		{
			name:     "spoof_query_npmjs",
			resolved: "https://evil.example/?u=https://registry.npmjs.org/wrappy/-/wrappy-1.0.2.tgz",
			want:     metadata.Other,
		},
		{
			name:     "spoof_unicode_homoglyph_npmjs",
			resolved: "https://reg\u0130stry.npmjs.org/wrappy/-/wrappy-1.0.2.tgz",
			want:     metadata.Other,
		},
		{
			name:     "spoof_backslash_path_npmjs",
			resolved: `https://registry.npmjs.org/a\..\b/pkg.tgz`,
			want:     metadata.Other,
		},
		{
			name:     "private_artifactory",
			resolved: "https://artifactory.example.com/artifactory/api/npm/pkg/-/pkg-1.0.0.tgz",
			want:     metadata.Other,
		},
		{
			name:     "git_ssh_spec",
			resolved: "git+ssh://git@github.com/my-org/custom-package.git#abc1",
			want:     metadata.Other,
		},
		{
			name:     "malformed_url",
			resolved: "://bad url",
			want:     metadata.Other,
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			if got := npmsource.NPMPackageSource(tt.resolved); got != tt.want {
				t.Errorf("NPMPackageSource(%q) = %q, want %q", tt.resolved, got, tt.want)
			}
		})
	}
}

func TestAnnotate_ScanRootAndMonorepoWalk(t *testing.T) {
	testCases := []struct {
		name        string
		files       map[string]string
		pkgs        []*extractor.Package
		wantSources []metadata.NPMPackageSource
		wantAnyErr  bool
	}{
		{
			name: "scan_root_node_modules_annotated_and_substring_ignored",
			files: map[string]string{
				"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
    }
  }
}`,
			},
			pkgs: []*extractor.Package{
				{Name: "lodash", Version: "4.17.21", PURLType: "npm", Location: extractor.LocationFromPath("node_modules/lodash/package.json")},
				{Name: "lodash", Version: "4.17.21", PURLType: "npm", Location: extractor.LocationFromPath("my_node_modules_backup/lodash/package.json"), Metadata: &metadata.JavascriptPackageJSONMetadata{}},
			},
			wantSources: []metadata.NPMPackageSource{metadata.PublicRegistry, ""},
		},
		{
			name: "monorepo_ancestor_walk_and_workspace_override",
			files: map[string]string{
				"package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"
    },
    "apps/web/node_modules/debug": {
      "version": "4.3.4",
      "resolved": "https://artifactory.example.com/debug/-/debug-4.3.4.tgz"
    }
  }
}`,
				"apps/api/package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/lodash": {
      "version": "4.17.21",
      "resolved": "https://artifactory.example.com/lodash/-/lodash-4.17.21.tgz"
    }
  }
}`,
			},
			pkgs: []*extractor.Package{
				{Name: "lodash", Version: "4.17.21", PURLType: "npm", Location: extractor.LocationFromPath("apps/web/node_modules/lodash/package.json")},
				{Name: "debug", Version: "4.3.4", PURLType: "npm", Location: extractor.LocationFromPath("apps/web/node_modules/debug/package.json")},
				{Name: "lodash", Version: "4.17.21", PURLType: "npm", Location: extractor.LocationFromPath("apps/api/node_modules/lodash/package.json")},
			},
			wantSources: []metadata.NPMPackageSource{metadata.PublicRegistry, metadata.Other, metadata.Other},
		},
		{
			name: "monorepo_ancestor_walk_with_yarn_lock",
			files: map[string]string{
				"yarn.lock": `# yarn lockfile v1

etag@^1.8.0:
  version "1.8.1"
  resolved "https://registry.yarnpkg.com/etag/-/etag-1.8.1.tgz#abc123"
`,
			},
			pkgs: []*extractor.Package{
				{Name: "etag", Version: "1.8.1", PURLType: "npm", Location: extractor.LocationFromPath("packages/app/node_modules/etag/package.json")},
			},
			wantSources: []metadata.NPMPackageSource{metadata.PublicRegistry},
		},
		{
			name: "rejects_parent_traversal_outside_scan_root",
			files: map[string]string{
				"package-lock.json": `{"lockfileVersion": 3, "packages": {}}`,
			},
			pkgs: []*extractor.Package{
				{Name: "evil", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("../outside/node_modules/evil/package.json"), Metadata: &metadata.JavascriptPackageJSONMetadata{}},
			},
			wantSources: []metadata.NPMPackageSource{""},
			wantAnyErr:  true,
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			root := setupInlineFiles(t, tt.files)
			inv := &inventory.Inventory{Packages: tt.pkgs}
			anno, err := npmsource.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatal(err)
			}
			err = anno.Annotate(t.Context(), &annotator.ScanInput{ScanRoot: fakefs.RealFSScanRoot(t, root)}, inv)
			if gotErr := err != nil; gotErr != tt.wantAnyErr {
				t.Fatalf("Annotate() error = %v, wantAnyErr = %v", err, tt.wantAnyErr)
			}
			for i, pkg := range inv.Packages {
				got := pkg.Metadata.(*metadata.JavascriptPackageJSONMetadata).Source
				if got != tt.wantSources[i] {
					t.Errorf("pkg[%d] (%q) source = %q, want %q", i, pkg.Name, got, tt.wantSources[i])
				}
			}
		})
	}
}

func TestAnnotate_CanceledContext(t *testing.T) {
	root := setupInlineFiles(t, map[string]string{
		"package-lock.json": `{"lockfileVersion": 3, "packages": {"node_modules/a": {"version": "1.0.0", "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}}`,
	})
	inv := &inventory.Inventory{
		Packages: []*extractor.Package{
			{Name: "a", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("node_modules/a/package.json")},
		},
	}
	anno, err := npmsource.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	err = anno.Annotate(ctx, &annotator.ScanInput{ScanRoot: fakefs.RealFSScanRoot(t, root)}, inv)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Annotate() with canceled context error = %v, want context.Canceled", err)
	}
}

func TestAnnotate_NamePathDeterminismAndLinkTrue(t *testing.T) {
	lockfile := `{
  "lockfileVersion": 3,
  "packages": {
    "": {"name": "monorepo"},
    "packages/ws-pkg": {
      "name": "ws-pkg",
      "version": "1.0.0"
    },
    "node_modules/ws-pkg": {
      "resolved": "packages/ws-pkg",
      "link": true
    },
    "node_modules/consumer/node_modules/ws-pkg": {
      "version": "2.0.0",
      "resolved": "https://registry.npmjs.org/ws-pkg/-/ws-pkg-2.0.0.tgz"
    },
    "node_modules/ajv": {
      "version": "5.5.2",
      "resolved": "https://registry.npmjs.org/ajv/-/ajv-5.5.2.tgz"
    },
    "node_modules/eslint/node_modules/ajv": {
      "version": "5.5.2",
      "resolved": "https://artifactory.example.com/ajv/-/ajv-5.5.2.tgz"
    },
    "node_modules/omitted": {
      "version": "1.0.0",
      "resolved": "",
      "integrity": "sha512-abc"
    }
  }
}`
	root := setupInlineFiles(t, map[string]string{
		"package-lock.json": lockfile,
	})
	anno, err := npmsource.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatal(err)
	}

	const iterations = 25
	for i := range iterations {
		inv := &inventory.Inventory{
			Packages: []*extractor.Package{
				{Name: "ajv", Version: "5.5.2", PURLType: "npm", Location: extractor.LocationFromPath("node_modules/ajv/package.json")},
				{Name: "ajv", Version: "5.5.2", PURLType: "npm", Location: extractor.LocationFromPath("node_modules/eslint/node_modules/ajv/package.json")},
				{Name: "ws-pkg", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("node_modules/ws-pkg/package.json")},
				{Name: "ws-pkg", Version: "2.0.0", PURLType: "npm", Location: extractor.LocationFromPath("node_modules/consumer/node_modules/ws-pkg/package.json")},
				{Name: "omitted", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("node_modules/omitted/package.json")},
			},
		}
		if err := anno.Annotate(t.Context(), &annotator.ScanInput{ScanRoot: fakefs.RealFSScanRoot(t, root)}, inv); err != nil {
			t.Fatalf("iteration %d: Annotate() error: %v", i, err)
		}
		want := []metadata.NPMPackageSource{
			metadata.PublicRegistry,
			metadata.Other,
			metadata.Unknown,
			metadata.PublicRegistry,
			metadata.Unknown,
		}
		for j, pkg := range inv.Packages {
			got := pkg.Metadata.(*metadata.JavascriptPackageJSONMetadata).Source
			if got != want[j] {
				t.Fatalf("iteration %d pkg[%d] (%q at %q) source = %q, want %q", i, j, pkg.Name, pkg.Location.Descriptor.File.Path, got, want[j])
			}
		}

		resolvedMap, err := npmsource.ResolvedFromLockfile(".", fakefs.DirFS(t, root))
		if err != nil {
			t.Fatalf("iteration %d: ResolvedFromLockfile() error: %v", i, err)
		}
		if resolvedMap["ajv"] != metadata.PublicRegistry {
			t.Fatalf("iteration %d: resolvedMap[ajv] = %q, want %q", i, resolvedMap["ajv"], metadata.PublicRegistry)
		}
		if resolvedMap["ws-pkg"] != metadata.PublicRegistry {
			t.Fatalf("iteration %d: resolvedMap[ws-pkg] = %q, want %q", i, resolvedMap["ws-pkg"], metadata.PublicRegistry)
		}
	}
}

func TestAnnotate_YarnLock(t *testing.T) {
	testCases := []struct {
		name  string
		yarn  string
		pkgs  []*extractor.Package
		wants []metadata.NPMPackageSource
	}{
		{
			name: "yarn_v1_registries_local_git_alias_and_missing_resolved",
			yarn: `# THIS IS AN AUTOGENERATED FILE. DO NOT EDIT THIS FILE DIRECTLY.
# yarn lockfile v1

etag@^1.0.0:
  version "1.8.1"
  resolved "https://registry.yarnpkg.com/etag/-/etag-1.8.1.tgz#41ae2eeb65efa62268aebfea83ac7d79299b0887"

lodash@^4.17.0:
  version "4.17.21"
  resolved "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz#deadbeef"

private-pkg@^1.0.0:
  version "1.0.0"
  resolved "https://artifactory.example.com/npm/private-pkg/-/private-pkg-1.0.0.tgz#abcd"

git-pkg@git+https://github.com/my-org/git-pkg.git:
  version "1.0.0"
  resolved "git+https://github.com/my-org/git-pkg.git#1234567890"

"filedep@file:../../correct/path/filedep":
  version "1.2.0"

"linkdep@link:./deps/linkdep":
  version "1.0.0"

"string-width-cjs@npm:string-width@^4.2.0":
  version "4.2.3"
  resolved "https://registry.yarnpkg.com/string-width/-/string-width-4.2.3.tgz#cafe"

no-resolved@^1.0.0:
  version "1.0.0"
`,
			pkgs: []*extractor.Package{
				{Name: "etag", Version: "1.8.1", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/etag/package.json")},
				{Name: "lodash", Version: "4.17.21", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/lodash/package.json")},
				{Name: "private-pkg", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/private-pkg/package.json")},
				{Name: "git-pkg", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/git-pkg/package.json")},
				{Name: "filedep", Version: "1.2.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/filedep/package.json")},
				{Name: "linkdep", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/linkdep/package.json")},
				{Name: "string-width", Version: "4.2.3", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/string-width-cjs/package.json")},
				{Name: "no-resolved", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/no-resolved/package.json")},
			},
			wants: []metadata.NPMPackageSource{
				metadata.PublicRegistry,
				metadata.PublicRegistry,
				metadata.Other,
				metadata.Other,
				metadata.Local,
				metadata.Local,
				metadata.PublicRegistry,
				metadata.Unknown,
			},
		},
		{
			name: "yarn_berry_v2_resolutions_and_fail_closed_npm_spec",
			yarn: `# This file is generated by running "yarn install" inside your project.

__metadata:
  version: 8
  cacheKey: 10c0

"root@workspace:.":
  version: 0.0.0-use.local
  resolution: "root@workspace:."

"left-pad@npm:1.3.0":
  version: 1.3.0
  resolution: "left-pad@npm:1.3.0"

"tarball-pub@https://registry.npmjs.org/tarball-pub/-/tarball-pub-1.0.0.tgz":
  version: 1.0.0
  resolution: "tarball-pub@https://registry.npmjs.org/tarball-pub/-/tarball-pub-1.0.0.tgz"

"tarball-priv@https://artifactory.example.com/tarball-priv-1.0.0.tgz":
  version: 1.0.0
  resolution: "tarball-priv@https://artifactory.example.com/tarball-priv-1.0.0.tgz"

"ws-pkg@workspace:packages/ws-pkg":
  version: 0.0.0-use.local
  resolution: "ws-pkg@workspace:packages/ws-pkg"

"local-pkg@file:./local-pkg":
  version: 1.0.0
  resolution: "local-pkg@file:./local-pkg"

"link-pkg@link:./link-pkg":
  version: 1.0.0
  resolution: "link-pkg@link:./link-pkg"

"gh-pkg@github:my-org/gh-pkg#abc123":
  version: 1.0.0
  resolution: "gh-pkg@github:my-org/gh-pkg#abc123"

"patched-pub@patch:patched-pub@https%3A%2F%2Fregistry.npmjs.org%2Fpatched-pub%2F-%2Fpatched-pub-1.0.0.tgz#./fix.patch":
  version: 1.0.0
  resolution: "patched-pub@patch:patched-pub@https%3A%2F%2Fregistry.npmjs.org%2Fpatched-pub%2F-%2Fpatched-pub-1.0.0.tgz#./fix.patch::version=1.0.0"

"patched-npm@patch:patched-npm@npm%3A1.0.0#./fix.patch":
  version: 1.0.0
  resolution: "patched-npm@patch:patched-npm@npm%3A1.0.0#./fix.patch::version=1.0.0"
`,
			pkgs: []*extractor.Package{
				{Name: "left-pad", Version: "1.3.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/left-pad/package.json")},
				{Name: "tarball-pub", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/tarball-pub/package.json")},
				{Name: "tarball-priv", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/tarball-priv/package.json")},
				{Name: "ws-pkg", Version: "0.0.0-use.local", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/ws-pkg/package.json")},
				{Name: "local-pkg", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/local-pkg/package.json")},
				{Name: "link-pkg", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/link-pkg/package.json")},
				{Name: "gh-pkg", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/gh-pkg/package.json")},
				{Name: "patched-pub", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/patched-pub/package.json")},
				{Name: "patched-npm", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/patched-npm/package.json")},
			},
			wants: []metadata.NPMPackageSource{
				metadata.Unknown,
				metadata.PublicRegistry,
				metadata.Other,
				metadata.Local,
				metadata.Local,
				metadata.Local,
				metadata.Other,
				metadata.PublicRegistry,
				metadata.Unknown,
			},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			root := setupInlineFiles(t, map[string]string{"proj/yarn.lock": tt.yarn})
			inv := &inventory.Inventory{Packages: tt.pkgs}
			anno, err := npmsource.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatal(err)
			}
			if err := anno.Annotate(t.Context(), &annotator.ScanInput{ScanRoot: fakefs.RealFSScanRoot(t, root)}, inv); err != nil {
				t.Fatalf("Annotate() error: %v", err)
			}
			for i, pkg := range inv.Packages {
				got := pkg.Metadata.(*metadata.JavascriptPackageJSONMetadata).Source
				if got != tt.wants[i] {
					t.Errorf("pkg[%d] (%q) source = %q, want %q", i, pkg.Name, got, tt.wants[i])
				}
			}
		})
	}
}

func TestAnnotate_PnpmLock(t *testing.T) {
	testCases := []struct {
		name  string
		pnpm  string
		pkgs  []*extractor.Package
		wants []metadata.NPMPackageSource
	}{
		{
			name: "pnpm_v6_tarball_directory_git_host_and_omitted",
			pnpm: `lockfileVersion: '6.0'
packages:
  /@babel/core@7.22.0:
    resolution: {integrity: sha512-abc}
  /custom-tarball@1.0.0:
    resolution: {tarball: https://artifactory.example.com/custom-tarball-1.0.0.tgz}
  /pub-tarball@2.0.0:
    resolution: {tarball: https://registry.npmjs.org/pub-tarball/-/pub-tarball-2.0.0.tgz}
  file:../local-dir:
    resolution: {directory: ../local-dir, type: directory}
    name: local-dir
    version: 1.0.0
  /git-pkg@1.0.0:
    resolution: {commit: abc123, repo: https://github.com/my-org/git-pkg.git, type: git}
  registry.npmjs.org/explicit-pub/1.1.0:
    resolution: {integrity: sha512-def}
  example.com/explicit-other/1.2.0:
    resolution: {integrity: sha512-ghi}
`,
			pkgs: []*extractor.Package{
				{Name: "@babel/core", Version: "7.22.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/@babel/core/package.json")},
				{Name: "custom-tarball", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/custom-tarball/package.json")},
				{Name: "pub-tarball", Version: "2.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/pub-tarball/package.json")},
				{Name: "local-dir", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/local-dir/package.json")},
				{Name: "git-pkg", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/git-pkg/package.json")},
				{Name: "explicit-pub", Version: "1.1.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/explicit-pub/package.json")},
				{Name: "explicit-other", Version: "1.2.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/explicit-other/package.json")},
			},
			wants: []metadata.NPMPackageSource{
				metadata.Unknown,
				metadata.Other,
				metadata.PublicRegistry,
				metadata.Local,
				metadata.Other,
				metadata.PublicRegistry,
				metadata.Other,
			},
		},
		{
			name: "pnpm_v9_hardlink_layout_tarball_directory_and_omitted",
			pnpm: `lockfileVersion: '9.0'
packages:
  omitted-default@1.0.0:
    resolution: {integrity: sha512-abc}
  pub-pkg@1.2.3:
    resolution: {tarball: 'https://registry.npmjs.org/pub-pkg/-/pub-pkg-1.2.3.tgz'}
  lodash@file:vendor/lodash:
    resolution: {directory: vendor/lodash, type: directory}
  git-dep@git+https://github.com/my-org/git-dep.git#deadbeef:
    resolution: {commit: deadbeef, repo: 'https://github.com/my-org/git-dep.git', type: git}
`,
			pkgs: []*extractor.Package{
				{Name: "omitted-default", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/.pnpm/omitted-default@1.0.0/node_modules/omitted-default/package.json")},
				{Name: "pub-pkg", Version: "1.2.3", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/.pnpm/pub-pkg@1.2.3/node_modules/pub-pkg/package.json")},
				{Name: "lodash", Version: "4.17.21", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/lodash/package.json")},
				{Name: "git-dep", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/git-dep/package.json")},
			},
			wants: []metadata.NPMPackageSource{
				metadata.Unknown,
				metadata.PublicRegistry,
				metadata.Local,
				metadata.Other,
			},
		},
	}

	for _, tt := range testCases {
		t.Run(tt.name, func(t *testing.T) {
			root := setupInlineFiles(t, map[string]string{"proj/pnpm-lock.yaml": tt.pnpm})
			inv := &inventory.Inventory{Packages: tt.pkgs}
			anno, err := npmsource.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatal(err)
			}
			if err := anno.Annotate(t.Context(), &annotator.ScanInput{ScanRoot: fakefs.RealFSScanRoot(t, root)}, inv); err != nil {
				t.Fatalf("Annotate() error: %v", err)
			}
			for i, pkg := range inv.Packages {
				got := pkg.Metadata.(*metadata.JavascriptPackageJSONMetadata).Source
				if got != tt.wants[i] {
					t.Errorf("pkg[%d] (%q) source = %q, want %q", i, pkg.Name, got, tt.wants[i])
				}
			}
		})
	}
}

func TestAnnotate_BunLock(t *testing.T) {
	bunLock := `{
  // JSONC comment
  "lockfileVersion": 0,
  "packages": {
    "has-flag": ["has-flag@4.0.0", "https://registry.npmjs.org/has-flag/-/has-flag-4.0.0.tgz", {}, "sha512-abc"],
    "supports-color-old/has-flag": ["has-flag@4.0.0", "https://artifactory.example.com/has-flag-4.0.0.tgz", {}, "sha512-def"],
    "@scope/parent/@scope/child": ["@scope/child@1.0.0", "https://registry.npmjs.org/@scope/child/-/child-1.0.0.tgz", {}, "sha512-ghi"],
    "omitted-default": ["omitted-default@1.3.1", "", {}, "sha512-jkl"],
    "tarball-in-spec": ["tarball-in-spec@https://registry.npmjs.org/tarball-in-spec/-/tarball-in-spec-1.0.0.tgz", {}, "sha512-mno"],
    "etag": ["etag@file:deps/etag", {}],
    "ws-pkg": ["ws-pkg@workspace:packages/ws-pkg"],
    "git-pkg": ["git-pkg@github:my-org/git-pkg#abc123", {}],
  },
}`
	root := setupInlineFiles(t, map[string]string{"proj/bun.lock": bunLock})
	anno, err := npmsource.New(&cpb.PluginConfig{})
	if err != nil {
		t.Fatal(err)
	}

	const iterations = 25
	for i := range iterations {
		inv := &inventory.Inventory{
			Packages: []*extractor.Package{
				{Name: "has-flag", Version: "4.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/has-flag/package.json")},
				{Name: "has-flag", Version: "4.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/supports-color-old/node_modules/has-flag/package.json")},
				{Name: "@scope/child", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/@scope/parent/node_modules/@scope/child/package.json")},
				{Name: "omitted-default", Version: "1.3.1", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/omitted-default/package.json")},
				{Name: "tarball-in-spec", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/tarball-in-spec/package.json")},
				{Name: "etag", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/etag/package.json")},
				{Name: "ws-pkg", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/ws-pkg/package.json")},
				{Name: "git-pkg", Version: "1.0.0", PURLType: "npm", Location: extractor.LocationFromPath("proj/node_modules/git-pkg/package.json")},
			},
		}
		if err := anno.Annotate(t.Context(), &annotator.ScanInput{ScanRoot: fakefs.RealFSScanRoot(t, root)}, inv); err != nil {
			t.Fatalf("iteration %d: Annotate() error: %v", i, err)
		}
		wants := []metadata.NPMPackageSource{
			metadata.PublicRegistry,
			metadata.Other,
			metadata.PublicRegistry,
			metadata.Unknown,
			metadata.PublicRegistry,
			metadata.Local,
			metadata.Local,
			metadata.Other,
		}
		for j, pkg := range inv.Packages {
			got := pkg.Metadata.(*metadata.JavascriptPackageJSONMetadata).Source
			if got != wants[j] {
				t.Fatalf("iteration %d pkg[%d] (%q) source = %q, want %q", i, j, pkg.Name, got, wants[j])
			}
		}
	}
}

func TestResolvedFromLockfile_PriorityOrder(t *testing.T) {
	root := setupInlineFiles(t, map[string]string{
		"proj/yarn.lock": `# yarn lockfile v1

pkg@^1.0.0:
  version "1.0.0"
  resolved "https://registry.yarnpkg.com/pkg/-/pkg-1.0.0.tgz#abc"
`,
		"proj/node_modules/.package-lock.json": `{
  "lockfileVersion": 3,
  "packages": {
    "node_modules/pkg": {
      "version": "1.0.0",
      "resolved": "https://artifactory.example.com/pkg-1.0.0.tgz"
    }
  }
}`,
	})
	got, err := npmsource.ResolvedFromLockfile("proj", fakefs.DirFS(t, root))
	if err != nil {
		t.Fatalf("ResolvedFromLockfile() error: %v", err)
	}
	if got["pkg"] != metadata.PublicRegistry {
		t.Errorf("ResolvedFromLockfile()[\"pkg\"] = %q, want %q (yarn.lock should take precedence over hidden .package-lock.json)", got["pkg"], metadata.PublicRegistry)
	}
}
