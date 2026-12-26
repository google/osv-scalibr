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

package mavenutil

import (
	"path/filepath"
	"strings"
	"testing"

	"deps.dev/util/maven"
	"deps.dev/util/resolve"
	"deps.dev/util/semver"
	"github.com/google/osv-scalibr/clients/clienttest"
	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/testing/extracttest"
	"github.com/google/osv-scalibr/testing/fakefs"
)

func TestParentPOMPath(t *testing.T) {
	input := extracttest.GenerateScanInputMock(t, extracttest.ScanInputMockConfig{
		Path: filepath.Join("testdata", "my-app", "pom.xml"),
	})
	defer extracttest.CloseTestScanInput(t, input)

	tests := []struct {
		currentPath, relativePath string
		want                      string
	}{
		// testdata
		// |- maven
		// |  |- my-app
		// |  |  |- pom.xml
		// |  |- parent
		// |  |  |- pom.xml
		// |- pom.xml
		{
			// Parent path is specified correctly.
			currentPath:  filepath.Join("testdata", "my-app", "pom.xml"),
			relativePath: "../parent/pom.xml",
			want:         filepath.Join("testdata", "parent", "pom.xml"),
		},
		{
			// Wrong file name is specified in relative path.
			currentPath:  filepath.Join("testdata", "my-app", "pom.xml"),
			relativePath: "../parent/abc.xml",
			want:         "",
		},
		{
			// Wrong directory is specified in relative path.
			currentPath:  filepath.Join("testdata", "my-app", "pom.xml"),
			relativePath: "../not-found/pom.xml",
			want:         "",
		},
		{
			// Only directory is specified.
			currentPath:  filepath.Join("testdata", "my-app", "pom.xml"),
			relativePath: "../parent",
			want:         filepath.Join("testdata", "parent", "pom.xml"),
		},
		{
			// Parent relative path is default to '../pom.xml'.
			currentPath:  filepath.Join("testdata", "my-app", "pom.xml"),
			relativePath: "",
			want:         filepath.Join("testdata", "pom.xml"),
		},
		{
			// No pom.xml is found even in the default path.
			currentPath:  filepath.Join("testdata", "pom.xml"),
			relativePath: "",
			want:         "",
		},
	}
	for _, tt := range tests {
		got := ParentPOMPath(&input, tt.currentPath, tt.relativePath)
		if got != filepath.ToSlash(tt.want) {
			t.Errorf("ParentPOMPath(%s, %s): got %s, want %s", tt.currentPath, tt.relativePath, got, tt.want)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	versionKey := func(name string, version string) resolve.VersionKey {
		return resolve.VersionKey{
			PackageKey: resolve.PackageKey{
				System: resolve.Maven,
				Name:   name,
			},
			Version: version,
		}
	}
	semVer := func(version string) *semver.Version {
		parsed, _ := resolve.Maven.Semver().Parse(version)
		return parsed
	}

	tests := []struct {
		vk   resolve.VersionKey
		a, b *semver.Version
		want int
	}{
		{
			versionKey("abc:xyz", "1.0.0"),
			semVer("1.2.3"),
			semVer("1.2.3"),
			0,
		},
		{
			versionKey("abc:xyz", "1.0.0"),
			semVer("1.2.3"),
			semVer("2.3.4"),
			-1,
		},
		{
			versionKey("com.google.guava:guava", "1.0.0"),
			semVer("1.2.3"),
			semVer("2.3.4"),
			-1,
		},
		{
			versionKey("com.google.guava:guava", "1.0.0"),
			semVer("1.2.3-jre"),
			semVer("2.3.4-jre"),
			-1,
		},
		{
			versionKey("com.google.guava:guava", "1.0.0"),
			semVer("1.2.3-android"),
			semVer("2.3.4-android"),
			-1,
		},
		{
			versionKey("com.google.guava:guava", "1.0.0"),
			semVer("2.3.4-android"),
			semVer("1.2.3-jre"),
			-1,
		},
		{
			versionKey("com.google.guava:guava", "1.0.0-jre"),
			semVer("1.2.3-android"),
			semVer("1.2.3-jre"),
			-1,
		},
		{
			versionKey("com.google.guava:guava", "1.0.0-android"),
			semVer("1.2.3-android"),
			semVer("1.2.3-jre"),
			1,
		},
		{
			versionKey("commons-io:commons-io", "1.0.0"),
			semVer("1.2.3"),
			semVer("2.3.4"),
			-1,
		},
		{
			versionKey("commons-io:commons-io", "1.0.0"),
			semVer("1.2.3"),
			semVer("20010101.000000"),
			1,
		},
	}
	for _, tt := range tests {
		got := CompareVersions(tt.vk, tt.a, tt.b)
		if got != tt.want {
			t.Errorf("CompareVersions(%v, %v, %v): got %b, want %b", tt.vk, tt.a, tt.b, got, tt.want)
		}
	}
}

func TestDiscoverModules(t *testing.T) {
	txt := `
-- pom.xml --
<project>
  <groupId>org.example</groupId>
  <artifactId>parent-project</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <modules>
    <module>sub-dir</module>
    <module>sub-file.xml</module>
  </modules>
</project>
-- sub-dir/pom.xml --
<project>
  <groupId>org.example</groupId>
  <artifactId>sub-dir-module</artifactId>
  <version>1.0.0</version>
</project>
-- sub-file.xml --
<project>
  <groupId>org.example</groupId>
  <artifactId>sub-file-module</artifactId>
  <version>1.0.0</version>
</project>
`
	fsys, err := fakefs.PrepareFS(txt)
	if err != nil {
		t.Fatalf("failed to prepare fake fs: %v", err)
	}

	client, err := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), "")
	if err != nil {
		t.Fatalf("failed to create maven registry client: %v", err)
	}

	scanRoot := &scalibrfs.ScanRoot{FS: fsys, Path: ""}
	DiscoverModules(scanRoot, []string{"pom.xml"}, client)

	tests := []struct {
		g, a, v string
	}{
		{g: "org.example", a: "parent-project", v: "1.0.0"},
		{g: "org.example", a: "sub-dir-module", v: "1.0.0"},
		{g: "org.example", a: "sub-file-module", v: "1.0.0"},
	}

	for _, tt := range tests {
		t.Run(tt.a, func(t *testing.T) {
			_, err := client.GetProject(t.Context(), tt.g, tt.a, tt.v)
			if err != nil {
				t.Errorf("failed to get project %s:%s:%s from local registry: %v", tt.g, tt.a, tt.v, err)
			}
		})
	}
}

func TestMergeParentsVersionRange(t *testing.T) {
	t.Run("local_parent_matches_version_range", func(t *testing.T) {
		fsys, err := fakefs.PrepareFS(`
-- pom.xml --
<project>
  <groupId>org.example</groupId>
  <artifactId>parent</artifactId>
  <version>1.10</version>
  <packaging>pom</packaging>
  <properties>
    <parent.prop>local-ok</parent.prop>
  </properties>
</project>
-- child/pom.xml --
<project>
  <parent>
    <groupId>org.example</groupId>
    <artifactId>parent</artifactId>
    <version>[1.0,2.0)</version>
  </parent>
  <artifactId>child</artifactId>
  <version>1.0</version>
</project>
`)
		if err != nil {
			t.Fatalf("PrepareFS() unexpected error: %v", err)
		}

		proj := maven.Project{
			ProjectKey: maven.ProjectKey{ArtifactID: "child", Version: "1.0"},
			Parent: maven.Parent{
				ProjectKey: maven.ProjectKey{GroupID: "org.example", ArtifactID: "parent", Version: "[1.0,2.0)"},
			},
			Dependencies: []maven.Dependency{
				{GroupID: "org.example", ArtifactID: "lib", Version: "${project.parent.version}"},
				{GroupID: "org.example", ArtifactID: "prop", Version: "${parent.prop}"},
			},
		}
		err = MergeParents(t.Context(), proj.Parent, &proj, Options{
			Input:              &filesystem.ScanInput{FS: fsys, Path: "child/pom.xml"},
			AllowLocal:         true,
			InitialParentIndex: 1,
		})
		if err != nil {
			t.Fatalf("MergeParents() unexpected error: %v", err)
		}
		if proj.Parent.Version != "1.10" {
			t.Errorf("proj.Parent.Version = %q, want %q", proj.Parent.Version, "1.10")
		}
		if proj.Dependencies[0].Version != "1.10" {
			t.Errorf("lib version = %q, want %q", proj.Dependencies[0].Version, "1.10")
		}
		if proj.Dependencies[1].Version != "local-ok" {
			t.Errorf("prop version = %q, want %q", proj.Dependencies[1].Version, "local-ok")
		}
	})

	t.Run("local_parent_outside_range_falls_back_to_remote", func(t *testing.T) {
		fsys, err := fakefs.PrepareFS(`
-- pom.xml --
<project>
  <groupId>org.example</groupId>
  <artifactId>parent</artifactId>
  <version>2.0</version>
  <packaging>pom</packaging>
</project>
`)
		if err != nil {
			t.Fatalf("PrepareFS() unexpected error: %v", err)
		}

		srv := clienttest.NewMockHTTPServer(t)
		srv.SetResponse(t, "org/example/parent/maven-metadata.xml", []byte(`
		<metadata><versioning><versions>
		  <version>1.5</version>
		  <version>2.0</version>
		</versions></versioning></metadata>`))
		srv.SetResponse(t, "org/example/parent/1.5/parent-1.5.pom", []byte(`
		<project>
		  <groupId>org.example</groupId>
		  <artifactId>parent</artifactId>
		  <version>1.5</version>
		  <packaging>pom</packaging>
		</project>`))
		client, err := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), srv.URL)
		if err != nil {
			t.Fatalf("NewDefaultMavenRegistryAPIClient() unexpected error: %v", err)
		}

		proj := maven.Project{
			ProjectKey: maven.ProjectKey{ArtifactID: "child", Version: "1.0"},
			Parent: maven.Parent{
				ProjectKey: maven.ProjectKey{GroupID: "org.example", ArtifactID: "parent", Version: "[1.0,2.0)"},
			},
			Dependencies: []maven.Dependency{
				{GroupID: "org.example", ArtifactID: "lib", Version: "${project.parent.version}"},
			},
		}
		err = MergeParents(t.Context(), proj.Parent, &proj, Options{
			Input:              &filesystem.ScanInput{FS: fsys, Path: "child/pom.xml"},
			Client:             client,
			AllowLocal:         true,
			InitialParentIndex: 1,
		})
		if err != nil {
			t.Fatalf("MergeParents() unexpected error: %v", err)
		}
		if proj.Parent.Version != "1.5" {
			t.Errorf("proj.Parent.Version = %q, want %q", proj.Parent.Version, "1.5")
		}
		if proj.Dependencies[0].Version != "1.5" {
			t.Errorf("lib version = %q, want %q", proj.Dependencies[0].Version, "1.5")
		}
	})

	t.Run("cycle_through_overlapping_parent_version_ranges", func(t *testing.T) {
		srv := clienttest.NewMockHTTPServer(t)
		srv.SetResponse(t, "org/example/parent/maven-metadata.xml", []byte(`
		<metadata><versioning><versions>
		  <version>1.5</version>
		</versions></versioning></metadata>`))
		srv.SetResponse(t, "org/example/parent/1.5/parent-1.5.pom", []byte(`
		<project>
		  <parent>
		    <groupId>org.example</groupId>
		    <artifactId>parent</artifactId>
		    <version>[1.0,3.0)</version>
		  </parent>
		  <groupId>org.example</groupId>
		  <artifactId>parent</artifactId>
		  <version>1.5</version>
		  <packaging>pom</packaging>
		</project>`))
		client, err := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), srv.URL)
		if err != nil {
			t.Fatalf("NewDefaultMavenRegistryAPIClient() unexpected error: %v", err)
		}

		proj := maven.Project{
			ProjectKey: maven.ProjectKey{GroupID: "org.example", ArtifactID: "child", Version: "1.0"},
			Parent: maven.Parent{
				ProjectKey: maven.ProjectKey{GroupID: "org.example", ArtifactID: "parent", Version: "[1.0,2.0)"},
			},
		}
		err = MergeParents(t.Context(), proj.Parent, &proj, Options{
			Client:             client,
			InitialParentIndex: 1,
		})
		if err == nil || !strings.Contains(err.Error(), "cycle") {
			t.Errorf("MergeParents() error = %v, want cycle detection error", err)
		}
	})

	t.Run("offline_without_client_preserves_parent_version", func(t *testing.T) {
		proj := maven.Project{
			ProjectKey: maven.ProjectKey{GroupID: "org.example", ArtifactID: "child", Version: "1.0"},
			Parent: maven.Parent{
				ProjectKey: maven.ProjectKey{GroupID: "org.example", ArtifactID: "parent", Version: "1.0.0"},
			},
			Dependencies: []maven.Dependency{
				{GroupID: "org.example", ArtifactID: "lib", Version: "${project.parent.version}"},
			},
		}
		if err := MergeParents(t.Context(), proj.Parent, &proj, Options{InitialParentIndex: 1}); err != nil {
			t.Fatalf("MergeParents() unexpected error: %v", err)
		}
		if proj.Parent.Version != "1.0.0" {
			t.Errorf("proj.Parent.Version = %q, want %q", proj.Parent.Version, "1.0.0")
		}
		if proj.Dependencies[0].Version != "1.0.0" {
			t.Errorf("lib version = %q, want %q", proj.Dependencies[0].Version, "1.0.0")
		}
	})
}
