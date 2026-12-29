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

package maven

import (
	"bytes"
	"encoding/xml"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"deps.dev/util/maven"
	"deps.dev/util/resolve"
	"deps.dev/util/resolve/dep"
	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/clients/clienttest"
	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/guidedremediation/internal/manifest"
	"github.com/google/osv-scalibr/guidedremediation/internal/parser"
	"github.com/google/osv-scalibr/guidedremediation/result"
	"github.com/google/osv-scalibr/testing/fakefs"
)

var (
	depMgmt           = depTypeWithOrigin("management")
	depParent         = depTypeWithOrigin("parent")
	depPlugin         = depTypeWithOrigin("plugin@org.plugin:plugin")
	depProfileOne     = depTypeWithOrigin("profile@profile-one")
	depProfileTwoMgmt = depTypeWithOrigin("profile@profile-two@management")
)

func depTypeWithOrigin(origin string) dep.Type {
	var result dep.Type
	result.AddAttr(dep.MavenDependencyOrigin, origin)

	return result
}

func mavenReqKey(t *testing.T, name, artifactType, classifier string) manifest.RequirementKey {
	t.Helper()
	var typ dep.Type
	if artifactType != "" {
		typ.AddAttr(dep.MavenArtifactType, artifactType)
	}
	if classifier != "" {
		typ.AddAttr(dep.MavenClassifier, classifier)
	}

	return MakeRequirementKey(resolve.RequirementVersion{
		VersionKey: resolve.VersionKey{
			PackageKey: resolve.PackageKey{
				Name:   name,
				System: resolve.Maven,
			},
		},
		Type: typ,
	})
}

type testManifest struct {
	FilePath          string
	Root              resolve.Version
	System            resolve.System
	Requirements      []resolve.RequirementVersion
	Groups            map[manifest.RequirementKey][]string
	EcosystemSpecific ManifestSpecific
}

func checkManifest(t *testing.T, name string, got manifest.Manifest, want testManifest) {
	t.Helper()
	if want.FilePath != got.FilePath() {
		t.Errorf("%s.FilePath() = %q, want %q", name, got.FilePath(), want.FilePath)
	}
	if diff := cmp.Diff(want.Root, got.Root()); diff != "" {
		t.Errorf("%s.Root() (-want +got):\n%s", name, diff)
	}
	if want.System != got.System() {
		t.Errorf("%s.System() = %v, want %v", name, got.System(), want.System)
	}
	if diff := cmp.Diff(want.Requirements, got.Requirements()); diff != "" {
		t.Errorf("%s.Requirements() (-want +got):\n%s", name, diff)
	}
	if diff := cmp.Diff(want.Groups, got.Groups()); diff != "" {
		t.Errorf("%s.Groups() (-want +got):\n%s", name, diff)
	}
	if diff := cmp.Diff(want.EcosystemSpecific, got.EcosystemSpecific()); diff != "" {
		t.Errorf("%s.EcosystemSpecific() (-want +got):\n%s", name, diff)
	}
}

func compareToFile(t *testing.T, got io.Reader, wantFile string) {
	t.Helper()
	wantBytes, err := os.ReadFile(wantFile)
	if err != nil {
		t.Fatalf("error reading %s: %v", wantFile, err)
	}
	gotBytes, err := io.ReadAll(got)
	if err != nil {
		t.Fatalf("error reading manifest: %v", err)
	}

	if runtime.GOOS == "windows" {
		// Go doesn't write CRLF in xml on Windows, trying to fix this is difficult.
		// Just ignore it in the tests.
		wantBytes = bytes.ReplaceAll(wantBytes, []byte("\r\n"), []byte("\n"))
		gotBytes = bytes.ReplaceAll(gotBytes, []byte("\r\n"), []byte("\n"))
	}

	if diff := cmp.Diff(wantBytes, gotBytes); diff != "" {
		t.Errorf("%s (-want +got):\n%s", wantFile, diff)
	}
}

func TestReadWrite(t *testing.T) {
	srv := clienttest.NewMockHTTPServer(t)
	srv.SetResponse(t, "org/upstream/parent-pom/1.2.3/parent-pom-1.2.3.pom", []byte(`
<project>
	<groupId>org.upstream</groupId>
	<artifactId>parent-pom</artifactId>
	<version>1.2.3</version>
	<packaging>pom</packaging>
	<properties>
		<bbb.artifact>bbb</bbb.artifact>
		<bbb.version>2.2.2</bbb.version>
	</properties>
	<dependencyManagement>
	<dependencies>
		<dependency>
		<groupId>org.example</groupId>
		<artifactId>${bbb.artifact}</artifactId>
		<version>${bbb.version}</version>
		</dependency>
	</dependencies>
	</dependencyManagement>
</project>
`))
	srv.SetResponse(t, "org/import/import/1.0.0/import-1.0.0.pom", []byte(`
<project>
	<groupId>org.import</groupId>
	<artifactId>import</artifactId>
	<version>1.0.0</version>
	<packaging>pom</packaging>
	<properties>
		<ccc.version>3.3.3</ccc.version>
	</properties>
	<dependencyManagement>
		<dependencies>
			<dependency>
				<groupId>org.example</groupId>
				<artifactId>ccc</artifactId>
				<version>${ccc.version}</version>
			</dependency>
		</dependencies>
	</dependencyManagement>
</project>
`))

	client, _ := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), srv.URL)
	mavenRW, err := GetReadWriter(client, "")
	if err != nil {
		t.Fatalf("error creating ReadWriter: %v", err)
	}

	fsys := fakefs.DirFS(t, fakefs.CopyTestData(t, "./testdata"))
	got, err := mavenRW.Read("my-app/pom.xml", fsys)
	if err != nil {
		t.Fatalf("error reading manifest: %v", err)
	}

	depType := depMgmt.Clone()
	depType.AddAttr(dep.MavenArtifactType, "pom")
	depType.AddAttr(dep.Scope, "import")

	depParent.AddAttr(dep.MavenArtifactType, "pom")

	var depExclusions dep.Type
	depExclusions.AddAttr(dep.MavenExclusions, "org.exclude:exclude")

	want := testManifest{
		FilePath: "my-app/pom.xml",
		Root: resolve.Version{
			VersionKey: resolve.VersionKey{
				PackageKey: resolve.PackageKey{
					System: resolve.Maven,
					Name:   "com.mycompany.app:my-app",
				},
				VersionType: resolve.Concrete,
				Version:     "1.0",
			},
		},
		System: resolve.Maven,
		Requirements: []resolve.RequirementVersion{
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "junit:junit",
					},
					VersionType: resolve.Requirement,
					Version:     "4.12",
				},
				// Type: dep.NewType(dep.Test), test scope is ignored to make resolution work.
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.example:abc",
					},
					VersionType: resolve.Requirement,
					Version:     "1.0.1",
				},
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.example:no-version",
					},
					VersionType: resolve.Requirement,
					Version:     "2.0.0",
				},
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.example:exclusions",
					},
					VersionType: resolve.Requirement,
					Version:     "1.0.0",
				},
				Type: depExclusions,
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.profile:abc",
					},
					VersionType: resolve.Requirement,
					Version:     "1.2.3",
				},
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.profile:def",
					},
					VersionType: resolve.Requirement,
					Version:     "2.3.4",
				},
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.example:ddd",
					},
					VersionType: resolve.Requirement,
					Version:     "1.2.3",
				},
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.example:xyz",
					},
					VersionType: resolve.Requirement,
					Version:     "2.0.0",
				},
				Type: depMgmt,
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.example:no-version",
					},
					VersionType: resolve.Requirement,
					Version:     "2.0.0",
				},
				Type: depMgmt,
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.example:aaa",
					},
					VersionType: resolve.Requirement,
					Version:     "1.1.1",
				},
				Type: depMgmt,
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.example:bbb",
					},
					VersionType: resolve.Requirement,
					Version:     "2.2.2",
				},
				Type: depMgmt,
			},
			{
				VersionKey: resolve.VersionKey{
					PackageKey: resolve.PackageKey{
						System: resolve.Maven,
						Name:   "org.example:ccc",
					},
					VersionType: resolve.Requirement,
					Version:     "3.3.3",
				},
				Type: depMgmt,
			},
		},
		Groups: map[manifest.RequirementKey][]string{
			mavenReqKey(t, "junit:junit", "", ""):       {"test"},
			mavenReqKey(t, "org.import:xyz", "pom", ""): {"import"},
		},
		EcosystemSpecific: ManifestSpecific{
			Parent: maven.Parent{
				ProjectKey: maven.ProjectKey{
					GroupID:    "org.parent",
					ArtifactID: "parent-pom",
					Version:    "1.1.1",
				},
				RelativePath: "../parent/pom.xml",
			},
			ParentPaths: []string{"my-app/pom.xml", "parent/pom.xml", "parent/grandparent/pom.xml"},
			Properties: []PropertyWithOrigin{
				{Property: maven.Property{Name: "project.build.sourceEncoding", Value: "UTF-8"}},
				{Property: maven.Property{Name: "maven.compiler.source", Value: "1.7"}},
				{Property: maven.Property{Name: "maven.compiler.target", Value: "1.7"}},
				{Property: maven.Property{Name: "junit.version", Value: "4.12"}},
				{Property: maven.Property{Name: "zeppelin.daemon.package.base", Value: "../bin"}},
				{Property: maven.Property{Name: "def.version", Value: "2.3.4"}, Origin: "profile@profile-one"},
				{Property: maven.Property{Name: "aaa.version", Value: "1.1.1"}},
			},
			OriginalRequirements: []DependencyWithOrigin{
				{
					Dependency: maven.Dependency{GroupID: "org.parent", ArtifactID: "parent-pom", Version: "1.1.1", Type: "pom"},
					Origin:     "parent",
				},
				{
					Dependency: maven.Dependency{GroupID: "junit", ArtifactID: "junit", Version: "${junit.version}", Scope: "test"},
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "abc", Version: "1.0.1"},
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "no-version"},
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "exclusions", Version: "1.0.0",
						Exclusions: []maven.Exclusion{
							{GroupID: "org.exclude", ArtifactID: "exclude"},
						}},
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "xyz", Version: "2.0.0"},
					Origin:     "management",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "no-version", Version: "2.0.0"},
					Origin:     "management",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.import", ArtifactID: "import", Version: "1.0.0", Scope: "import", Type: "pom"},
					Origin:     "management",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.profile", ArtifactID: "abc", Version: "1.2.3"},
					Origin:     "profile@profile-one",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.profile", ArtifactID: "def", Version: "${def.version}"},
					Origin:     "profile@profile-one",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.import", ArtifactID: "xyz", Version: "6.6.6", Scope: "import", Type: "pom"},
					Origin:     "profile@profile-two@management",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.dep", ArtifactID: "plugin-dep", Version: "2.3.3"},
					Origin:     "plugin@org.plugin:plugin",
				},
			},
			LocalRequirements: []DependencyWithOrigin{
				{
					Dependency: maven.Dependency{GroupID: "org.parent", ArtifactID: "parent-pom", Version: "1.1.1", Type: "pom"},
					Origin:     "parent",
				},
				{
					Dependency: maven.Dependency{GroupID: "junit", ArtifactID: "junit", Version: "${junit.version}", Scope: "test"},
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "abc", Version: "1.0.1"},
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "no-version"},
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "exclusions", Version: "1.0.0",
						Exclusions: []maven.Exclusion{
							{GroupID: "org.exclude", ArtifactID: "exclude"},
						}},
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "xyz", Version: "2.0.0"},
					Origin:     "management",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "no-version", Version: "2.0.0"},
					Origin:     "management",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.import", ArtifactID: "import", Version: "1.0.0", Scope: "import", Type: "pom"},
					Origin:     "management",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.profile", ArtifactID: "abc", Version: "1.2.3"},
					Origin:     "profile@profile-one",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.profile", ArtifactID: "def", Version: "${def.version}"},
					Origin:     "profile@profile-one",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.import", ArtifactID: "xyz", Version: "6.6.6", Scope: "import", Type: "pom"},
					Origin:     "profile@profile-two@management",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.dep", ArtifactID: "plugin-dep", Version: "2.3.3"},
					Origin:     "plugin@org.plugin:plugin",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.grandparent", ArtifactID: "grandparent-pom", Version: "1.1.1", Type: "pom"},
					Origin:     "parent@parent/pom.xml@parent",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "ddd", Version: "1.2.3"},
					Origin:     "parent@parent/pom.xml",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "aaa", Version: "${aaa.version}"},
					Origin:     "parent@parent/pom.xml@management",
				},
				{
					Dependency: maven.Dependency{GroupID: "org.upstream", ArtifactID: "parent-pom", Version: "1.2.3", Type: "pom"},
					Origin:     "parent@parent/grandparent/pom.xml@parent",
				},
			},
			RequirementsForUpdates: []resolve.RequirementVersion{
				{
					VersionKey: resolve.VersionKey{
						PackageKey: resolve.PackageKey{
							System: resolve.Maven,
							Name:   "org.parent:parent-pom",
						},
						VersionType: resolve.Requirement,
						Version:     "1.1.1",
					},
					Type: depParent,
				},
				{
					VersionKey: resolve.VersionKey{
						PackageKey: resolve.PackageKey{
							System: resolve.Maven,
							Name:   "org.import:import",
						},
						VersionType: resolve.Requirement,
						Version:     "1.0.0",
					},
					Type: depType,
				},
				{
					VersionKey: resolve.VersionKey{
						PackageKey: resolve.PackageKey{
							System: resolve.Maven,
							Name:   "org.profile:abc",
						},
						VersionType: resolve.Requirement,
						Version:     "1.2.3",
					},
				},
				{
					VersionKey: resolve.VersionKey{
						PackageKey: resolve.PackageKey{
							System: resolve.Maven,
							Name:   "org.profile:def",
						},
						VersionType: resolve.Requirement,
						Version:     "${def.version}",
					},
				},
				{
					VersionKey: resolve.VersionKey{
						PackageKey: resolve.PackageKey{
							System: resolve.Maven,
							Name:   "org.import:xyz",
						},
						VersionType: resolve.Requirement,
						Version:     "6.6.6",
					},
					Type: depType,
				},
				{
					VersionKey: resolve.VersionKey{
						PackageKey: resolve.PackageKey{
							System: resolve.Maven,
							Name:   "org.dep:plugin-dep",
						},
						VersionType: resolve.Requirement,
						Version:     "2.3.3",
					},
				},
			},
		},
	}

	checkManifest(t, "Manifest", got, want)

	// Test writing the files produces the same pom.xml files.
	dir := t.TempDir()
	outFS, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer outFS.Close()
	if err := mavenRW.Write(got, fsys, nil, outFS, "my-app/pom.xml"); err != nil {
		t.Fatalf("error writing manifest: %v", err)
	}

	gotFile, err := os.Open(filepath.Join(dir, "my-app", "pom.xml"))
	if err != nil {
		t.Fatalf("error opening pom.xml: %v", err)
	}
	defer gotFile.Close()
	compareToFile(t, gotFile, "testdata/my-app/pom.xml")

	gotFile, err = os.Open(filepath.Join(dir, "parent", "pom.xml"))
	if err != nil {
		t.Fatalf("error opening pom.xml: %v", err)
	}
	defer gotFile.Close()
	compareToFile(t, gotFile, "testdata/parent/pom.xml")

	gotFile, err = os.Open(filepath.Join(dir, "parent", "grandparent", "pom.xml"))
	if err != nil {
		t.Fatalf("error opening pom.xml: %v", err)
	}
	defer gotFile.Close()
	compareToFile(t, gotFile, "testdata/parent/grandparent/pom.xml")
}

func TestRead_MultiModuleDiscovery(t *testing.T) {
	dir := t.TempDir()

	// Create root/pom.xml
	rootPOM := `
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>root</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <modules>
    <module>module-a</module>
    <module>module-b</module>
  </modules>
</project>`
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(rootPOM), 0644); err != nil {
		t.Fatalf("failed to write root pom.xml: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(dir, "module-a"), 0755); err != nil {
		t.Fatalf("failed to create module-a dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "module-b"), 0755); err != nil {
		t.Fatalf("failed to create module-b dir: %v", err)
	}

	// Create module-b/pom.xml
	moduleBPOM := `
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>module-b</artifactId>
  <version>1.0.0</version>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>junit</groupId>
        <artifactId>junit</artifactId>
        <version>4.12</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`
	if err := os.WriteFile(filepath.Join(dir, "module-b", "pom.xml"), []byte(moduleBPOM), 0644); err != nil {
		t.Fatalf("failed to write module-b pom.xml: %v", err)
	}

	// Create module-a/pom.xml
	moduleAPOM := `
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>module-a</artifactId>
  <version>1.0.0</version>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.example</groupId>
        <artifactId>module-b</artifactId>
        <version>1.0.0</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
    </dependency>
  </dependencies>
</project>`
	if err := os.WriteFile(filepath.Join(dir, "module-a", "pom.xml"), []byte(moduleAPOM), 0644); err != nil {
		t.Fatalf("failed to write module-a pom.xml: %v", err)
	}

	client, _ := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), "")

	// Test WITH projectRoot
	mavenRW, err := GetReadWriter(client, dir)
	if err != nil {
		t.Fatalf("error creating ReadWriter: %v", err)
	}

	fsys := fakefs.DirFS(t, dir)
	got, err := mavenRW.Read("module-a/pom.xml", fsys)
	if err != nil {
		t.Fatalf("error reading manifest: %v", err)
	}

	// Verify that junit has version 4.12 (imported from module-b)
	found := false
	for _, req := range got.Requirements() {
		if req.Name == "junit:junit" {
			if req.Version == "4.12" {
				found = true
				break
			}
		}
	}
	if !found {
		t.Errorf("expected to find junit:junit with version 4.12, got requirements: %v", got.Requirements())
	}
}

func TestReadFindsLocalParentFromGitRoot(t *testing.T) {
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0755); err != nil {
		t.Fatal(err)
	}
	moduleDir := filepath.Join(repo, "module")
	if err := os.Mkdir(moduleDir, 0755); err != nil {
		t.Fatal(err)
	}
	parentPOM := `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>parent</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
</project>`
	if err := os.WriteFile(filepath.Join(repo, "pom.xml"), []byte(parentPOM), 0644); err != nil {
		t.Fatal(err)
	}
	childPOM := `<project>
  <modelVersion>4.0.0</modelVersion>
  <parent>
    <groupId>com.example</groupId>
    <artifactId>parent</artifactId>
    <version>1.0.0</version>
    <relativePath>../pom.xml</relativePath>
  </parent>
  <artifactId>child</artifactId>
</project>`
	childPath := filepath.Join(moduleDir, "pom.xml")
	if err := os.WriteFile(childPath, []byte(childPOM), 0644); err != nil {
		t.Fatal(err)
	}

	client, err := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	rw, err := GetReadWriter(client, "")
	if err != nil {
		t.Fatal(err)
	}
	m, err := parser.ParseManifest(childPath, rw, "")
	if err != nil {
		t.Fatalf("ParseManifest() failed to read local parent from Git root: %v", err)
	}
	specific := m.EcosystemSpecific().(ManifestSpecific)
	if !slices.Contains(specific.ParentPaths, "pom.xml") {
		t.Fatalf("parent paths = %v, want repository-root pom.xml", specific.ParentPaths)
	}
	if err := parser.WriteManifestPatches(childPath, m, nil, rw, ""); err != nil {
		t.Fatalf("WriteManifestPatches() failed to update manifests under the Git root: %v", err)
	}
}

func TestReadUnversionedDependency(t *testing.T) {
	srv := clienttest.NewMockHTTPServer(t)
	srv.SetResponse(t, "org/example/bom/1.0.0/bom-1.0.0.pom", []byte(`<project>
  <groupId>org.example</groupId>
  <artifactId>bom</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.example</groupId>
        <artifactId>managed</artifactId>
        <version>${undefined.version}</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`))
	dir := t.TempDir()
	pom := `<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.example</groupId>
        <artifactId>bom</artifactId>
        <version>1.0.0</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
      <dependency>
        <groupId>org.example</groupId>
        <artifactId>missing-bom</artifactId>
        <version>1.0.0</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>managed</artifactId>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>unmanaged</artifactId>
    </dependency>
  </dependencies>
</project>`
	path := filepath.Join(dir, "pom.xml")
	if err := os.WriteFile(path, []byte(pom), 0644); err != nil {
		t.Fatal(err)
	}
	client, err := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	rw, err := GetReadWriter(client, "")
	if err != nil {
		t.Fatal(err)
	}

	_, err = parser.ParseManifest(path, rw, "")
	if err == nil {
		t.Fatal("ParseManifest() succeeded, want an error for unversioned dependencies and failed BOM import")
	}
	for _, want := range []string{
		"'dependencies.dependency.version' for org.example:managed:jar is missing",
		"'dependencies.dependency.version' for org.example:unmanaged:jar is missing",
		"failed to import BOM org.example:missing-bom:1.0.0",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("ParseManifest() error = %q, want it to contain %q", err, want)
		}
	}
}

func TestWriteDoesNotEscapeProjectRoot(t *testing.T) {
	parent := t.TempDir()
	project := filepath.Join(parent, "project")
	if err := os.Mkdir(project, 0755); err != nil {
		t.Fatal(err)
	}
	pom := `<project><modelVersion>4.0.0</modelVersion><groupId>g</groupId><artifactId>a</artifactId><version>1</version></project>`
	if err := os.WriteFile(filepath.Join(project, "pom.xml"), []byte(pom), 0644); err != nil {
		t.Fatal(err)
	}
	client, err := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), "")
	if err != nil {
		t.Fatal(err)
	}
	rw, err := GetReadWriter(client, project)
	if err != nil {
		t.Fatal(err)
	}
	fsys := fakefs.DirFS(t, project)
	m, err := rw.Read("pom.xml", fsys)
	if err != nil {
		t.Fatal(err)
	}
	specific := m.EcosystemSpecific().(ManifestSpecific)
	specific.ParentPaths = append(specific.ParentPaths, "../outside.xml")
	m.(*mavenManifest).specific = specific
	outFS, err := os.OpenRoot(project)
	if err != nil {
		t.Fatal(err)
	}
	defer outFS.Close()

	if err := rw.Write(m, fsys, nil, outFS, "pom.xml"); err == nil {
		t.Fatal("Write() accepted an escaping parent path")
	}
	if _, err := os.Stat(filepath.Join(parent, "outside.xml")); !os.IsNotExist(err) {
		t.Fatalf("outside file exists after confined Maven write: %v", err)
	}
}

func TestMavenWrite(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get current directory: %v", err)
	}
	in, err := os.ReadFile(filepath.Join(dir, "testdata", "my-app", "pom.xml"))
	if err != nil {
		t.Fatalf("fail to open file: %v", err)
	}

	patches := Patches{
		DependencyPatches: DependencyPatches{
			"": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.example",
						ArtifactID: "abc",
						Type:       "jar",
					},
					NewRequire: "1.0.2",
				}: true,
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.example",
						ArtifactID: "no-version",
						Type:       "jar",
					},
					NewRequire: "2.0.1",
				}: true,
			},
			"management": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.example",
						ArtifactID: "xyz",
						Type:       "jar",
					},
					NewRequire: "2.0.1",
				}: true,
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.example",
						ArtifactID: "extra-one",
						Type:       "jar",
					},
					NewRequire: "6.6.6",
				}: false,
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.example",
						ArtifactID: "extra-two",
						Type:       "jar",
					},
					NewRequire: "9.9.9",
				}: false,
			},
			"profile@profile-one": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.profile",
						ArtifactID: "abc",
						Type:       "jar",
					},
					NewRequire: "1.2.4",
				}: true,
			},
			"profile@profile-two@management": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.import",
						ArtifactID: "xyz",
						Type:       "pom",
					},
					NewRequire: "7.0.0",
				}: true,
			},
			"plugin@org.plugin:plugin": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.dep",
						ArtifactID: "plugin-dep",
						Type:       "jar",
					},
					NewRequire: "2.3.4",
				}: true,
			},
		},
		PropertyPatches: PropertyPatches{
			"": {
				"junit.version": "4.13.2",
			},
			"profile@profile-one": {
				"def.version": "2.3.5",
			},
		},
	}

	out := new(bytes.Buffer)
	if err := write(string(in), out, patches); err != nil {
		t.Fatalf("unable to update Maven pom.xml: %v", err)
	}
	compareToFile(t, out, filepath.Join(dir, "testdata", "my-app", "write_want.pom.xml"))
}

func TestMavenWriteDM(t *testing.T) {
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get current directory: %v", err)
	}
	in, err := os.ReadFile(filepath.Join(dir, "testdata", "no-dependency-management", "pom.xml"))
	if err != nil {
		t.Fatalf("fail to open file: %v", err)
	}

	patches := Patches{
		DependencyPatches: DependencyPatches{
			"": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "junit",
						ArtifactID: "junit",
						Type:       "jar",
					},
					NewRequire: "4.13.2",
				}: true,
			},
			"parent": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.parent",
						ArtifactID: "parent-pom",
						Type:       "jar",
					},
					NewRequire: "1.2.0",
				}: true,
			},
			"management": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.management",
						ArtifactID: "abc",
						Type:       "jar",
					},
					NewRequire: "1.2.3",
				}: false,
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.management",
						ArtifactID: "xyz",
						Type:       "jar",
					},
					NewRequire: "2.3.4",
				}: false,
			},
		},
	}

	out := new(bytes.Buffer)
	if err := write(string(in), out, patches); err != nil {
		t.Fatalf("unable to update Maven pom.xml: %v", err)
	}
	compareToFile(t, out, filepath.Join(dir, "testdata", "no-dependency-management", "want.pom.xml"))
}

func TestMavenWritePreservesFormatting(t *testing.T) {
	const untouched = "<!-- comment -->\r\n\t<name>a&#x9;b &gt; <![CDATA[<c>]]></name>\r\n\t<x:url  a='1'  />\r\n\t"

	in := "<?xml version='1.0'?>\r\n<project>" + untouched +
		"<properties><a.version/><x:b.version c='1'>1</x:b.version></properties>\r\n</project>\r\n"
	want := "<?xml version='1.0'?>\r\n<project>" + untouched +
		"<properties><a.version>[1,2)&amp;</a.version><x:b.version c='1'>2</x:b.version></properties>\r\n</project>\r\n"

	patches := Patches{
		PropertyPatches: PropertyPatches{
			"": {"a.version": "[1,2)&", "b.version": "2"},
		},
	}

	out := new(bytes.Buffer)
	if err := write(in, out, patches); err != nil {
		t.Fatalf("unable to update Maven pom.xml: %v", err)
	}
	if diff := cmp.Diff(want, out.String()); diff != "" {
		t.Errorf("write() mismatch (-want +got):\n%s", diff)
	}
}

func TestMavenWriteSelfClosingDependencies(t *testing.T) {
	oneDepPatch := Patches{
		DependencyPatches: DependencyPatches{
			"management": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.example",
						ArtifactID: "extra",
						Type:       "jar",
					},
					NewRequire: "1.2.3",
				}: false,
			},
		},
	}
	twoDepPatches := Patches{
		DependencyPatches: DependencyPatches{
			"management": map[Patch]bool{
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.example",
						ArtifactID: "extra-one",
						Type:       "jar",
					},
					NewRequire: "1.2.3",
				}: false,
				{
					DependencyKey: maven.DependencyKey{
						GroupID:    "org.example",
						ArtifactID: "extra-two",
						Type:       "jar",
					},
					NewRequire: "4.5.6",
				}: false,
			},
		},
	}

	tests := []struct {
		name     string
		in       string
		patches  Patches
		want     string
		wantDeps int
	}{
		{
			name: "expands indented self-closing dependencies",
			in: `<project>
  <dependencyManagement>
    <dependencies/>
  </dependencyManagement>
</project>
`,
			patches: twoDepPatches,
			want: `<project>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.example</groupId>
        <artifactId>extra-one</artifactId>
        <version>1.2.3</version>
      </dependency>
      <dependency>
        <groupId>org.example</groupId>
        <artifactId>extra-two</artifactId>
        <version>4.5.6</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>
`,
			wantDeps: 2,
		},
		{
			name: "expands namespaced self-closing dependencies with attributes",
			in: `<project xmlns:m="http://maven.apache.org/POM/4.0.0">
  <dependencyManagement>
    <m:dependencies a='1' />
  </dependencyManagement>
</project>
`,
			patches: oneDepPatch,
			want: `<project xmlns:m="http://maven.apache.org/POM/4.0.0">
  <dependencyManagement>
    <m:dependencies a='1'>
      <dependency>
        <groupId>org.example</groupId>
        <artifactId>extra</artifactId>
        <version>1.2.3</version>
      </dependency>
    </m:dependencies>
  </dependencyManagement>
</project>
`,
			wantDeps: 1,
		},
		{
			name:    "expands single-line self-closing dependencies",
			in:      `<project><dependencyManagement><dependencies/></dependencyManagement></project>`,
			patches: oneDepPatch,
			want: `<project><dependencyManagement><dependencies>
  <dependency>
    <groupId>org.example</groupId>
    <artifactId>extra</artifactId>
    <version>1.2.3</version>
  </dependency>
</dependencies></dependencyManagement></project>`,
			wantDeps: 1,
		},
		{
			name: "preserves self-closing dependencies when no patches add dependencies",
			in: `<project>
  <dependencyManagement>
    <dependencies/>
  </dependencyManagement>
</project>
`,
			patches: Patches{},
			want: `<project>
  <dependencyManagement>
    <dependencies/>
  </dependencyManagement>
</project>
`,
			wantDeps: 0,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out := new(bytes.Buffer)
			if err := write(tc.in, out, tc.patches); err != nil {
				t.Fatalf("write() error = %v", err)
			}
			if diff := cmp.Diff(tc.want, out.String()); diff != "" {
				t.Errorf("write() mismatch (-want +got):\n%s", diff)
			}
			var proj maven.Project
			if err := xml.Unmarshal(out.Bytes(), &proj); err != nil {
				t.Errorf("write() produced invalid XML: %v\n%s", err, out.String())
			}
			if got := len(proj.DependencyManagement.Dependencies); got != tc.wantDeps {
				t.Errorf("parsed dependencyManagement dependencies = %d, want %d", got, tc.wantDeps)
			}
		})
	}
}

func Test_buildPatches(t *testing.T) {
	const parentPath = "testdata/parent/pom.xml"

	depProfileTwoMgmt.AddAttr(dep.MavenArtifactType, "pom")
	depProfileTwoMgmt.AddAttr(dep.Scope, "import")

	depParent.AddAttr(dep.MavenArtifactType, "pom")

	patches := []result.Patch{
		{
			PackageUpdates: []result.PackageUpdate{
				{
					Name:      "org.dep:plugin-dep",
					VersionTo: "2.3.4",
					Type:      depPlugin,
				},
				{
					Name:      "org.example:abc",
					VersionTo: "1.0.2",
				},
				{
					Name:      "org.example:aaa",
					VersionTo: "1.2.0",
				},
				{
					Name:      "org.example:ddd",
					VersionTo: "1.3.0",
				},
				{
					Name:      "org.example:property",
					VersionTo: "1.0.1",
				},
				{
					Name:      "org.example:same-property",
					VersionTo: "1.0.1",
				},
				{
					Name:      "org.example:another-property",
					VersionTo: "1.1.0",
				},
				{
					Name:      "org.example:property-no-update",
					VersionTo: "2.0.0",
				},
				{
					Name:      "org.example:xyz",
					VersionTo: "2.0.1",
					Type:      depMgmt,
				},
				{
					Name:      "org.import:xyz",
					VersionTo: "6.7.0",
					Type:      depProfileTwoMgmt,
				},
				{
					Name:      "org.profile:abc",
					VersionTo: "1.2.4",
					Type:      depProfileOne,
				},
				{
					Name:      "org.profile:def",
					VersionTo: "2.3.5",
					Type:      depProfileOne,
				},
				{
					Name:      "org.parent:parent-pom",
					VersionTo: "1.2.0",
					Type:      depParent,
				},
				{
					Name:        "org.example:suggest",
					VersionFrom: "1.0.0",
					VersionTo:   "2.0.0",
					Type:        depMgmt,
				},
				{
					Name:      "org.example:override",
					VersionTo: "2.0.0",
					Type:      depMgmt,
				},
				{
					Name:      "org.example:no-version",
					VersionTo: "2.0.1",
					Type:      depMgmt,
				},
			},
		},
	}
	specific := ManifestSpecific{
		Parent: maven.Parent{
			ProjectKey: maven.ProjectKey{
				GroupID:    "org.parent",
				ArtifactID: "parent-pom",
				Version:    "1.1.1",
			},
			RelativePath: "../parent/pom.xml",
		},
		Properties: []PropertyWithOrigin{
			{Property: maven.Property{Name: "property.version", Value: "1.0.0"}},
			{Property: maven.Property{Name: "no.update.minor", Value: "9"}},
			{Property: maven.Property{Name: "def.version", Value: "2.3.4"}, Origin: "profile@profile-one"},
			{Property: maven.Property{Name: "aaa.version", Value: "1.1.1"}, Origin: "parent@" + parentPath},
		},
		LocalRequirements: []DependencyWithOrigin{
			{
				Dependency: maven.Dependency{GroupID: "org.parent", ArtifactID: "parent-pom", Version: "1.2.0", Type: "pom"},
				Origin:     "parent",
			},
			{
				Dependency: maven.Dependency{GroupID: "junit", ArtifactID: "junit", Version: "${junit.version}", Scope: "test"},
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "abc", Version: "1.0.1"},
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "no-updates", Version: "9.9.9"},
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "no-version"},
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "property", Version: "${property.version}"},
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "property-no-update", Version: "1.${no.update.minor}"},
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "same-property", Version: "${property.version}"},
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "another-property", Version: "${property.version}"},
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "no-version", Version: "2.0.0"},
				Origin:     "management",
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "xyz", Version: "2.0.0"},
				Origin:     "management",
			},
			{
				Dependency: maven.Dependency{GroupID: "org.profile", ArtifactID: "abc", Version: "1.2.3"},
				Origin:     "profile@profile-one",
			},
			{
				Dependency: maven.Dependency{GroupID: "org.profile", ArtifactID: "def", Version: "${def.version}"},
				Origin:     "profile@profile-one",
			},
			{
				Dependency: maven.Dependency{GroupID: "org.import", ArtifactID: "xyz", Version: "6.6.6", Scope: "import", Type: "pom"},
				Origin:     "profile@profile-two@management",
			},
			{
				Dependency: maven.Dependency{GroupID: "org.dep", ArtifactID: "plugin-dep", Version: "2.3.3"},
				Origin:     "plugin@org.plugin:plugin",
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "ddd", Version: "1.2.3"},
				Origin:     "parent@" + parentPath,
			},
			{
				Dependency: maven.Dependency{GroupID: "org.example", ArtifactID: "aaa", Version: "${aaa.version}"},
				Origin:     "parent@" + parentPath + "@management",
			},
		},
	}
	want := map[string]Patches{
		"": {
			DependencyPatches: DependencyPatches{
				"": map[Patch]bool{
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.example",
							ArtifactID: "abc",
							Type:       "jar",
						},
						NewRequire: "1.0.2",
					}: true,
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.example",
							ArtifactID: "another-property",
							Type:       "jar",
						},
						NewRequire: "1.1.0",
					}: true,
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.example",
							ArtifactID: "property-no-update",
							Type:       "jar",
						},
						NewRequire: "2.0.0",
					}: true,
				},
				"management": map[Patch]bool{
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.example",
							ArtifactID: "xyz",
							Type:       "jar",
						},
						NewRequire: "2.0.1",
					}: true,
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.example",
							ArtifactID: "no-version",
							Type:       "jar",
						},
						NewRequire: "2.0.1",
					}: true,
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.example",
							ArtifactID: "override",
							Type:       "jar",
						},
						NewRequire: "2.0.0",
					}: false,
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.example",
							ArtifactID: "suggest",
							Type:       "jar",
						},
						NewRequire: "2.0.0",
					}: false,
				},
				"profile@profile-one": map[Patch]bool{
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.profile",
							ArtifactID: "abc",
							Type:       "jar",
						},
						NewRequire: "1.2.4",
					}: true,
				},
				"profile@profile-two@management": map[Patch]bool{
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.import",
							ArtifactID: "xyz",
							Type:       "pom",
						},
						NewRequire: "6.7.0",
					}: true,
				},
				"plugin@org.plugin:plugin": map[Patch]bool{
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.dep",
							ArtifactID: "plugin-dep",
							Type:       "jar",
						},
						NewRequire: "2.3.4",
					}: true,
				},
				"parent": map[Patch]bool{
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.parent",
							ArtifactID: "parent-pom",
							Type:       "pom",
						},
						NewRequire: "1.2.0",
					}: true,
				},
			},
			PropertyPatches: PropertyPatches{
				"": {
					"property.version": "1.0.1",
				},
				"profile@profile-one": {
					"def.version": "2.3.5",
				},
			},
		},
		parentPath: {
			DependencyPatches: DependencyPatches{
				"": map[Patch]bool{
					{
						DependencyKey: maven.DependencyKey{
							GroupID:    "org.example",
							ArtifactID: "ddd",
							Type:       "jar",
						},
						NewRequire: "1.3.0",
					}: true,
				},
			},
			PropertyPatches: PropertyPatches{
				"": {
					"aaa.version": "1.2.0",
				},
			},
		},
	}

	allPatches, err := buildPatches(patches, specific)
	if err != nil {
		t.Fatalf("failed to build patches: %v", err)
	}
	if diff := cmp.Diff(want, allPatches); diff != "" {
		t.Errorf("result patches mismatch (-want +got):\n%s", diff)
	}
}

func Test_generatePropertyPatches(t *testing.T) {
	tests := []struct {
		s1       string
		s2       string
		possible bool
		patches  map[string]string
	}{
		{"${version}", "1.2.3", true, map[string]string{"version": "1.2.3"}},
		{"${major}.2.3", "1.2.3", true, map[string]string{"major": "1"}},
		{"1.${minor}.3", "1.2.3", true, map[string]string{"minor": "2"}},
		{"1.2.${patch}", "1.2.3", true, map[string]string{"patch": "3"}},
		{"${major}.${minor}.${patch}", "1.2.3", true, map[string]string{"major": "1", "minor": "2", "patch": "3"}},
		{"${major}.2.3", "2.0.0", false, map[string]string{}},
		{"1.${minor}.3", "2.0.0", false, map[string]string{}},
	}
	for _, tt := range tests {
		patches, ok := generatePropertyPatches(tt.s1, tt.s2)
		if ok != tt.possible || !reflect.DeepEqual(patches, tt.patches) {
			t.Errorf("generatePropertyPatches(%s, %s): got %v %v, want %v %v", tt.s1, tt.s2, patches, ok, tt.patches, tt.possible)
		}
	}
}

func TestRead_MultiModuleDiscovery_NonStandardPOM(t *testing.T) {
	dir := t.TempDir()

	// Create root/pom-conventions.xml
	rootPOM := `
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>root</artifactId>
  <version>1.0.0</version>
  <packaging>pom</packaging>
  <modules>
    <module>module-a</module>
    <module>module-b</module>
  </modules>
</project>`
	if err := os.WriteFile(filepath.Join(dir, "pom-conventions.xml"), []byte(rootPOM), 0644); err != nil {
		t.Fatalf("failed to write root pom-conventions.xml: %v", err)
	}

	if err := os.MkdirAll(filepath.Join(dir, "module-a"), 0755); err != nil {
		t.Fatalf("failed to create module-a dir: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "module-b"), 0755); err != nil {
		t.Fatalf("failed to create module-b dir: %v", err)
	}

	// Create module-b/pom.xml
	moduleBPOM := `
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>module-b</artifactId>
  <version>1.0.0</version>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>junit</groupId>
        <artifactId>junit</artifactId>
        <version>4.12</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
</project>`
	if err := os.WriteFile(filepath.Join(dir, "module-b", "pom.xml"), []byte(moduleBPOM), 0644); err != nil {
		t.Fatalf("failed to write module-b pom.xml: %v", err)
	}

	// Create module-a/pom.xml
	moduleAPOM := `
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>module-a</artifactId>
  <version>1.0.0</version>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>com.example</groupId>
        <artifactId>module-b</artifactId>
        <version>1.0.0</version>
        <type>pom</type>
        <scope>import</scope>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>junit</groupId>
      <artifactId>junit</artifactId>
    </dependency>
  </dependencies>
</project>`
	if err := os.WriteFile(filepath.Join(dir, "module-a", "pom.xml"), []byte(moduleAPOM), 0644); err != nil {
		t.Fatalf("failed to write module-a pom.xml: %v", err)
	}

	client, _ := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), "")

	// Test WITH projectRoot (which is dir, containing pom-conventions.xml)
	mavenRW, err := GetReadWriter(client, dir)
	if err != nil {
		t.Fatalf("error creating ReadWriter: %v", err)
	}

	fsys := fakefs.DirFS(t, dir)
	got, err := mavenRW.Read("module-a/pom.xml", fsys)
	if err != nil {
		t.Fatalf("error reading manifest: %v", err)
	}

	// Verify that junit has version 4.12 (imported from module-b)
	found := false
	for _, req := range got.Requirements() {
		if req.Name == "junit:junit" {
			if req.Version == "4.12" {
				found = true
				break
			}
		}
	}
	if !found {
		t.Errorf("expected to find junit:junit with version 4.12, got requirements: %v", got.Requirements())
	}
}

func Test_isPOMFile(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"pom.xml", true},
		{"POM.XML", true},
		{"pom-conventions.xml", true},
		{"pom-conventions.XML", true},
		{"pom-.xml", true},
		{"pom-abc.xml", true},
		{"parent-pom.xml", true},
		{"common-pom.xml", true},
		{"pom-conventions-pom.xml", true},
		{"not-pom.xml", true}, // Matches *-pom.xml
		{"my-app.pom", false},
		{"not-a-pom-file.xml", false},
		{"pom.xml.bak", false},
		{"apom.xml", false},
		{"pom", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got := isPOMFile(tt.path)
			if got != tt.want {
				t.Errorf("isPOMFile(%q) = %v, want %v", tt.path, got, tt.want)
			}
		})
	}
}

func Test_buildPatches_SharedProperty(t *testing.T) {
	log4j := func(artifact, origin string) DependencyWithOrigin {
		return DependencyWithOrigin{
			Dependency: maven.Dependency{GroupID: "org.apache.logging.log4j", ArtifactID: maven.String(artifact), Version: "${log4j.version}"},
			Origin:     origin,
		}
	}
	key := func(artifact string) maven.DependencyKey {
		return maven.DependencyKey{GroupID: "org.apache.logging.log4j", ArtifactID: maven.String(artifact), Type: "jar"}
	}
	update := func(artifact, version string) result.PackageUpdate {
		return result.PackageUpdate{Name: "org.apache.logging.log4j:" + artifact, VersionTo: version}
	}
	property := []PropertyWithOrigin{{Property: maven.Property{Name: "log4j.version", Value: "2.14.1"}}}

	tests := []struct {
		name     string
		updates  []result.PackageUpdate
		specific ManifestSpecific
		want     map[string]Patches
	}{
		{
			name:    "property also used by a dependency that is not updated",
			updates: []result.PackageUpdate{update("log4j-core", "2.25.4")},
			specific: ManifestSpecific{
				Properties:        property,
				LocalRequirements: []DependencyWithOrigin{log4j("log4j-api", ""), log4j("log4j-core", "")},
			},
			want: map[string]Patches{
				"": {
					DependencyPatches: DependencyPatches{
						"": {{DependencyKey: key("log4j-core"), NewRequire: "2.25.4"}: true},
					},
					PropertyPatches: PropertyPatches{},
				},
			},
		},
		{
			name:    "property used only by updated dependencies",
			updates: []result.PackageUpdate{update("log4j-core", "2.25.4"), update("log4j-api", "2.25.4")},
			specific: ManifestSpecific{
				Properties:        property,
				LocalRequirements: []DependencyWithOrigin{log4j("log4j-api", ""), log4j("log4j-core", "")},
			},
			want: map[string]Patches{
				"": {
					DependencyPatches: DependencyPatches{},
					PropertyPatches:   PropertyPatches{"": {"log4j.version": "2.25.4"}},
				},
			},
		},
		{
			name:    "property also used by a dependency in a profile",
			updates: []result.PackageUpdate{update("log4j-core", "2.25.4")},
			specific: ManifestSpecific{
				Properties:        property,
				LocalRequirements: []DependencyWithOrigin{log4j("log4j-core", ""), log4j("log4j-api", "profile@extra")},
			},
			want: map[string]Patches{
				"": {
					DependencyPatches: DependencyPatches{
						"": {{DependencyKey: key("log4j-core"), NewRequire: "2.25.4"}: true},
					},
					PropertyPatches: PropertyPatches{},
				},
			},
		},
		{
			name:    "profile property is not used outside its profile",
			updates: []result.PackageUpdate{update("log4j-core", "2.25.4")},
			specific: ManifestSpecific{
				Properties: []PropertyWithOrigin{
					{Property: maven.Property{Name: "log4j.version", Value: "2.14.1"}},
					{Property: maven.Property{Name: "log4j.version", Value: "2.14.1"}, Origin: "profile@extra"},
				},
				LocalRequirements: []DependencyWithOrigin{log4j("log4j-api", ""), log4j("log4j-core", "profile@extra")},
			},
			want: map[string]Patches{
				"": {
					DependencyPatches: DependencyPatches{},
					PropertyPatches:   PropertyPatches{"profile@extra": {"log4j.version": "2.25.4"}},
				},
			},
		},
		{
			name:    "parent property also used by a dependency in the child",
			updates: []result.PackageUpdate{update("log4j-core", "2.25.4")},
			specific: ManifestSpecific{
				ParentPaths:       []string{"pom.xml", "parent/pom.xml"},
				Properties:        []PropertyWithOrigin{{Property: maven.Property{Name: "log4j.version", Value: "2.14.1"}, Origin: "parent@parent/pom.xml"}},
				LocalRequirements: []DependencyWithOrigin{log4j("log4j-api", ""), log4j("log4j-core", "parent@parent/pom.xml")},
			},
			want: map[string]Patches{
				"parent/pom.xml": {
					DependencyPatches: DependencyPatches{
						"": {{DependencyKey: key("log4j-core"), NewRequire: "2.25.4"}: true},
					},
					PropertyPatches: PropertyPatches{},
				},
			},
		},
		{
			name:    "child property is not used by the parent",
			updates: []result.PackageUpdate{update("log4j-core", "2.25.4")},
			specific: ManifestSpecific{
				ParentPaths:       []string{"pom.xml", "parent/pom.xml"},
				Properties:        property,
				LocalRequirements: []DependencyWithOrigin{log4j("log4j-core", ""), log4j("log4j-api", "parent@parent/pom.xml")},
			},
			want: map[string]Patches{
				"": {
					DependencyPatches: DependencyPatches{},
					PropertyPatches:   PropertyPatches{"": {"log4j.version": "2.25.4"}},
				},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := buildPatches([]result.Patch{{PackageUpdates: tt.updates}}, tt.specific)
			if err != nil {
				t.Fatalf("buildPatches() error: %v", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("buildPatches() mismatch (-want +got):\n%s", diff)
			}
		})
	}
}
