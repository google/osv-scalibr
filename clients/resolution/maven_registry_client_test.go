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

package resolution_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"deps.dev/util/resolve"
	"deps.dev/util/resolve/dep"
	mavenresolve "deps.dev/util/resolve/maven"
	"deps.dev/util/resolve/version"
	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/clients/clienttest"
	"github.com/google/osv-scalibr/clients/resolution"
)

func TestMavenRegistryClientCache(t *testing.T) {
	tempDir := t.TempDir()
	srv := clienttest.NewMockHTTPServer(t)

	parentPath := "org/example/parent/1.0.0/parent-1.0.0.pom"
	bomPath := "org/example/bom/1.0.0/bom-1.0.0.pom"
	appPath := "org/example/app/1.0.0/app-1.0.0.pom"

	srv.SetResponse(t, parentPath, []byte(`
	<project>
	  <groupId>org.example</groupId>
	  <artifactId>parent</artifactId>
	  <version>1.0.0</version>
	  <packaging>pom</packaging>
	  <dependencyManagement>
	    <dependencies>
	      <dependency>
	        <groupId>org.example</groupId>
	        <artifactId>bom</artifactId>
	        <version>1.0.0</version>
	        <type>pom</type>
	        <scope>import</scope>
	      </dependency>
	    </dependencies>
	  </dependencyManagement>
	</project>`))

	srv.SetResponse(t, bomPath, []byte(`
	<project>
	  <groupId>org.example</groupId>
	  <artifactId>bom</artifactId>
	  <version>1.0.0</version>
	  <packaging>pom</packaging>
	  <dependencyManagement>
	    <dependencies>
	      <dependency>
	        <groupId>org.dep</groupId>
	        <artifactId>managed-lib</artifactId>
	        <version>2.5.0</version>
	      </dependency>
	    </dependencies>
	  </dependencyManagement>
	</project>`))

	srv.SetResponse(t, appPath, []byte(`
	<project>
	  <parent>
	    <groupId>org.example</groupId>
	    <artifactId>parent</artifactId>
	    <version>1.0.0</version>
	  </parent>
	  <groupId>org.example</groupId>
	  <artifactId>app</artifactId>
	  <version>1.0.0</version>
	  <repositories>
	    <repository>
	      <id>custom</id>
	      <url>https://repo.example.com/maven2</url>
	    </repository>
	  </repositories>
	  <dependencies>
	    <dependency>
	      <groupId>org.dep</groupId>
	      <artifactId>managed-lib</artifactId>
	    </dependency>
	  </dependencies>
	</project>`))

	client, err := resolution.NewMavenRegistryClient(t.Context(), srv.URL, tempDir, false, true, srv.Client(), nil)
	if err != nil {
		t.Fatalf("NewMavenRegistryClient failed: %v", err)
	}

	vk := resolve.VersionKey{
		PackageKey: resolve.PackageKey{
			System: resolve.Maven,
			Name:   "org.example:app",
		},
		VersionType: resolve.Concrete,
		Version:     "1.0.0",
	}

	// 1. Cache version info
	ver1, err := client.Version(t.Context(), vk)
	if err != nil {
		t.Fatalf("first Version() failed: %v", err)
	}
	var wantAttr version.AttrSet
	wantAttr.SetAttr(version.Registries, "dep:https://repo.example.com/maven2")
	wantVer := resolve.Version{VersionKey: vk, AttrSet: wantAttr}
	if diff := cmp.Diff(wantVer, ver1); diff != "" {
		t.Fatalf("Version() diff (-want +got):\n%s", diff)
	}

	// 2. Verify Requirements() resolves parent + BOM and caches the resulting requirements.
	reqs1, err := client.Requirements(t.Context(), vk)
	if err != nil {
		t.Fatalf("first Requirements() failed: %v", err)
	}
	wantReqs := []resolve.RequirementVersion{
		{
			VersionKey: resolve.VersionKey{
				PackageKey: resolve.PackageKey{
					System: resolve.Maven,
					Name:   "org.dep:managed-lib",
				},
				VersionType: resolve.Requirement,
				Version:     "2.5.0",
			},
			Type: dep.NewType(),
		},
	}
	if diff := cmp.Diff(wantReqs, reqs1); diff != "" {
		t.Fatalf("Requirements() diff (-want +got):\n%s", diff)
	}

	// Corrupt all on-disk cached POM files to verify subsequent Version() and Requirements()
	// calls are served from the in-memory caches without touching disk or network.
	for _, p := range []string{parentPath, bomPath, appPath} {
		diskFile := filepath.Join(tempDir, "maven", p)
		if err := os.WriteFile(diskFile, []byte("corrupted xml"), 0666); err != nil {
			t.Fatalf("failed to overwrite disk cache file %s: %v", diskFile, err)
		}
	}

	ver2, err := client.Version(t.Context(), vk)
	if err != nil {
		t.Fatalf("second Version() failed: %v", err)
	}
	if diff := cmp.Diff(wantVer, ver2); diff != "" {
		t.Errorf("cached Version() diff (-want +got):\n%s", diff)
	}

	reqs2, err := client.Requirements(t.Context(), vk)
	if err != nil {
		t.Fatalf("second Requirements() failed: %v", err)
	}
	if diff := cmp.Diff(wantReqs, reqs2); diff != "" {
		t.Errorf("cached Requirements() diff (-want +got):\n%s", diff)
	}
}

func TestMavenRegistryClientInvalidDependencyPOM(t *testing.T) {
	srv := clienttest.NewMockHTTPServer(t)
	srv.SetResponse(t, "org/example/app/1.0.0/app-1.0.0.pom", []byte(`
	<project>
	  <groupId>org.example</groupId>
	  <artifactId>app</artifactId>
	  <version>1.0.0</version>
	  <dependencyManagement>
	    <dependencies>
	      <dependency>
	        <groupId>org.dep</groupId>
	        <artifactId>unversioned</artifactId>
	        <version>9.9.9</version>
	      </dependency>
	    </dependencies>
	  </dependencyManagement>
	  <dependencies>
	    <dependency>
	      <groupId>org.example</groupId>
	      <artifactId>invalid-lib</artifactId>
	      <version>1.0.0</version>
	    </dependency>
	    <dependency>
	      <groupId>org.example</groupId>
	      <artifactId>broken-bom-lib</artifactId>
	      <version>1.0.0</version>
	    </dependency>
	    <dependency>
	      <groupId>org.example</groupId>
	      <artifactId>broken-parent-lib</artifactId>
	      <version>1.0.0</version>
	    </dependency>
	    <dependency>
	      <groupId>org.example</groupId>
	      <artifactId>valid-lib</artifactId>
	      <version>1.0.0</version>
	    </dependency>
	  </dependencies>
	</project>`))
	srv.SetResponse(t, "org/example/invalid-lib/1.0.0/invalid-lib-1.0.0.pom", []byte(`
	<project>
	  <groupId>org.example</groupId>
	  <artifactId>invalid-lib</artifactId>
	  <version>1.0.0</version>
	  <dependencies>
	    <dependency>
	      <groupId>org.dep</groupId>
	      <artifactId>dropped-sibling</artifactId>
	      <version>1.2.3</version>
	    </dependency>
	    <dependency>
	      <groupId>org.dep</groupId>
	      <artifactId>unversioned</artifactId>
	    </dependency>
	  </dependencies>
	</project>`))
	srv.SetResponse(t, "org/example/broken-bom-lib/1.0.0/broken-bom-lib-1.0.0.pom", []byte(`
	<project>
	  <groupId>org.example</groupId>
	  <artifactId>broken-bom-lib</artifactId>
	  <version>1.0.0</version>
	  <dependencyManagement>
	    <dependencies>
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
	      <groupId>org.dep</groupId>
	      <artifactId>from-missing-bom</artifactId>
	    </dependency>
	  </dependencies>
	</project>`))
	srv.SetResponse(t, "org/example/broken-parent-lib/1.0.0/broken-parent-lib-1.0.0.pom", []byte(`
	<project>
	  <parent>
	    <groupId>org.example</groupId>
	    <artifactId>missing-parent</artifactId>
	    <version>1.0.0</version>
	  </parent>
	  <groupId>org.example</groupId>
	  <artifactId>broken-parent-lib</artifactId>
	  <version>1.0.0</version>
	  <dependencies>
	    <dependency>
	      <groupId>org.dep</groupId>
	      <artifactId>dropped-from-broken-parent</artifactId>
	      <version>1.0.0</version>
	    </dependency>
	  </dependencies>
	</project>`))
	srv.SetResponse(t, "org/example/valid-lib/1.0.0/valid-lib-1.0.0.pom", []byte(`
	<project>
	  <groupId>org.example</groupId>
	  <artifactId>valid-lib</artifactId>
	  <version>1.0.0</version>
	  <dependencies>
	    <dependency>
	      <groupId>org.dep</groupId>
	      <artifactId>transitive</artifactId>
	      <version>2.0.0</version>
	    </dependency>
	  </dependencies>
	</project>`))
	srv.SetResponse(t, "org/dep/transitive/2.0.0/transitive-2.0.0.pom", []byte(`
	<project>
	  <groupId>org.dep</groupId>
	  <artifactId>transitive</artifactId>
	  <version>2.0.0</version>
	</project>`))

	client, err := resolution.NewMavenRegistryClient(t.Context(), srv.URL, "", false, false, srv.Client(), nil)
	if err != nil {
		t.Fatalf("NewMavenRegistryClient failed: %v", err)
	}
	root := resolve.VersionKey{
		PackageKey:  resolve.PackageKey{System: resolve.Maven, Name: "org.example:app"},
		VersionType: resolve.Concrete,
		Version:     "1.0.0",
	}

	graph, err := mavenresolve.NewResolver(client).Resolve(t.Context(), root)
	if err != nil {
		t.Fatalf("Resolve() failed: %v", err)
	}
	if graph.Error != "" {
		t.Fatalf("Resolve() graph error: %s", graph.Error)
	}
	var got []string
	for _, n := range graph.Nodes {
		got = append(got, n.Version.Name+"@"+n.Version.Version)
	}
	// Invalid dependency POMs remain in the graph, but all of their transitive
	// dependencies are dropped, matching Maven's behavior.
	want := []string{
		"org.example:app@1.0.0",
		"org.example:invalid-lib@1.0.0",
		"org.example:broken-bom-lib@1.0.0",
		"org.example:broken-parent-lib@1.0.0",
		"org.example:valid-lib@1.0.0",
		"org.dep:transitive@2.0.0",
	}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Resolve() nodes diff (-want +got):\n%s", diff)
	}
}

func TestMavenRegistryClientContextCanceled(t *testing.T) {
	srv := clienttest.NewMockHTTPServer(t)
	srv.SetResponse(t, "org/example/parent/1.0.0/parent-1.0.0.pom", []byte(`
	<project>
	  <groupId>org.example</groupId><artifactId>parent</artifactId><version>1.0.0</version><packaging>pom</packaging>
	  <dependencyManagement><dependencies>
	    <dependency><groupId>org.example</groupId><artifactId>bom</artifactId><version>1.0.0</version><type>pom</type><scope>import</scope></dependency>
	  </dependencies></dependencyManagement>
	</project>`))
	srv.SetResponse(t, "org/example/bom/1.0.0/bom-1.0.0.pom", []byte(`
	<project>
	  <groupId>org.example</groupId><artifactId>bom</artifactId><version>1.0.0</version><packaging>pom</packaging>
	  <dependencyManagement><dependencies>
	    <dependency><groupId>org.dep</groupId><artifactId>managed-lib</artifactId><version>2.5.0</version></dependency>
	  </dependencies></dependencyManagement>
	</project>`))
	srv.SetResponse(t, "org/example/app/1.0.0/app-1.0.0.pom", []byte(`
	<project>
	  <parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>1.0.0</version></parent>
	  <groupId>org.example</groupId><artifactId>app</artifactId><version>1.0.0</version>
	  <dependencies><dependency><groupId>org.dep</groupId><artifactId>managed-lib</artifactId></dependency></dependencies>
	</project>`))

	client, err := resolution.NewMavenRegistryClient(t.Context(), srv.URL, "", false, true, srv.Client(), nil)
	if err != nil {
		t.Fatalf("NewMavenRegistryClient() unexpected error: %v", err)
	}
	appVK := resolve.VersionKey{
		PackageKey:  resolve.PackageKey{System: resolve.Maven, Name: "org.example:app"},
		VersionType: resolve.Concrete,
		Version:     "1.0.0",
	}
	parentVK := resolve.VersionKey{
		PackageKey:  resolve.PackageKey{System: resolve.Maven, Name: "org.example:parent"},
		VersionType: resolve.Concrete,
		Version:     "1.0.0",
	}

	// Cache app.pom so Requirements() reaches MergeParents before hitting the network.
	if _, err := client.Version(t.Context(), appVK); err != nil {
		t.Fatalf("Version(app) unexpected error: %v", err)
	}
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.Requirements(canceledCtx, appVK); !errors.Is(err, context.Canceled) {
		t.Fatalf("Requirements() during MergeParents error = %v, want %v", err, context.Canceled)
	}

	// Cache parent.pom so Requirements() reaches FinalizeDependencies before hitting the network.
	if _, err := client.Version(t.Context(), parentVK); err != nil {
		t.Fatalf("Version(parent) unexpected error: %v", err)
	}
	if _, err := client.Requirements(canceledCtx, appVK); !errors.Is(err, context.Canceled) {
		t.Fatalf("Requirements() during FinalizeDependencies error = %v, want %v", err, context.Canceled)
	}

	// Verify neither canceled call cached empty requirements for appVK.
	got, err := client.Requirements(t.Context(), appVK)
	if err != nil {
		t.Fatalf("Requirements() retry unexpected error: %v", err)
	}
	want := []resolve.RequirementVersion{{
		VersionKey: resolve.VersionKey{
			PackageKey:  resolve.PackageKey{System: resolve.Maven, Name: "org.dep:managed-lib"},
			VersionType: resolve.Requirement,
			Version:     "2.5.0",
		},
		Type: dep.NewType(),
	}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Requirements() retry diff (-want +got):\n%s", diff)
	}
}

func mockMetadataXML(versions ...string) []byte {
	var b strings.Builder
	b.WriteString("<metadata><versioning><versions>")
	for _, v := range versions {
		b.WriteString("<version>" + v + "</version>")
	}
	b.WriteString("</versions></versioning></metadata>")
	return []byte(b.String())
}

func mockParentPOM(artifact, ver, extra string) []byte {
	return []byte("<project><groupId>org.example</groupId><artifactId>" + artifact + "</artifactId><version>" + ver + "</version><packaging>pom</packaging>" + extra + "</project>")
}

func TestMavenRegistryClientParentVersionRange(t *testing.T) {
	meta := mockMetadataXML("1.10", "1.9", "1.0", "1.5", "1.5.5", "1.8", "2.0-SNAPSHOT", "2.0")
	tests := []struct {
		name, parentRange, wantVersion string
	}{
		{"half_open_skips_snapshot", "[1.0,2.0)", "1.10"},
		{"closed_includes_upper", "[1.0,2.0]", "2.0"},
		{"open_excludes_bounds", "(1.0,1.10)", "1.9"},
		{"open_lower_closed_upper", "(1.10,2.0]", "2.0"},
		{"unbounded_lower", "(,2.0)", "1.10"},
		{"single_hard_version", "[1.9]", "1.9"},
		{"union_second_interval", "[1.0,1.5],[1.6,1.9)", "1.8"},
		{"union_first_interval", "[1.0,1.5],[1.5.6,1.7]", "1.5"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := clienttest.NewMockHTTPServer(t)
			srv.SetResponse(t, "org/example/app/1/app-1.pom", []byte(
				`<project><parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>`+tc.parentRange+`</version></parent>`+
					`<artifactId>app</artifactId><version>1</version><dependencies>`+
					`<dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>${project.parent.version}</version></dependency>`+
					`<dependency><groupId>org.example</groupId><artifactId>prop-lib</artifactId><version>${from.parent}</version></dependency>`+
					`</dependencies></project>`))
			srv.SetResponse(t, "org/example/parent/maven-metadata.xml", meta)
			srv.SetResponse(t, "org/example/parent/"+tc.wantVersion+"/parent-"+tc.wantVersion+".pom",
				mockParentPOM("parent", tc.wantVersion, "<properties><from.parent>parent-"+tc.wantVersion+"</from.parent></properties>"))

			client, err := resolution.NewMavenRegistryClient(t.Context(), srv.URL, t.TempDir(), false, true, srv.Client(), nil)
			if err != nil {
				t.Fatalf("NewMavenRegistryClient() unexpected error: %v", err)
			}
			vk := resolve.VersionKey{PackageKey: resolve.PackageKey{System: resolve.Maven, Name: "org.example:app"}, VersionType: resolve.Concrete, Version: "1"}
			want := []resolve.RequirementVersion{
				{VersionKey: resolve.VersionKey{PackageKey: resolve.PackageKey{System: resolve.Maven, Name: "org.example:lib"}, VersionType: resolve.Requirement, Version: tc.wantVersion}, Type: dep.NewType()},
				{VersionKey: resolve.VersionKey{PackageKey: resolve.PackageKey{System: resolve.Maven, Name: "org.example:prop-lib"}, VersionType: resolve.Requirement, Version: "parent-" + tc.wantVersion}, Type: dep.NewType()},
			}
			for _, pass := range []string{"uncached", "cached"} {
				got, err := client.Requirements(t.Context(), vk)
				if err != nil {
					t.Fatalf("Requirements(%s) unexpected error: %v", pass, err)
				}
				if diff := cmp.Diff(want, got); diff != "" {
					t.Errorf("Requirements(%s) diff (-want +got):\n%s", pass, diff)
				}
			}
		})
	}
}

func TestMavenRegistryClientParentVersionRangeHierarchyAndResolve(t *testing.T) {
	srv := clienttest.NewMockHTTPServer(t)
	srv.SetResponse(t, "org/example/root/1.0.0/root-1.0.0.pom", []byte(
		`<project><groupId>org.example</groupId><artifactId>root</artifactId><version>1.0.0</version>`+
			`<dependencies><dependency><groupId>org.example</groupId><artifactId>app</artifactId><version>1</version></dependency></dependencies></project>`))
	srv.SetResponse(t, "org/example/app/1/app-1.pom", []byte(
		`<project><parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>[1.0,2.0)</version></parent>`+
			`<artifactId>app</artifactId><version>1</version><dependencies>`+
			`<dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>${project.parent.version}</version></dependency>`+
			`<dependency><groupId>org.example</groupId><artifactId>managed-from-gp</artifactId></dependency>`+
			`</dependencies></project>`))
	srv.SetResponse(t, "org/example/parent/maven-metadata.xml", mockMetadataXML("1.10", "1.9", "2.0"))
	srv.SetResponse(t, "org/example/parent/1.10/parent-1.10.pom", mockParentPOM("parent", "1.10",
		`<parent><groupId>org.example</groupId><artifactId>grandparent</artifactId><version>[2.0,3.0)</version></parent>`+
			`<dependencies><dependency><groupId>org.example</groupId><artifactId>from-parent</artifactId><version>${gp.prop}</version></dependency></dependencies>`))
	srv.SetResponse(t, "org/example/grandparent/maven-metadata.xml", mockMetadataXML("2.1", "2.5", "3.0"))
	srv.SetResponse(t, "org/example/grandparent/2.5/grandparent-2.5.pom", mockParentPOM("grandparent", "2.5",
		`<properties><gp.prop>4.2.0</gp.prop></properties>`+
			`<dependencyManagement><dependencies><dependency><groupId>org.example</groupId><artifactId>managed-from-gp</artifactId><version>5.0.0</version></dependency></dependencies></dependencyManagement>`))
	for _, leaf := range [][2]string{{"lib", "1.10"}, {"managed-from-gp", "5.0.0"}, {"from-parent", "4.2.0"}} {
		srv.SetResponse(t, "org/example/"+leaf[0]+"/"+leaf[1]+"/"+leaf[0]+"-"+leaf[1]+".pom",
			[]byte(`<project><groupId>org.example</groupId><artifactId>`+leaf[0]+`</artifactId><version>`+leaf[1]+`</version></project>`))
	}

	client, err := resolution.NewMavenRegistryClient(t.Context(), srv.URL, "", false, true, srv.Client(), nil)
	if err != nil {
		t.Fatalf("NewMavenRegistryClient() unexpected error: %v", err)
	}
	root := resolve.VersionKey{PackageKey: resolve.PackageKey{System: resolve.Maven, Name: "org.example:root"}, VersionType: resolve.Concrete, Version: "1.0.0"}
	graph, err := mavenresolve.NewResolver(client).Resolve(t.Context(), root)
	if err != nil || graph.Error != "" {
		t.Fatalf("Resolve() failed: err=%v graph.Error=%q", err, graph.Error)
	}
	var got []string
	for _, n := range graph.Nodes {
		got = append(got, n.Version.Name+"@"+n.Version.Version)
	}
	want := []string{"org.example:root@1.0.0", "org.example:app@1", "org.example:lib@1.10", "org.example:managed-from-gp@5.0.0", "org.example:from-parent@4.2.0"}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Resolve() nodes diff (-want +got):\n%s", diff)
	}
}

func TestMavenRegistryClientParentVersionRangeInvalid(t *testing.T) {
	meta := mockMetadataXML("1.0", "1.5", "2.0")
	tests := []struct {
		name, parentRange string
		withMeta          bool
	}{
		{"unbounded_upper", "[1.0,)", true},
		{"unbounded_open", "(1.0,)", true},
		{"completely_unbounded", "(,)", true},
		{"union_unbounded_upper", "(,1.0],[1.5,)", true},
		{"range_mixed_soft", "[1.0,2.0),3.0", true},
		{"missing_closing_bracket", "[1.0,2.0", true},
		{"open_single_version", "(1.0)", true},
		{"inverted_bounds", "[2.0,1.0]", true},
		{"no_matching_version", "[3.0,4.0)", true},
		{"missing_metadata", "[1.0,2.0)", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := clienttest.NewMockHTTPServer(t)
			srv.SetResponse(t, "org/example/app/1/app-1.pom", []byte(
				`<project><parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>`+tc.parentRange+`</version></parent>`+
					`<groupId>org.example</groupId><artifactId>app</artifactId><version>1</version>`+
					`<dependencies><dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>1.0</version></dependency></dependencies></project>`))
			if tc.withMeta {
				srv.SetResponse(t, "org/example/parent/maven-metadata.xml", meta)
			}
			srv.SetResponse(t, "org/example/parent/1.5/parent-1.5.pom", mockParentPOM("parent", "1.5", ""))
			srv.SetResponse(t, "org/example/parent/2.0/parent-2.0.pom", mockParentPOM("parent", "2.0", ""))

			client, err := resolution.NewMavenRegistryClient(t.Context(), srv.URL, "", false, false, srv.Client(), nil)
			if err != nil {
				t.Fatalf("NewMavenRegistryClient() unexpected error: %v", err)
			}
			got, err := client.Requirements(t.Context(), resolve.VersionKey{
				PackageKey: resolve.PackageKey{System: resolve.Maven, Name: "org.example:app"}, VersionType: resolve.Concrete, Version: "1",
			})
			if err != nil {
				t.Fatalf("Requirements() unexpected error: %v", err)
			}
			if len(got) != 0 {
				t.Errorf("Requirements() = %v, want empty for invalid parent range %q", got, tc.parentRange)
			}
		})
	}
}

func TestMavenRegistryClientParentVersionRangeContextCanceled(t *testing.T) {
	srv := clienttest.NewMockHTTPServer(t)
	srv.SetResponse(t, "org/example/app/1/app-1.pom", []byte(
		`<project><parent><groupId>org.example</groupId><artifactId>parent</artifactId><version>[1.0,2.0)</version></parent>`+
			`<artifactId>app</artifactId><version>1</version><dependencies><dependency><groupId>org.example</groupId><artifactId>lib</artifactId><version>${project.parent.version}</version></dependency></dependencies></project>`))
	srv.SetResponse(t, "org/example/parent/maven-metadata.xml", mockMetadataXML("1.10", "2.0"))
	srv.SetResponse(t, "org/example/parent/1.10/parent-1.10.pom", mockParentPOM("parent", "1.10", ""))

	client, err := resolution.NewMavenRegistryClient(t.Context(), srv.URL, "", false, true, srv.Client(), nil)
	if err != nil {
		t.Fatalf("NewMavenRegistryClient() unexpected error: %v", err)
	}
	appVK := resolve.VersionKey{PackageKey: resolve.PackageKey{System: resolve.Maven, Name: "org.example:app"}, VersionType: resolve.Concrete, Version: "1"}
	if _, err := client.Version(t.Context(), appVK); err != nil {
		t.Fatalf("Version(app) unexpected error: %v", err)
	}
	canceledCtx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := client.Requirements(canceledCtx, appVK); !errors.Is(err, context.Canceled) {
		t.Fatalf("Requirements() error = %v, want %v", err, context.Canceled)
	}
	got, err := client.Requirements(t.Context(), appVK)
	if err != nil {
		t.Fatalf("Requirements() retry unexpected error: %v", err)
	}
	want := []resolve.RequirementVersion{{
		VersionKey: resolve.VersionKey{PackageKey: resolve.PackageKey{System: resolve.Maven, Name: "org.example:lib"}, VersionType: resolve.Requirement, Version: "1.10"},
		Type:       dep.NewType(),
	}}
	if diff := cmp.Diff(want, got); diff != "" {
		t.Errorf("Requirements() retry diff (-want +got):\n%s", diff)
	}
}
