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

package osvlocal

import (
	"archive/zip"
	"bytes"
	"errors"
	"io"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvlocal/internal/fakeserver"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin/config"
	"github.com/google/osv-scalibr/purl"
	"github.com/ossf/osv-schema/bindings/go/osvconstants"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/testing/protocmp"
)

// createTestDir makes a temporary directory for use in testing that involves
// writing and reading files from disk, which is automatically cleaned up
// when testing finishes
func createTestDir(t *testing.T) string {
	t.Helper()

	//nolint:usetesting // we need to customize the directory name to replace in snapshots
	p, err := os.MkdirTemp("", "osv-scalibr-test-*")
	if err != nil {
		t.Fatalf("could not create test directory: %v", err)
	}

	// ensure the test directory is removed when we're done testing
	t.Cleanup(func() {
		_ = os.RemoveAll(p)
	})

	return p
}

func expectDBToHaveOSVs(
	t *testing.T,
	db *zipDB,
	expect []*osvpb.Vulnerability,
) {
	t.Helper()

	vulns := db.Vulnerabilities

	slices.SortFunc(vulns, func(a, b *osvpb.Vulnerability) int { return strings.Compare(a.GetId(), b.GetId()) })
	slices.SortFunc(expect, func(a, b *osvpb.Vulnerability) int { return strings.Compare(a.GetId(), b.GetId()) })

	if diff := cmp.Diff(expect, vulns, protocmp.Transform()); diff != "" {
		t.Errorf("db is missing some vulnerabilities (-want +got):\n%s", diff)
	}
}

func cacheWrite(t *testing.T, storedAt string, cache []byte) {
	t.Helper()

	err := os.MkdirAll(path.Dir(storedAt), 0750)

	if err == nil {
		//nolint:gosec // being world readable is fine
		err = os.WriteFile(storedAt, cache, 0644)
	}

	if err != nil {
		t.Errorf("unexpected error with cache: %v", err)
	}
}

func cacheWriteBad(t *testing.T, storedAt string, contents string) {
	t.Helper()

	err := os.MkdirAll(path.Dir(storedAt), 0750)

	if err == nil {
		//nolint:gosec // being world readable is fine
		err = os.WriteFile(storedAt, []byte(contents), 0644)
	}

	if err != nil {
		t.Errorf("unexpected error with cache: %v", err)
	}
}

//nolint:unparam // name might get changed at some point
func determineStoredAtPath(dbBasePath, name string) string {
	return path.Join(dbBasePath, name, "all.zip")
}

func TestNewZippedDB_Offline_WithoutCache(t *testing.T) {
	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(_ http.ResponseWriter, _ *http.Request) {
		t.Errorf("a server request was made when running offline")
	})

	_, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, true, nil, http.DefaultClient)

	if !errors.Is(err, errOfflineDatabaseNotFound) {
		t.Errorf("expected \"%v\" error but got \"%v\"", errOfflineDatabaseNotFound, err)
	}
}

func TestNewZippedDB_Offline_WithCache(t *testing.T) {
	osvs := []*osvpb.Vulnerability{
		{Id: "GHSA-1"},
		{Id: "GHSA-2"},
		{Id: "GHSA-3"},
		{Id: "GHSA-4"},
		{Id: "GHSA-5"},
	}

	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(_ http.ResponseWriter, _ *http.Request) {
		t.Errorf("a server request was made when running offline")
	})

	cacheWrite(t, determineStoredAtPath(testDir, "my-db"), fakeserver.ZipOSVs(t, map[string]*osvpb.Vulnerability{
		"GHSA-1.json": {Id: "GHSA-1"},
		"GHSA-2.json": {Id: "GHSA-2"},
		"GHSA-3.json": {Id: "GHSA-3"},
		"GHSA-4.json": {Id: "GHSA-4"},
		"GHSA-5.json": {Id: "GHSA-5"},
	}))

	db, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, true, nil, http.DefaultClient)

	if err != nil {
		t.Fatalf("unexpected error \"%v\"", err)
	}

	expectDBToHaveOSVs(t, db, osvs)
}

func TestNewZippedDB_BadZip(t *testing.T) {
	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("this is not a zip"))
	})

	_, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)

	if err == nil {
		t.Errorf("expected an error but did not get one")
	}

	if _, err := os.Stat(determineStoredAtPath(testDir, "my-db")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected bad zip to not be cached, but got %v", err)
	}
}

func TestNewZippedDB_Online_WithCacheAndBadZip(t *testing.T) {
	testDir := createTestDir(t)

	cache := fakeserver.ZipOSVs(t, map[string]*osvpb.Vulnerability{
		"GHSA-1.json": {Id: "GHSA-1"},
		"GHSA-2.json": {Id: "GHSA-2"},
		"GHSA-3.json": {Id: "GHSA-3"},
	})

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		bad := []byte("this is not a zip")

		w.Header().Add("X-Goog-Hash", "crc32c="+fakeserver.ComputeCRC32CHash(t, bad))

		_, _ = w.Write(bad)
	})

	cacheWrite(t, determineStoredAtPath(testDir, "my-db"), cache)

	_, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)

	if err == nil {
		t.Errorf("expected an error but did not get one")
	}

	// the existing cache should not have been replaced by the bad zip
	got, err := os.ReadFile(determineStoredAtPath(testDir, "my-db"))

	if err != nil {
		t.Fatalf("could not read cache: %v", err)
	}

	if !bytes.Equal(got, cache) {
		t.Errorf("expected cache to be unchanged, but it was overwritten")
	}
}

func TestNewZippedDB_UnsupportedProtocol(t *testing.T) {
	testDir := createTestDir(t)

	_, err := newZippedDB(t.Context(), testDir, "my-db", "file://hello-world", false, nil, http.DefaultClient)

	if err == nil {
		t.Errorf("expected an error but did not get one")
	}
}

func TestNewZippedDB_Online_WithoutCache(t *testing.T) {
	osvs := []*osvpb.Vulnerability{
		{Id: "GHSA-1"},
		{Id: "GHSA-2"},
		{Id: "GHSA-3"},
		{Id: "GHSA-4"},
		{Id: "GHSA-5"},
	}

	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
			"GHSA-1.json": {Id: "GHSA-1"},
			"GHSA-2.json": {Id: "GHSA-2"},
			"GHSA-3.json": {Id: "GHSA-3"},
			"GHSA-4.json": {Id: "GHSA-4"},
			"GHSA-5.json": {Id: "GHSA-5"},
		})
	})

	db, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)

	if err != nil {
		t.Fatalf("unexpected error \"%v\"", err)
	}

	expectDBToHaveOSVs(t, db, osvs)
}

func TestNewZippedDB_Online_WithoutCacheAndNoHashHeader(t *testing.T) {
	osvs := []*osvpb.Vulnerability{
		{Id: "GHSA-1"},
		{Id: "GHSA-2"},
		{Id: "GHSA-3"},
		{Id: "GHSA-4"},
		{Id: "GHSA-5"},
	}

	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(fakeserver.ZipOSVs(t, map[string]*osvpb.Vulnerability{
			"GHSA-1.json": {Id: "GHSA-1"},
			"GHSA-2.json": {Id: "GHSA-2"},
			"GHSA-3.json": {Id: "GHSA-3"},
			"GHSA-4.json": {Id: "GHSA-4"},
			"GHSA-5.json": {Id: "GHSA-5"},
		}))
	})

	db, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)

	if err != nil {
		t.Fatalf("unexpected error \"%v\"", err)
	}

	expectDBToHaveOSVs(t, db, osvs)
}

func TestNewZippedDB_Online_WithSameCache(t *testing.T) {
	osvs := []*osvpb.Vulnerability{
		{Id: "GHSA-1"},
		{Id: "GHSA-2"},
		{Id: "GHSA-3"},
	}

	testDir := createTestDir(t)

	cache := fakeserver.ZipOSVs(t, map[string]*osvpb.Vulnerability{
		"GHSA-1.json": {Id: "GHSA-1"},
		"GHSA-2.json": {Id: "GHSA-2"},
		"GHSA-3.json": {Id: "GHSA-3"},
	})

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodHead {
			t.Errorf("unexpected %s request", r.Method)
		}

		w.Header().Add("X-Goog-Hash", "crc32c="+fakeserver.ComputeCRC32CHash(t, cache))

		_, _ = w.Write(cache)
	})

	cacheWrite(t, determineStoredAtPath(testDir, "my-db"), cache)

	db, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)

	if err != nil {
		t.Fatalf("unexpected error \"%v\"", err)
	}

	expectDBToHaveOSVs(t, db, osvs)
}

func TestNewZippedDB_Online_WithDifferentCache(t *testing.T) {
	osvs := []*osvpb.Vulnerability{
		{Id: "GHSA-1"},
		{Id: "GHSA-2"},
		{Id: "GHSA-3"},
		{Id: "GHSA-4"},
		{Id: "GHSA-5"},
	}

	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
			"GHSA-1.json": {Id: "GHSA-1"},
			"GHSA-2.json": {Id: "GHSA-2"},
			"GHSA-3.json": {Id: "GHSA-3"},
			"GHSA-4.json": {Id: "GHSA-4"},
			"GHSA-5.json": {Id: "GHSA-5"},
		})
	})

	cacheWrite(t, determineStoredAtPath(testDir, "my-db"), fakeserver.ZipOSVs(t, map[string]*osvpb.Vulnerability{
		"GHSA-1.json": {Id: "GHSA-1"},
		"GHSA-2.json": {Id: "GHSA-2"},
		"GHSA-3.json": {Id: "GHSA-3"},
	}))

	db, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)

	if err != nil {
		t.Fatalf("unexpected error \"%v\"", err)
	}

	expectDBToHaveOSVs(t, db, osvs)
}

func TestNewZippedDB_Online_WithCacheButNoHashHeader(t *testing.T) {
	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(fakeserver.ZipOSVs(t, map[string]*osvpb.Vulnerability{
			"GHSA-1.json": {Id: "GHSA-1"},
			"GHSA-2.json": {Id: "GHSA-2"},
			"GHSA-3.json": {Id: "GHSA-3"},
			"GHSA-4.json": {Id: "GHSA-4"},
			"GHSA-5.json": {Id: "GHSA-5"},
		}))
	})

	cacheWrite(t, determineStoredAtPath(testDir, "my-db"), fakeserver.ZipOSVs(t, map[string]*osvpb.Vulnerability{
		"GHSA-1.json": {Id: "GHSA-1"},
		"GHSA-2.json": {Id: "GHSA-2"},
		"GHSA-3.json": {Id: "GHSA-3"},
	}))

	_, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)

	if err == nil {
		t.Errorf("expected an error but did not get one")
	}
}

func TestNewZippedDB_Online_WithBadCache(t *testing.T) {
	osvs := []*osvpb.Vulnerability{
		{Id: "GHSA-1"},
		{Id: "GHSA-2"},
		{Id: "GHSA-3"},
	}

	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
			"GHSA-1.json": {Id: "GHSA-1"},
			"GHSA-2.json": {Id: "GHSA-2"},
			"GHSA-3.json": {Id: "GHSA-3"},
		})
	})

	cacheWriteBad(t, determineStoredAtPath(testDir, "my-db"), "this is not json!")

	db, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)

	if err != nil {
		t.Fatalf("unexpected error \"%v\"", err)
	}

	expectDBToHaveOSVs(t, db, osvs)
}

func TestNewZippedDB_FileChecks(t *testing.T) {
	osvs := []*osvpb.Vulnerability{{Id: "GHSA-1234"}, {Id: "GHSA-4321"}}

	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
			"file.json": {Id: "GHSA-1234"},
			// only files with .json suffix should be loaded
			"file.yaml": {Id: "GHSA-5678"},
			// (no longer) special case for the GH security database
			"advisory-database-main/advisories/unreviewed/file.json": {Id: "GHSA-4321"},
		})
	})

	db, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)

	if err != nil {
		t.Fatalf("unexpected error \"%v\"", err)
	}

	expectDBToHaveOSVs(t, db, osvs)
}

func TestNewZippedDB_WithSpecificPackages(t *testing.T) {
	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
			"GHSA-1.json": {
				Id:       "GHSA-1",
				Affected: []*osvpb.Affected{},
			},
			"GHSA-2.json": {
				Id: "GHSA-2",
				Affected: []*osvpb.Affected{
					{Package: &osvpb.Package{Name: "pkg-1"}},
				},
			},
			"GHSA-3.json": {
				Id: "GHSA-3",
			},
			"GHSA-4.json": {
				Id: "GHSA-4",
				Affected: []*osvpb.Affected{
					{Package: &osvpb.Package{Name: "pkg-2"}},
				},
			},
			"GHSA-5.json": {
				Id: "GHSA-5",
				Affected: []*osvpb.Affected{
					{Package: &osvpb.Package{Name: "pkg-2"}},
					{Package: &osvpb.Package{Name: "pkg-1"}},
				},
			},
			"GHSA-6.json": {
				Id: "GHSA-6",
				Affected: []*osvpb.Affected{
					{Package: &osvpb.Package{Name: "pkg-3"}},
					{Package: &osvpb.Package{Name: "pkg-2"}},
				},
			},
			"GHSA-7.json": {
				Id: "GHSA-7",
				Affected: []*osvpb.Affected{
					{Ranges: []*osvpb.Range{{Type: osvpb.Range_GIT, Repo: "https://github.com/some/repo.git"}}},
				},
			},
			"GHSA-8.json": {
				Id: "GHSA-8",
				Affected: []*osvpb.Affected{
					{Ranges: []*osvpb.Range{{Type: osvpb.Range_GIT, Repo: "https://github.com/other/repo"}}},
				},
			},
			"GHSA-9.json": {
				Id: "GHSA-9",
				Affected: []*osvpb.Affected{
					{Ranges: []*osvpb.Range{{Type: osvpb.Range_GIT}}},
				},
			},
			"GHSA-10.json": {
				Id: "GHSA-10",
				Affected: []*osvpb.Affected{
					{
						Ranges: []*osvpb.Range{
							{Type: osvpb.Range_SEMVER},
							{Type: osvpb.Range_GIT, Repo: "https://github.com/org/repo"},
						},
					},
				},
			},
			"GHSA-11.json": {
				Id: "GHSA-11",
				Affected: []*osvpb.Affected{
					{Ranges: []*osvpb.Range{{Type: osvpb.Range_SEMVER}}},
					{Ranges: []*osvpb.Range{{Type: osvpb.Range_GIT, Repo: "git://github.com/org/repo.git"}}},
				},
			},
			"GHSA-12.json": {
				Id: "GHSA-12",
				Affected: []*osvpb.Affected{
					{
						Ranges: []*osvpb.Range{
							{Type: osvpb.Range_GIT, Repo: "https://github.com/anotherorg/anotherrepo"},
						},
					},
				},
			},
		})
	})

	db, err := newZippedDB(
		t.Context(),
		testDir,
		"my-db",
		ts.URL,
		false,
		[]*extractor.Package{
			{Name: "pkg-1"},
			{Name: "pkg-3"},
			{
				Name:       "some-git-dep",
				Version:    "1.0.0",
				PURLType:   purl.TypeGit,
				SourceCode: &extractor.SourceCodeIdentifier{Repo: "https://github.com/some/repo"},
			},
			{Name: "https://github.com/org/repo"},
		},
		http.DefaultClient,
	)

	if err != nil {
		t.Fatalf("unexpected error \"%v\"", err)
	}

	expectDBToHaveOSVs(t, db, []*osvpb.Vulnerability{
		{
			Id: "GHSA-2",
			Affected: []*osvpb.Affected{
				{Package: &osvpb.Package{Name: "pkg-1"}},
			},
		},
		{
			Id: "GHSA-5",
			Affected: []*osvpb.Affected{
				{Package: &osvpb.Package{Name: "pkg-2"}},
				{Package: &osvpb.Package{Name: "pkg-1"}},
			},
		},
		{
			Id: "GHSA-6",
			Affected: []*osvpb.Affected{
				{Package: &osvpb.Package{Name: "pkg-3"}},
				{Package: &osvpb.Package{Name: "pkg-2"}},
			},
		},
		{
			Id: "GHSA-7",
			Affected: []*osvpb.Affected{
				{Ranges: []*osvpb.Range{{Type: osvpb.Range_GIT, Repo: "https://github.com/some/repo.git"}}},
			},
		},
		{
			Id: "GHSA-10",
			Affected: []*osvpb.Affected{
				{Ranges: []*osvpb.Range{
					{Type: osvpb.Range_SEMVER},
					{Type: osvpb.Range_GIT, Repo: "https://github.com/org/repo"},
				}},
			},
		},
		{
			Id: "GHSA-11",
			Affected: []*osvpb.Affected{
				{Ranges: []*osvpb.Range{{Type: osvpb.Range_SEMVER}}},
				{Ranges: []*osvpb.Range{{Type: osvpb.Range_GIT, Repo: "git://github.com/org/repo.git"}}},
			},
		},
	})
}

func TestNewZippedDB_WithSpecificPackages_NormalizedNames(t *testing.T) {
	testDir := createTestDir(t)

	ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
			"GHSA-1.json": {
				Id: "GHSA-1",
				Affected: []*osvpb.Affected{
					{Package: &osvpb.Package{Ecosystem: "NuGet", Name: "newtonsoft.json"}},
				},
			},
			"GHSA-2.json": {
				Id: "GHSA-2",
				Affected: []*osvpb.Affected{
					{Package: &osvpb.Package{Ecosystem: "crates.io", Name: "Serde-Json"}},
				},
			},
			"GHSA-3.json": {
				Id: "GHSA-3",
				Affected: []*osvpb.Affected{
					{Package: &osvpb.Package{Ecosystem: "npm", Name: "jquery-querybuilder"}},
				},
			},
			"GHSA-4.json": {
				Id: "GHSA-4",
				Affected: []*osvpb.Affected{
					{Package: &osvpb.Package{Ecosystem: "PyPI", Name: "Sphinx_RTD.Theme"}},
				},
			},
		})
	})

	db, err := newZippedDB(
		t.Context(),
		testDir,
		"my-db",
		ts.URL,
		false,
		[]*extractor.Package{
			{Name: "Newtonsoft.Json", PURLType: purl.TypeNuget},
			{Name: "serde_json", PURLType: purl.TypeCargo},
			{Name: "Sphinx_-RTD.Theme", PURLType: purl.TypePyPi},
			{Name: "jQuery-QueryBuilder", PURLType: purl.TypeNPM},
		},
		http.DefaultClient,
	)

	if err != nil {
		t.Fatalf("unexpected error \"%v\"", err)
	}

	expectDBToHaveOSVs(t, db, []*osvpb.Vulnerability{
		{
			Id: "GHSA-1",
			Affected: []*osvpb.Affected{
				{Package: &osvpb.Package{Ecosystem: "NuGet", Name: "newtonsoft.json"}},
			},
		},
		{
			Id: "GHSA-2",
			Affected: []*osvpb.Affected{
				{Package: &osvpb.Package{Ecosystem: "crates.io", Name: "Serde-Json"}},
			},
		},
		{
			Id: "GHSA-4",
			Affected: []*osvpb.Affected{
				{Package: &osvpb.Package{Ecosystem: "PyPI", Name: "Sphinx_RTD.Theme"}},
			},
		},
	})
}

func readZipFixture(t *testing.T, name string) []byte {
	t.Helper()

	b, err := os.ReadFile(path.Join("testdata", "corruptzip", name))
	if err != nil {
		t.Fatalf("could not read fixture %s: %v", name, err)
	}

	return b
}

// readZipMember reads one member through the normal ZIP reader, which verifies checksums.
func readZipMember(t *testing.T, zipped []byte, name string) ([]byte, error) {
	t.Helper()

	reader, err := zip.NewReader(bytes.NewReader(zipped), int64(len(zipped)))
	if err != nil {
		t.Fatalf("could not open fixture zip: %v", err)
	}

	var file *zip.File

	for _, candidate := range reader.File {
		if candidate.Name == name {
			file = candidate

			break
		}
	}

	if file == nil {
		t.Fatalf("fixture member %s not found", name)
	}

	rc, err := file.Open()
	if err != nil {
		t.Fatalf("could not open fixture member %s: %v", name, err)
	}

	defer rc.Close()

	return io.ReadAll(rc)
}

func advisoryIDs(vulns []*osvpb.Vulnerability) []string {
	ids := make([]string, 0, len(vulns))
	for _, vuln := range vulns {
		ids = append(ids, vuln.GetId())
	}

	slices.Sort(ids)

	return ids
}

func TestNewZippedDB_Offline_CorruptMember(t *testing.T) {
	const member = "GHSA-test-corr-0001.json"

	validZip := readZipFixture(t, "valid.zip")
	badCRC := readZipFixture(t, "bad-crc.zip")
	badJSON := readZipFixture(t, "bad-json.zip")
	mixed := readZipFixture(t, "mixed.zip")

	validPayload, err := readZipMember(t, validZip, member)
	if err != nil {
		t.Fatalf("valid fixture member: %v", err)
	}

	// bad-crc.zip is the valid advisory with one leading space changed to a tab.
	// The stored CRC is not updated, so the parsed advisory is unchanged and the
	// member checksum is invalid.
	badPayload, err := readZipMember(t, badCRC, member)
	if !errors.Is(err, zip.ErrChecksum) {
		t.Fatalf("bad-crc fixture read error = %v, want %v", err, zip.ErrChecksum)
	}

	var want, got osvpb.Vulnerability

	if err := protojson.Unmarshal(validPayload, &want); err != nil {
		t.Fatalf("valid fixture JSON: %v", err)
	}

	if err := protojson.Unmarshal(badPayload, &got); err != nil {
		t.Fatalf("bad-crc fixture JSON should still parse: %v", err)
	}

	if diff := cmp.Diff(&want, &got, protocmp.Transform()); diff != "" {
		t.Fatalf("bad-crc advisory differs from the valid advisory (-want +got):\n%s", diff)
	}

	jsonBody, err := readZipMember(t, badJSON, member)
	if err != nil {
		t.Fatalf("bad-json fixture should have a valid checksum, got %v", err)
	}

	if string(jsonBody) != "{broken json" {
		t.Fatalf("bad-json fixture payload = %q", jsonBody)
	}

	ts := fakeserver.CreateZipServer(t, func(_ http.ResponseWriter, _ *http.Request) {
		t.Errorf("a server request was made when running offline")
	})

	tests := []struct {
		name    string
		zipped  []byte
		wantErr error
		errText string
		wantIDs []string
	}{
		{
			name:    "valid",
			zipped:  validZip,
			wantIDs: []string{"GHSA-test-corr-0001"},
		},
		{
			name:    "bad_crc",
			zipped:  badCRC,
			wantErr: zip.ErrChecksum,
			errText: member,
		},
		{
			name:    "bad_json",
			zipped:  badJSON,
			wantErr: errIncompleteDatabase,
			errText: "could not parse OSV database member " + member,
		},
		{
			name:    "mixed_valid_and_bad_crc",
			zipped:  mixed,
			wantErr: zip.ErrChecksum,
			errText: member,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testDir := createTestDir(t)
			cacheWrite(t, determineStoredAtPath(testDir, "my-db"), tt.zipped)

			db, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, true, nil, http.DefaultClient)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) || !errors.Is(err, errIncompleteDatabase) {
					t.Fatalf("newZippedDB() error = %v, want %v and %v", err, tt.wantErr, errIncompleteDatabase)
				}

				if !strings.Contains(err.Error(), tt.errText) {
					t.Fatalf("newZippedDB() error = %q, want substring %q", err, tt.errText)
				}

				if db != nil {
					t.Fatalf("newZippedDB() returned a database with %d advisories after a failed load", len(db.Vulnerabilities))
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error %v", err)
			}

			if diff := cmp.Diff(tt.wantIDs, advisoryIDs(db.Vulnerabilities)); diff != "" {
				t.Errorf("loaded advisory ids (-want +got):\n%s", diff)
			}
		})
	}
}

func TestEnrich_Offline_CorruptMember(t *testing.T) {
	const member = "GHSA-test-corr-0001.json"

	ecosystem := string(osvconstants.EcosystemPyPI)
	pkg := &extractor.Package{Name: "requests", Version: "2.19.1", PURLType: purl.TypePyPi}

	fixtures := map[string][]byte{
		"valid":    readZipFixture(t, "valid.zip"),
		"bad_crc":  readZipFixture(t, "bad-crc.zip"),
		"bad_json": readZipFixture(t, "bad-json.zip"),
		"mixed":    readZipFixture(t, "mixed.zip"),
		"bad_zip":  []byte("not a zip archive"),
	}

	ts := fakeserver.CreateZipServer(t, func(_ http.ResponseWriter, _ *http.Request) {
		t.Errorf("a server request was made when running offline")
	})

	tests := []struct {
		name       string
		fixture    string
		wantErr    error
		incomplete bool
		errText    string
		wantIDs    []string
	}{
		{
			name:    "valid",
			fixture: "valid",
			wantIDs: []string{"GHSA-test-corr-0001"},
		},
		{
			name:       "bad_crc",
			fixture:    "bad_crc",
			wantErr:    zip.ErrChecksum,
			incomplete: true,
			errText:    member,
		},
		{
			name:       "bad_json",
			fixture:    "bad_json",
			wantErr:    errIncompleteDatabase,
			incomplete: true,
			errText:    "could not parse OSV database member " + member,
		},
		{
			name:       "mixed_valid_and_bad_crc",
			fixture:    "mixed",
			wantErr:    zip.ErrChecksum,
			incomplete: true,
			errText:    member,
		},
		{
			name:    "bad_zip",
			fixture: "bad_zip",
			wantErr: zip.ErrFormat,
		},
		{
			name:    "valid_again",
			fixture: "valid",
			wantIDs: []string{"GHSA-test-corr-0001"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := createTestDir(t)
			cacheWrite(t, path.Join(root, "osv-scalibr", ecosystem, "all.zip"), fixtures[tt.fixture])

			e, err := New(&config.PluginConfig{
				ProtoConfig: &cpb.PluginConfig{
					PluginSpecific: []*cpb.PluginSpecificConfig{
						{Config: &cpb.PluginSpecificConfig_Osvlocal{
							Osvlocal: &cpb.OSVLocalConfig{
								Download:   false,
								LocalPath:  root,
								RemoteHost: ts.URL,
							},
						}},
					},
				},
				ClientFactories: config.NewDefaultClientFactories(""),
			})
			if err != nil {
				t.Fatalf("New() error = %v", err)
			}

			inv := &inventory.Inventory{Packages: []*extractor.Package{pkg}}

			err = e.Enrich(t.Context(), nil, inv)

			gotIDs := make([]string, 0, len(inv.PackageVulns))
			for _, vuln := range inv.PackageVulns {
				gotIDs = append(gotIDs, vuln.Vulnerability.GetId())
			}

			slices.Sort(gotIDs)

			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("Enrich() error = %v, want %v", err, tt.wantErr)
				}

				if tt.incomplete && !errors.Is(err, errIncompleteDatabase) {
					t.Fatalf("Enrich() error = %v, want %v", err, errIncompleteDatabase)
				}

				if tt.errText != "" && !strings.Contains(err.Error(), tt.errText) {
					t.Fatalf("Enrich() error = %q, want substring %q", err, tt.errText)
				}

				if !strings.Contains(err.Error(), "could not load db for "+ecosystem+" ecosystem") {
					t.Fatalf("Enrich() error = %q, want ecosystem context", err)
				}

				if len(gotIDs) != 0 {
					t.Fatalf("Enrich() ids = %v, want none", gotIDs)
				}

				return
			}

			if err != nil {
				t.Fatalf("unexpected error %v", err)
			}

			if diff := cmp.Diff(tt.wantIDs, gotIDs); diff != "" {
				t.Errorf("Enrich() advisory ids (-want +got):\n%s", diff)
			}
		})
	}
}
