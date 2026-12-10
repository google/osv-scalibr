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
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvlocal/internal/fakeserver"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/purl"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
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
	})
}

// warnRecorder is a logger that keeps track of the warnings it is given.
type warnRecorder struct {
	log.DefaultLogger

	warnings []string
}

func (r *warnRecorder) Warnf(format string, args ...any) {
	r.warnings = append(r.warnings, fmt.Sprintf(format, args...))
}

func TestNewZippedDB_Online_CacheWriteOutcome(t *testing.T) {
	tests := []struct {
		name        string
		setup       func(t *testing.T, storedAt string)
		wantWarning bool
	}{
		{
			name:  "cache_is_writable",
			setup: func(*testing.T, string) {},
		},
		{
			name: "cache_directory_cannot_be_created",
			setup: func(t *testing.T, storedAt string) {
				t.Helper()

				//nolint:gosec // being world readable is fine
				if err := os.WriteFile(path.Dir(storedAt), []byte("not a directory"), 0644); err != nil {
					t.Fatalf("could not block the cache directory: %v", err)
				}
			},
			wantWarning: true,
		},
		{
			name: "cache_file_cannot_be_written",
			setup: func(t *testing.T, storedAt string) {
				t.Helper()

				if err := os.MkdirAll(storedAt, 0750); err != nil {
					t.Fatalf("could not block the cache file: %v", err)
				}
			},
			wantWarning: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			testDir := createTestDir(t)
			storedAt := determineStoredAtPath(testDir, "my-db")
			tt.setup(t, storedAt)

			recorder := &warnRecorder{}
			log.SetLogger(recorder)
			t.Cleanup(func() { log.SetLogger(&log.DefaultLogger{}) })

			ts := fakeserver.CreateZipServer(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = fakeserver.WriteOSVsZip(t, w, map[string]*osvpb.Vulnerability{
					"GHSA-1.json": {Id: "GHSA-1"},
				})
			})

			db, err := newZippedDB(t.Context(), testDir, "my-db", ts.URL, false, nil, http.DefaultClient)
			if err != nil {
				t.Fatalf("unexpected error \"%v\"", err)
			}

			// the download succeeded, so the results should be available either way
			expectDBToHaveOSVs(t, db, []*osvpb.Vulnerability{{Id: "GHSA-1"}})

			if !tt.wantWarning {
				if len(recorder.warnings) != 0 {
					t.Errorf("expected no warnings, got %q", recorder.warnings)
				}

				if _, err := os.ReadFile(storedAt); err != nil {
					t.Errorf("expected the archive to be cached: %v", err)
				}

				return
			}

			if len(recorder.warnings) != 1 || !strings.Contains(recorder.warnings[0], storedAt) {
				t.Errorf("expected one warning mentioning %q, got %q", storedAt, recorder.warnings)
			}
		})
	}
}
