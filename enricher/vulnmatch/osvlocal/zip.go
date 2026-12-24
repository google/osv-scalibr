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
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"net/http"
	"os"
	"path"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/enricher/vulnmatch/osvlocal/internal/vulns"
	osvutil "github.com/google/osv-scalibr/enricher/vulnmatch/osvutil"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory/osvecosystem"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"github.com/tidwall/gjson"
	"google.golang.org/protobuf/encoding/protojson"
)

type zipDB struct {
	// the name of the database
	Name string
	// the url that the zip archive was downloaded from
	ArchiveURL string
	// whether this database should make any network requests
	Offline bool
	// the path to the zip archive on disk
	StoredAt string
	// the vulnerabilities that are loaded into this database
	Vulnerabilities []*osvpb.Vulnerability
	httpClient      *http.Client
}

var (
	errOfflineDatabaseNotFound = errors.New("no offline version of the OSV database is available")
	// errIncompleteDatabase means an advisory member could not be read or decoded.
	// The database must not be reported as successfully loaded.
	errIncompleteDatabase = errors.New("incomplete OSV database")
)

func fetchRemoteArchiveCRC32CHash(ctx context.Context, url string, httpClient *http.Client) (uint32, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)

	if err != nil {
		return 0, err
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return 0, err
	}

	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("db host returned %s", resp.Status)
	}

	for _, value := range resp.Header.Values("X-Goog-Hash") {
		if after, ok := strings.CutPrefix(value, "crc32c="); ok {
			value = after
			out, err := base64.StdEncoding.DecodeString(value)

			if err != nil {
				return 0, fmt.Errorf("could not decode crc32c= checksum: %w", err)
			}

			return binary.BigEndian.Uint32(out), nil
		}
	}

	return 0, errors.New("could not find crc32c= checksum")
}

func fetchLocalArchiveCRC32CHash(filePath string) (uint32, error) {
	f, err := os.Open(filePath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	h := crc32.New(crc32.MakeTable(crc32.Castagnoli))
	if _, err := io.Copy(h, f); err != nil {
		return 0, err
	}

	return h.Sum32(), nil
}

func readZip(filePath string) (*zip.ReadCloser, error) {
	zipReader, err := zip.OpenReader(filePath)
	if err != nil {
		return nil, fmt.Errorf("could not read OSV database archive: %w", err)
	}

	return zipReader, nil
}

func (db *zipDB) fetchZip(ctx context.Context) (*zip.ReadCloser, error) {
	_, statErr := os.Stat(db.StoredAt)

	if db.Offline {
		if statErr != nil {
			return nil, errOfflineDatabaseNotFound
		}

		return readZip(db.StoredAt)
	}

	if statErr == nil {
		remoteHash, err := fetchRemoteArchiveCRC32CHash(ctx, db.ArchiveURL, db.httpClient)
		if err != nil {
			return nil, err
		}

		localHash, err := fetchLocalArchiveCRC32CHash(db.StoredAt)
		if err == nil && localHash == remoteHash {
			return readZip(db.StoredAt)
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, db.ArchiveURL, nil)
	if err != nil {
		return nil, fmt.Errorf("could not retrieve OSV database archive: %w", err)
	}

	resp, err := db.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not retrieve OSV database archive: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("db host returned %s", resp.Status)
	}

	if err := os.MkdirAll(path.Dir(db.StoredAt), 0750); err != nil {
		return nil, fmt.Errorf("could not create directory for database archive: %w", err)
	}

	tmpFile, err := os.CreateTemp(path.Dir(db.StoredAt), "all-*.zip.tmp")
	if err != nil {
		return nil, fmt.Errorf("could not create temp file for database archive: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer func() {
		_ = os.Remove(tmpPath)
	}()

	if _, err := io.Copy(tmpFile, resp.Body); err != nil {
		_ = tmpFile.Close()
		return nil, fmt.Errorf("could not read OSV database archive from response: %w", err)
	}

	if err := tmpFile.Close(); err != nil {
		return nil, fmt.Errorf("could not close temp file: %w", err)
	}

	// make sure we've actually got a zip before caching it
	testReader, err := readZip(tmpPath)
	if err != nil {
		return nil, err
	}
	_ = testReader.Close()

	if err := os.Rename(tmpPath, db.StoredAt); err != nil {
		return nil, fmt.Errorf("could not save OSV database archive: %w", err)
	}

	return readZip(db.StoredAt)
}

// mightAffectPackagesBytes checks if the vulnerability might impact at least one
// of the named packages, so that vulnerabilities can be filtered out early.
//
// Only the name is considered, and the incoming names are expected to be
// already normalized based on their ecosystem using osvecosystem.Parsed
func mightAffectPackagesBytes(content []byte, names []string) bool {
	affected := gjson.GetBytes(content, "affected")

	for _, pkg := range affected.Get("#.package").Array() {
		// it's safe to use the parsed ecosystem for normalizing the
		// package name, even if the ecosystem itself is invalid
		eco, _ := osvecosystem.Parse(pkg.Get("ecosystem").String())
		pkgName := eco.NormalizePackageName(pkg.Get("name").String())

		if slices.Contains(names, pkgName) {
			return true
		}
	}

	for _, repos := range affected.Get("#.ranges.#.repo").Array() {
		for _, repo := range repos.Array() {
			repoName := vulns.NormalizeRepo(repo.String())

			// "name" will be the git repository in the case of the GIT ecosystem
			for _, name := range names {
				if repoName == vulns.NormalizeRepo(name) {
					return true
				}
			}
		}
	}

	return false
}

// loadZipFile loads the given zip member into the database as an OSV advisory.
// The member is assumed to be JSON.
//
// names, when non-empty, limits loading to advisories that might affect those
// already-normalized package names.
//
// Open, read, and JSON decode errors are returned. Skipping a checksum failure
// or malformed advisory would make an incomplete database look successfully loaded.
func (db *zipDB) loadZipFile(zipFile *zip.File, names []string) error {
	file, err := zipFile.Open()
	if err != nil {
		return fmt.Errorf("could not open OSV database member %s: %w", zipFile.Name, err)
	}
	defer file.Close()

	content, err := io.ReadAll(file)
	if err != nil {
		return fmt.Errorf("could not read OSV database member %s: %w", zipFile.Name, err)
	}

	// Check the whole member before the package filter: the filter only reads a
	// few fields, so a truncated or malformed advisory could otherwise be skipped
	// as unrelated instead of failing the load.
	if !gjson.ValidBytes(content) {
		return fmt.Errorf("could not parse OSV database member %s: invalid JSON", zipFile.Name)
	}

	// if we have been provided a list of package names, only load advisories
	// that might actually affect those packages, rather than all advisories
	if len(names) > 0 && !mightAffectPackagesBytes(content, names) {
		return nil
	}

	vulnerability := &osvpb.Vulnerability{}
	if err := protojson.Unmarshal(content, vulnerability); err != nil {
		return fmt.Errorf("could not parse OSV database member %s: %w", zipFile.Name, err)
	}

	db.Vulnerabilities = append(db.Vulnerabilities, vulnerability)

	return nil
}

// load fetches a zip archive of the OSV database and loads known vulnerabilities
// from it (which are assumed to be in json files following the OSV spec).
//
// If a list of package names is provided, then only advisories with at least
// one affected entry for a listed package will be loaded.
//
// A member that cannot be read or decoded fails the load. Those members are
// not skipped: an offline database with a corrupt advisory is incomplete.
//
// Internally, the archive is cached along with the date that it was fetched
// so that a new version of the archive is only downloaded if it has been
// modified, per HTTP caching standards.
func (db *zipDB) load(ctx context.Context, names []string) error {
	db.Vulnerabilities = []*osvpb.Vulnerability{}

	zipReader, err := db.fetchZip(ctx)

	if err != nil {
		return err
	}
	defer zipReader.Close()

	// Read all the files from the zip archive
	for _, zipFile := range zipReader.File {
		if !strings.HasSuffix(zipFile.Name, ".json") {
			continue
		}

		if err := db.loadZipFile(zipFile, names); err != nil {
			// Drop any advisories already staged so a failed load is not a partial database.
			db.Vulnerabilities = nil

			return fmt.Errorf("%w: %w", errIncompleteDatabase, err)
		}
	}

	return nil
}

func newZippedDB(ctx context.Context, dbBasePath, name, url string, offline bool, invs []*extractor.Package, httpClient *http.Client) (*zipDB, error) {
	db := &zipDB{
		Name:       name,
		ArchiveURL: url,
		Offline:    offline,
		StoredAt:   path.Join(dbBasePath, name, "all.zip"),
		httpClient: httpClient,
	}
	names := make([]string, 0, len(invs))

	// map the packages to their names ahead of loading,
	// to make things simpler and reduce double working
	for _, inv := range invs {
		pkg := osvutil.ParsePackage(inv)

		// use the normalized version of the name while we still know the ecosystem
		names = append(names, pkg.Ecosystem.NormalizePackageName(pkg.Name))
	}

	if err := db.load(ctx, names); err != nil {
		return nil, fmt.Errorf("unable to fetch OSV database: %w", err)
	}

	return db, nil
}

// VulnerabilitiesAffectingPackage returns the vulnerabilities affecting pkg.
// Packages without a normalized version or tag yield no matches.
func VulnerabilitiesAffectingPackage(allVulns []*osvpb.Vulnerability, pkg *extractor.Package) []*osvpb.Vulnerability {
	var vulnerabilities []*osvpb.Vulnerability

	for _, vulnerability := range allVulns {
		if vulnerability.GetWithdrawn() == nil && vulns.IsAffected(vulnerability, pkg) && !vulns.Include(vulnerabilities, vulnerability) {
			vulnerabilities = append(vulnerabilities, vulnerability)
		}
	}

	return vulnerabilities
}
