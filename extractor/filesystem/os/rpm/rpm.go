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

// Package rpm extracts packages from rpm database.
package rpm

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	rpmdb "github.com/erikvarga/go-rpmdb/pkg"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/os/osrelease"
	rpmmeta "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"

	// SQLite driver needed for parsing rpmdb.sqlite files.
	_ "modernc.org/sqlite"
)

const (
	// Name is the name for the RPM extractor
	Name           = "os/rpm"
	defaultTimeout = 5 * time.Minute

	// noLimitMaxFileSizeBytes is a sentinel value that indicates no limit.
	noLimitMaxFileSizeBytes = int64(0)
)

var (
	requiredDirectory = []string{
		"usr/lib/sysimage/rpm/",
		"var/lib/rpm/",
		"usr/share/rpm/",
	}

	requiredFilename = []string{
		// Berkley DB (old format)
		"Packages",
		// NDB (very rare alternative to sqlite)
		"Packages.db",
		// SQLite3 (new format)
		"rpmdb.sqlite",
	}
)

// Extractor extracts rpm packages from rpm database.
type Extractor struct {
	Stats              stats.Collector
	maxFileSizeBytes   int64
	Timeout            time.Duration
	IncludeNestedRoots bool
}

// New returns an RPM extractor.
//
// For most use cases, initialize with:
// ```
// e := New(&cpb.PluginConfig{})
// ```
func New(cfg *cpb.PluginConfig) (filesystem.Extractor, error) {
	maxFileSizeBytes := noLimitMaxFileSizeBytes
	if cfg.GetMaxFileSizeBytes() > 0 {
		maxFileSizeBytes = cfg.GetMaxFileSizeBytes()
	}

	specific := plugin.FindConfig(cfg, func(c *cpb.PluginSpecificConfig) *cpb.RpmConfig { return c.GetRpm() })
	if specific.GetMaxFileSizeBytes() > 0 {
		maxFileSizeBytes = specific.GetMaxFileSizeBytes()
	}

	timeout := defaultTimeout
	if specific.GetTimeoutSeconds() > 0 {
		timeout = time.Duration(specific.GetTimeoutSeconds()) * time.Second
	}

	return &Extractor{
		maxFileSizeBytes:   maxFileSizeBytes,
		Timeout:            timeout,
		IncludeNestedRoots: specific.GetIncludeNestedRoots(),
	}, nil
}

// Name of the extractor.
func (e Extractor) Name() string { return Name }

// Version of the extractor.
func (e Extractor) Version() int { return 0 }

// Requirements of the extractor.
func (e Extractor) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

// databaseRoot returns the root of an RPM database, relative to the scan root.
func (e Extractor) databaseRoot(path string) (string, bool) {
	dir, filename := filepath.Split(filepath.ToSlash(path))
	if !slices.Contains(requiredFilename, filename) {
		return "", false
	}
	for _, dbDir := range requiredDirectory {
		if dir == dbDir {
			return "", true
		}
		if e.IncludeNestedRoots {
			if root, ok := strings.CutSuffix(dir, "/"+dbDir); ok && root != "" {
				return root, true
			}
		}
	}
	return "", false
}

// FileRequired returns true if the specified file matches an RPM database path.
func (e Extractor) FileRequired(api filesystem.FileAPI) bool {
	path := api.Path()
	if _, ok := e.databaseRoot(path); !ok {
		return false
	}

	fileinfo, err := api.Stat()
	if err != nil {
		return false
	}
	if e.maxFileSizeBytes > noLimitMaxFileSizeBytes && fileinfo.Size() > e.maxFileSizeBytes {
		e.reportFileRequired(path, fileinfo.Size(), stats.FileRequiredResultSizeLimitExceeded)
		return false
	}

	e.reportFileRequired(path, fileinfo.Size(), stats.FileRequiredResultOK)
	return true
}

func (e Extractor) reportFileRequired(path string, fileSizeBytes int64, result stats.FileRequiredResult) {
	if e.Stats == nil {
		return
	}
	e.Stats.AfterFileRequired(e.Name(), &stats.FileRequiredStats{
		Path:          path,
		Result:        result,
		FileSizeBytes: fileSizeBytes,
	})
}

// Extract extracts packages from rpm status files passed through the scan input.
func (e Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	pkgs, err := e.extractFromInput(ctx, input)
	if e.Stats != nil {
		var fileSizeBytes int64
		if input.Info != nil {
			fileSizeBytes = input.Info.Size()
		}
		e.Stats.AfterFileExtracted(e.Name(), &stats.FileExtractedStats{
			Path:          input.Path,
			Result:        filesystem.ExtractorErrorToFileExtractedResult(err),
			FileSizeBytes: fileSizeBytes,
		})
	}
	return inventory.Inventory{Packages: pkgs}, err
}

func (e Extractor) extractFromInput(ctx context.Context, input *filesystem.ScanInput) ([]*extractor.Package, error) {
	var (
		absPath string
		cleanup func() error
		err     error
	)
	if strings.HasSuffix(filepath.ToSlash(input.Path), ".sqlite") {
		// erikvarga/go-rpmdb opens SQLite databases without ?mode=ro&immutable=1
		// and rejects file: URIs, so keep an isolated copy for .sqlite DBs.
		absPath, err = input.GetRealPath()
		if err != nil {
			return nil, fmt.Errorf("GetRealPath(%q): %w", input.Path, err)
		}
		cleanup = func() error { return os.RemoveAll(filepath.Dir(absPath)) }
	} else {
		absPath, cleanup, err = input.OpenOSPath()
		if err != nil {
			return nil, fmt.Errorf("OpenOSPath(%q): %w", input.Path, err)
		}
	}
	defer func() {
		if err := cleanup(); err != nil {
			log.Errorf("cleanup(%q): %v", absPath, err)
		}
	}()
	rpmPkgs, err := e.parseRPMDB(ctx, absPath)
	if err != nil {
		return nil, fmt.Errorf("ParseRPMDB(%s): %w", absPath, err)
	}

	root, _ := e.databaseRoot(input.Path)
	m, err := getOSRelease(input.FS, root)
	if err != nil {
		log.Warnf("osrelease.ParseOsRelease(): %v", err)
	} else {
		var missing []string
		for _, k := range []string{"ID", "VERSION_ID"} {
			if m[k] == "" {
				missing = append(missing, k)
			}
		}
		if len(missing) > 0 {
			log.Warnf("os-release is missing key(s): %s", strings.Join(missing, ", "))
		}
	}

	var pkgs []*extractor.Package
	for _, p := range rpmPkgs {
		metadata := &rpmmeta.Metadata{
			PackageName:  p.Name,
			SourceRPM:    p.SourceRPM,
			Epoch:        p.Epoch,
			OSName:       m["NAME"],
			OSPrettyName: m["PRETTY_NAME"],
			OSID:         m["ID"],
			OSVersionID:  m["VERSION_ID"],
			OSBuildID:    m["BUILD_ID"],
			Vendor:       p.Vendor,
			Architecture: p.Architecture,
		}

		pkgs = append(pkgs, &extractor.Package{
			Name:     p.Name,
			Version:  fmt.Sprintf("%s-%s", p.Version, p.Release),
			PURLType: purl.TypeRPM,
			Location: extractor.LocationFromPath(input.Path),
			Metadata: metadata,
			Licenses: []string{p.License},
		})
	}

	return pkgs, nil
}

func getOSRelease(fsys scalibrfs.FS, rootPrefix string) (map[string]string, error) {
	if rootPrefix != "" {
		m, err := osrelease.GetOSRelease(scalibrfs.Sub(fsys, rootPrefix))
		if err == nil {
			return m, nil
		}
		log.Warnf("osrelease.GetOSRelease() under nested root %q failed (%v); falling back to scan root", rootPrefix, err)
	}
	return osrelease.GetOSRelease(fsys)
}

// parseRPMDB returns a slice of OS packages parsed from a RPM DB.
func (e Extractor) parseRPMDB(ctx context.Context, path string) ([]rpmPackageInfo, error) {
	db, err := rpmdb.Open(path)
	if err != nil {
		return nil, err
	}
	defer db.Close()

	var pkgs []*rpmdb.PackageInfo
	if e.Timeout == 0 {
		pkgs, err = db.ListPackages()
		if err != nil {
			return nil, err
		}
	} else {
		ctx, cancelFunc := context.WithTimeout(ctx, e.Timeout)
		defer cancelFunc()

		// The timeout is only for corrupt bdb databases
		pkgs, err = db.ListPackagesWithContext(ctx)
		if err != nil {
			return nil, err
		}
	}

	var result []rpmPackageInfo
	for _, pkg := range pkgs {
		newPkg := rpmPackageInfo{
			Name:         pkg.Name,
			Version:      pkg.Version,
			Release:      pkg.Release,
			Epoch:        pkg.EpochNum(),
			SourceRPM:    pkg.SourceRpm,
			Vendor:       pkg.Vendor,
			Architecture: pkg.Arch,
			License:      pkg.License,
		}

		result = append(result, newPkg)
	}

	return result, nil
}

type rpmPackageInfo struct {
	Name         string
	Version      string
	Release      string
	Epoch        int
	SourceRPM    string
	Maintainer   string
	Vendor       string
	Architecture string
	License      string
}
