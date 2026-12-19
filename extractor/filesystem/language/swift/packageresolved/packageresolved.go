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

// Package packageresolved extracts Package.resolved files
package packageresolved

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/units"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this extractor.
	Name = "swift/packageresolved"

	// defaultMaxFileSizeBytes is the maximum file size this extractor will process.
	defaultMaxFileSizeBytes = 10 * units.MiB
)

// Extractor extracts packages from inside a Package.resolved.
type Extractor struct {
	Stats            stats.Collector
	maxFileSizeBytes int64
}

// New returns a Package.resolved extractor.
func New(cfg *cpb.PluginConfig) (filesystem.Extractor, error) {
	maxFileSizeBytes := defaultMaxFileSizeBytes
	if cfg.GetMaxFileSizeBytes() > 0 {
		maxFileSizeBytes = cfg.GetMaxFileSizeBytes()
	}

	specific := plugin.FindConfig(cfg, func(c *cpb.PluginSpecificConfig) *cpb.SwiftPackageResolvedConfig { return c.GetSwiftPackageResolved() })
	if specific.GetMaxFileSizeBytes() > 0 {
		maxFileSizeBytes = specific.GetMaxFileSizeBytes()
	}

	return &Extractor{maxFileSizeBytes: maxFileSizeBytes}, nil
}

// Name of the extractor.
func (e Extractor) Name() string { return Name }

// Version of the extractor.
func (e Extractor) Version() int { return 1 }

// Requirements of the extractor.
func (e Extractor) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// FileRequired checks if the file is named "Package.resolved".
func (e Extractor) FileRequired(api filesystem.FileAPI) bool {
	path := api.Path()
	if filepath.Base(path) != "Package.resolved" {
		return false
	}

	fileinfo, err := api.Stat()
	if err != nil {
		return false
	}
	if e.maxFileSizeBytes > 0 && fileinfo.Size() > e.maxFileSizeBytes {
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

// Extract parses and extracts dependency data from a Package.resolved file.
func (e Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	pkgs, err := e.extractFromInput(input)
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

func (e Extractor) extractFromInput(input *filesystem.ScanInput) ([]*extractor.Package, error) {
	packages, err := parse(input.Reader)
	if err != nil {
		return nil, err
	}

	var result []*extractor.Package
	for _, pkg := range packages {
		result = append(result, &extractor.Package{
			// Name is set to the normalized location URL (e.g.
			// "github.com/apple/swift-crypto") which is the canonical package
			// identifier in the OSV.dev SwiftURL ecosystem.
			Name:     pkg.Name,
			Version:  pkg.Version,
			PURLType: purl.TypeSwift,
			Location: extractor.LocationFromPath(input.Path),
		})
	}

	return result, nil
}

// pkg represents a parsed package entry from the Package.resolved file.
type pkg struct {
	// Name is the normalized location URL, e.g. "github.com/apple/swift-crypto".
	// This is the canonical identifier used by the SwiftURL ecosystem in OSV.dev.
	Name    string
	Version string
}

// parse reads and parses a Package.resolved file for package details.
func parse(r io.Reader) ([]pkg, error) {
	// Schema versions 2 and 3 list the pins at the top level. Version 1 nests them
	// under "object" and uses different field names.
	type state struct {
		Version string `json:"version"`
	}
	var resolvedFile struct {
		Pins []struct {
			Package  string `json:"identity"`
			Location string `json:"location"`
			State    state  `json:"state"`
		} `json:"pins"`
		Object struct {
			Pins []struct {
				Package       string `json:"package"`
				RepositoryURL string `json:"repositoryURL"`
				State         state  `json:"state"`
			} `json:"pins"`
		} `json:"object"`
	}

	if err := json.NewDecoder(r).Decode(&resolvedFile); err != nil {
		return nil, fmt.Errorf("failed to parse Package.resolved: %w", err)
	}

	var packages []pkg
	for _, pin := range resolvedFile.Pins {
		packages = append(packages, newPkg(pin.Location, pin.Package, pin.State.Version))
	}
	for _, pin := range resolvedFile.Object.Pins {
		packages = append(packages, newPkg(pin.RepositoryURL, pin.Package, pin.State.Version))
	}

	return packages, nil
}

// newPkg names the package after its normalized location URL. This is the canonical
// identifier for the SwiftURL ecosystem in OSV.dev, e.g. "github.com/apple/swift-crypto"
// matches SwiftURL/github.com/apple/swift-crypto. It falls back to the given name if the
// location URL is absent.
func newPkg(location, fallbackName, version string) pkg {
	name := normalizeSwiftURL(location)
	if name == "" {
		name = fallbackName
	}
	return pkg{Name: name, Version: version}
}

// normalizeSwiftURL converts a Swift package repository URL to the canonical
// package name used in PURL and OSV.dev SwiftURL ecosystem identifiers.
//
// Examples:
//
//	https://github.com/apple/swift-crypto.git → github.com/apple/swift-crypto
//	https://github.com/apple/swift-nio.git    → github.com/apple/swift-nio
func normalizeSwiftURL(rawURL string) string {
	if rawURL == "" {
		return ""
	}
	// Strip scheme.
	loc := strings.TrimPrefix(rawURL, "https://")
	loc = strings.TrimPrefix(loc, "http://")
	// Strip .git suffix.
	loc = strings.TrimSuffix(loc, ".git")
	return loc
}
