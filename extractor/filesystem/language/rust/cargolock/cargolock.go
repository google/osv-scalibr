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

// Package cargolock extracts Cargo.lock files for rust projects
package cargolock

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/BurntSushi/toml"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/commitextractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this extractor.
	Name = "rust/cargolock"
)

type cargoLockPackage struct {
	Name    string `toml:"name"`
	Version string `toml:"version"`
	Source  string `toml:"source"`
}

type cargoLockFile struct {
	Version  int                `toml:"version"`
	Packages []cargoLockPackage `toml:"package"`
}

// Extractor extracts crates.io packages from Cargo.lock files.
type Extractor struct{}

// New returns a new instance of the extractor.
func New(_ *cpb.PluginConfig) (filesystem.Extractor, error) { return &Extractor{}, nil }

// Name of the extractor
func (e Extractor) Name() string { return Name }

// Version of the extractor
func (e Extractor) Version() int { return 0 }

// FileRequired returns true if the specified file matches Cargo lockfile patterns.
func (e Extractor) FileRequired(api filesystem.FileAPI) bool {
	return filepath.Base(api.Path()) == "Cargo.lock"
}

// Requirements of the extractor
func (e Extractor) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{}
}

// Extract extracts packages from Cargo.lock files passed through the scan input.
func (e Extractor) Extract(_ context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	var parsedLockfile *cargoLockFile

	b, err := io.ReadAll(input.Reader)
	if err != nil {
		return inventory.Inventory{}, fmt.Errorf("could not extract: %w", err)
	}

	if _, err := toml.NewDecoder(bytes.NewReader(b)).Decode(&parsedLockfile); err != nil {
		return inventory.Inventory{}, fmt.Errorf("could not extract: %w", err)
	}

	packageNames := make([]string, 0, len(parsedLockfile.Packages))
	for _, p := range parsedLockfile.Packages {
		packageNames = append(packageNames, p.Name)
	}
	lineNums := findLineNumbers(b, packageNames)

	packages := make([]*extractor.Package, 0, len(parsedLockfile.Packages))
	for i, lockPackage := range parsedLockfile.Packages {
		// Packages without a source are local crates (the workspace root, workspace
		// members or path dependencies) rather than releases from a registry, so
		// they are skipped to avoid matching them against registry advisories.
		// Their registry dependencies have their own entries and are still extracted.
		if isLocalPackage(lockPackage) {
			continue
		}

		var loc extractor.PackageLocation
		if line := lineNums[i]; line > 0 {
			loc = extractor.LocationFromPathAndLine(input.Path, line)
		} else {
			// If no line number found, just record the file path.
			loc = extractor.LocationFromPath(input.Path)
		}

		commit := commitextractor.TryExtractCommit(lockPackage.Source)
		var repo string
		if commit != "" {
			repo = commitextractor.TryExtractRepo(lockPackage.Source)
		}

		packages = append(packages, &extractor.Package{
			Name:     lockPackage.Name,
			Version:  lockPackage.Version,
			PURLType: purl.TypeCargo,
			Location: loc,
			SourceCode: &extractor.SourceCodeIdentifier{
				Commit: commit,
				Repo:   repo,
			},
		})
	}

	return inventory.Inventory{Packages: packages}, nil
}

// isLocalPackage returns true if the package is a local crate, i.e. one that
// has no source because it comes from the local filesystem (a workspace member
// or a path dependency) rather than from a registry or git repository.
func isLocalPackage(p cargoLockPackage) bool {
	return p.Source == ""
}

// findLineNumbers returns the line numbers of the specified package names.
//
// This function relies on packageNames being in the same order as they appear in the Cargo.lock
// file. This should be the case for Cargo.lock files parsed with burntsushi/toml.
//
// If a package's line number is not found, the value will be 0.
func findLineNumbers(content []byte, packageNames []string) []int {
	lineNums := make([]int, len(packageNames))
	if len(packageNames) == 0 {
		return lineNums
	}

	scanner := bufio.NewScanner(bytes.NewReader(content))
	pkgIdx := 0
	inPackageBlock := false
	lineNum := 0

	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if len(line) == 0 || strings.HasPrefix(line, "#") {
			continue
		}

		// If the line is a block header, check if it starts a [[package]] block.
		if strings.HasPrefix(line, "[") {
			inPackageBlock = line == "[[package]]"
			continue
		}
		if !inPackageBlock {
			continue
		}

		// Parse the package name.
		k, v, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(k) != "name" {
			continue
		}
		name := strings.Trim(v, ` "'`)

		// Record the line number if it matches the expected package.
		if name == packageNames[pkgIdx] {
			lineNums[pkgIdx] = lineNum
			pkgIdx++
			inPackageBlock = false // Skip remaining lines in this [[package]] block.
			if pkgIdx == len(packageNames) {
				break
			}
		}
	}

	return lineNums
}

var _ filesystem.Extractor = Extractor{}
