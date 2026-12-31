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

// Package nix extracts packages from the Nix store directory.
package nix

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	nixmeta "github.com/google/osv-scalibr/extractor/filesystem/os/nix/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/os/osrelease"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this extractor.
	Name = "os/nix"
)

// Extractor extracts packages from the nix store directory.
type Extractor struct {
	// visitedDir tracks already visited directories.
	visitedDir map[string]bool
}

// New returns a new instance of the extractor.
func New(_ *cpb.PluginConfig) (filesystem.Extractor, error) {
	return &Extractor{
		visitedDir: make(map[string]bool),
	}, nil
}

// Name of the extractor.
func (e *Extractor) Name() string { return Name }

// Version of the extractor.
func (e *Extractor) Version() int { return 0 }

// Requirements of the extractor.
func (e *Extractor) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// FileRequired returns true if a given path corresponds to a unique, unprocessed
// directory under the nixStoreDir path.
func (e *Extractor) FileRequired(api filesystem.FileAPI) bool {
	path := api.Path()

	if !strings.HasPrefix(path, "nix/store/") {
		return false
	}

	pathParts := strings.Split(path, "/")
	if len(pathParts) <= 3 {
		return false
	}

	// e.g.
	// path: nix/store/1ddf3x30m0z6kknmrmapsc7liz8npi1w-perl-5.38.2/bin/ptar
	// uniquePath: 1ddf3x30m0z6kknmrmapsc7liz8npi1w-perl-5.38.2
	uniquePath := pathParts[2]

	// Optimization note: In case this plugin becomes too heavy in terms of CPU
	// or memory, consider optimizing by storing only the last processed
	// package name as a string, assuming files are walked using DFS.

	// Check if the uniquePath has already been processed
	if _, exists := e.visitedDir[uniquePath]; exists {
		return false
	}

	e.visitedDir[uniquePath] = true

	return true
}

var (
	storePathRegex = regexp.MustCompile(`^([a-zA-Z0-9]{32})-(.+)$`)
	// The version starts after the first dash that isn't followed by a letter,
	// as in Nix's builtins.parseDrvName:
	// https://nix.dev/manual/nix/latest/language/builtins.html#builtins-parseDrvName
	drvNameRegex = regexp.MustCompile(`^(.+?)-([^a-zA-Z].*)$`)
	// Store paths of outputs other than "out" end in the name of the output,
	// e.g. openssl-3.0.13-bin.
	outputRegex = regexp.MustCompile(`^(.+)-([a-zA-Z_]+)$`)
)

// Extract extracts packages from the filenames of the directories in the nix
// store path.
func (e *Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	// Check for cancellation or timeout.
	if err := ctx.Err(); err != nil {
		return inventory.Inventory{}, fmt.Errorf("%s halted due to context error: %w", e.Name(), err)
	}

	m, err := osrelease.GetOSRelease(input.FS)
	if err != nil {
		log.Errorf("osrelease.GetOSRelease(): %v", err)
	}

	pkgs := strings.Split(input.Path, "/")[2]

	pkgHash, pkgName, pkgVersion, pkgOutput, ok := parseStorePath(pkgs)
	if !ok {
		return inventory.Inventory{}, nil
	}

	p := &extractor.Package{
		Name:     pkgName,
		Version:  pkgVersion,
		PURLType: purl.TypeNix,
		Metadata: &nixmeta.Metadata{
			PackageName:       pkgName,
			PackageVersion:    pkgVersion,
			PackageHash:       pkgHash,
			PackageOutput:     pkgOutput,
			OSID:              m["ID"],
			OSVersionCodename: m["VERSION_CODENAME"],
			OSVersionID:       m["VERSION_ID"],
		},
		Location: extractor.LocationFromPath(input.Path),
	}

	return inventory.Inventory{Packages: []*extractor.Package{p}}, nil
}

// parseStorePath splits the name of a store directory into its parts, or
// returns ok=false if it doesn't contain a version.
func parseStorePath(dir string) (hash, name, version, output string, ok bool) {
	m := storePathRegex.FindStringSubmatch(dir)
	if m == nil {
		return "", "", "", "", false
	}
	hash = m[1]
	m = drvNameRegex.FindStringSubmatch(m[2])
	if m == nil {
		return "", "", "", "", false
	}
	name, version = m[1], m[2]
	if m := outputRegex.FindStringSubmatch(version); m != nil {
		version, output = m[1], m[2]
	}
	// Snapshots are versioned unstable-YYYY-MM-DD.
	if n, found := strings.CutSuffix(name, "-unstable"); found {
		name, version = n, "unstable-"+version
	}
	return hash, name, version, output, true
}
