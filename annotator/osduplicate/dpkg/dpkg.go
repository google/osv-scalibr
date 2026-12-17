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

// Package dpkg implements an annotator for language packages that have already been found in
// DPKG OS packages.
package dpkg

import (
	"context"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"strings"

	"github.com/google/osv-scalibr/annotator"
	"github.com/google/osv-scalibr/annotator/osduplicate"
	"github.com/google/osv-scalibr/common/linux/dpkg"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/vex"
	"github.com/google/osv-scalibr/plugin"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name of the Annotator.
	Name = "vex/os-duplicate/dpkg"
)

// Annotator adds annotations to language packages that have already been found in DPKG OS packages.
type Annotator struct{}

// New returns a new Annotator.
func New(_ *cpb.PluginConfig) (annotator.Annotator, error) { return &Annotator{}, nil }

// Name of the annotator.
func (*Annotator) Name() string { return Name }

// Version of the annotator.
func (*Annotator) Version() int { return 0 }

// Requirements of the annotator.
func (*Annotator) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{OS: plugin.OSLinux}
}

// Annotate adds annotations to language packages that have already been found in DPKG OS packages.
func (a *Annotator) Annotate(ctx context.Context, input *annotator.ScanInput, results *inventory.Inventory) error {
	locationToPKGs := osduplicate.BuildLocationToPKGsMap(results, input.ScanRoot)

	it, err := dpkg.NewListFilePathIterator(input.ScanRoot.FS)
	if err != nil {
		return fmt.Errorf("failed to create dpkg file iterator: %w", err)
	}
	defer it.Close()

	aptCache, err := extractAptCache(input.ScanRoot)
	isAptCacheEmpty := errors.Is(err, ErrMissingAptCache)
	if err != nil && !isAptCacheEmpty {
		return fmt.Errorf("failed to read the apt cache folder: %w", err)
	}

	errs := []error{}
	for {
		// Return if canceled or exceeding deadline.
		if err := ctx.Err(); err != nil {
			errs = append(errs, fmt.Errorf("%s halted at %q because of context error: %w", a.Name(), input.ScanRoot.Path, err))
			break
		}

		filePath, err := it.Next(ctx)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				errs = append(errs, err)
			}
			break
		}

		// Skip packages not listed in any matched apt Packages index when the
		// cache is present. Official components such as universe are included;
		// when the cache is missing we annotate every dpkg-owned path.
		pkgName := trimExtension(it.Name())
		if !isAptCacheEmpty && !aptCache.isFromOSRepo(pkgName) {
			it.Skip()
			continue
		}

		// Remove leading '/' since SCALIBR fs paths don't include that.
		pkgs := locationToPKGs[strings.TrimPrefix(filePath, "/")]

		for _, pkg := range pkgs {
			pkg.ExploitabilitySignals = append(pkg.ExploitabilitySignals, &vex.PackageExploitabilitySignal{
				Plugin: Name,
				// TODO(b/425890695): This exclusion doesn't quite match the use case here: The component
				// is present but already tracked by another Extractor (os/dpkg). We should consider
				// introducing a new type to better describe these cases.
				Justification:   vex.ComponentNotPresent,
				MatchesAllVulns: true,
			})
		}
	}

	return errors.Join(errs...)
}

func trimExtension(filename string) string {
	return strings.TrimSuffix(filename, filepath.Ext(filename))
}
