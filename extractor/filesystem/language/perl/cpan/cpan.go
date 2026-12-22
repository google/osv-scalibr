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

// Package cpan extracts META.json files from installed Perl packages installed through CPAN.
package cpan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/units"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"
	"go.yaml.in/yaml/v3"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this extractor.
	Name = "perl/cpan"

	// defaultMaxFileSizeBytes is the maximum file size an extractor will unmarshal.
	// If Extract gets a bigger file, it will return an error.
	defaultMaxFileSizeBytes = 30 * units.MiB
)

// Extractor extracts CPAN package info from META.json files.
type Extractor struct {
	stats            stats.Collector
	maxFileSizeBytes int64
}

// New returns a perl cpan extractor.
func New(cfg *cpb.PluginConfig) (filesystem.Extractor, error) {
	maxFileSizeBytes := defaultMaxFileSizeBytes
	if cfg.GetMaxFileSizeBytes() > 0 {
		maxFileSizeBytes = cfg.GetMaxFileSizeBytes()
	}

	specific := plugin.FindConfig(cfg, func(c *cpb.PluginSpecificConfig) *cpb.PerlCPANConfig { return c.GetCpan() })
	if specific.GetMaxFileSizeBytes() > 0 {
		maxFileSizeBytes = specific.GetMaxFileSizeBytes()
	}

	return &Extractor{maxFileSizeBytes: maxFileSizeBytes}, nil
}

// Name of the extractor
func (e Extractor) Name() string { return Name }

// Version of the extractor
func (e Extractor) Version() int { return 0 }

// Requirements of the extractor.
func (e Extractor) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// FileRequired return true if the specified file matched the META.json file pattern.
func (e Extractor) FileRequired(api filesystem.FileAPI) bool {
	path := api.Path()
	if filepath.Base(path) != "META.json" && filepath.Base(path) != "META.yml" {
		return false
	}

	// This path slices can be used to determine CPAN package paths. It will both cover for packages installed through cpan and cpanm (/.cpan/ and /.cpanm/ respectively)
	if !(strings.Contains(path, "/.cpan")) {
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
	if e.stats == nil {
		return
	}
	e.stats.AfterFileRequired(e.Name(), &stats.FileRequiredStats{
		Path:          path,
		Result:        result,
		FileSizeBytes: fileSizeBytes,
	})
}

// Extract extracts from legacy META.yml file only when its newer counterpart META.json is not present.
// If both are present, extract only from META.json to avoid duplicates (ref: https://metacpan.org/pod/CPAN::Meta::Spec#SERIALIZATION)
func (e Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	var pkgs []*extractor.Package
	var err error
	if shouldSkipYMLIfJSONIsPresent(input) {
		return inventory.Inventory{}, nil
	}
	if strings.HasSuffix(input.Path, ".yml") {
		pkgs, err = e.extractFromYMLInput(ctx, input)
	} else {
		pkgs, err = e.extractFromJSONInput(ctx, input)
	}
	if e.stats != nil {
		var fileSizeBytes int64
		if input.Info != nil {
			fileSizeBytes = input.Info.Size()
		}
		e.stats.AfterFileExtracted(e.Name(), &stats.FileExtractedStats{
			Path:          input.Path,
			Result:        filesystem.ExtractorErrorToFileExtractedResult(err),
			FileSizeBytes: fileSizeBytes,
		})
	}
	return inventory.Inventory{Packages: pkgs}, err
}

// Some packages have only META.json and some of them have only META.yml
func shouldSkipYMLIfJSONIsPresent(input *filesystem.ScanInput) bool {
	basePath, isYml := strings.CutSuffix(input.Path, ".yml")
	if !isYml {
		return false
	}
	_, err := input.FS.Stat(basePath + ".json")
	return err == nil
}

// MetaJSON structure for parsing META.json file
type MetaJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// MetaYML structure for parsing META.yml file for older versions
type MetaYML struct {
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
}

func (e Extractor) extractFromYMLInput(ctx context.Context, input *filesystem.ScanInput) ([]*extractor.Package, error) {
	metaYML := MetaYML{}
	dec := yaml.NewDecoder(input.Reader)
	if err := dec.Decode(&metaYML); err != nil {
		return nil, fmt.Errorf("failed to yml decode: %w", err)
	}
	packages := []*extractor.Package{}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%s halted due to context error: %w", e.Name(), err)
	}

	if metaYML.Name != "" && metaYML.Version != "" {
		pkg := &extractor.Package{
			Name:     metaYML.Name,
			Version:  metaYML.Version,
			PURLType: purl.TypeCPAN,
			Location: extractor.LocationFromPath(input.Path),
		}
		packages = append(packages, pkg)
	}
	return packages, nil
}

func (e Extractor) extractFromJSONInput(ctx context.Context, input *filesystem.ScanInput) ([]*extractor.Package, error) {
	var parsedMETAFile *MetaJSON
	packages := []*extractor.Package{}

	err := json.NewDecoder(input.Reader).Decode(&parsedMETAFile)

	if err != nil {
		return nil, fmt.Errorf("could not extract: %w", err)
	}

	if parsedMETAFile == nil {
		return nil, errors.New("could not extract: decoded null JSON value")
	}

	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%s halted due to context error: %w", e.Name(), err)
	}

	if parsedMETAFile.Name != "" && parsedMETAFile.Version != "" {
		pkg := &extractor.Package{
			Name:     parsedMETAFile.Name,
			Version:  parsedMETAFile.Version,
			PURLType: purl.TypeCPAN,
			Location: extractor.LocationFromPath(input.Path),
		}
		packages = append(packages, pkg)
	}
	return packages, nil
}
