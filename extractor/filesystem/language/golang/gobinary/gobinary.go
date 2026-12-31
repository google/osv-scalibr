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

// Package gobinary extracts packages from buildinfo inside go binaries files.
package gobinary

import (
	"bytes"
	"context"
	"debug/buildinfo"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	gocommon "github.com/google/osv-scalibr/extractor/filesystem/language/golang/common"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this extractor.
	Name = "go/binary"
	// devel is the version of the development binary.
	devel = "(devel)"
)

var (
	// reVersion is a regexp to parse the Go version from the binary content.
	reVersion = regexp.MustCompile(`(\x00|\x{FFFD})(.L)?(?P<version>v?(\d+\.\d+\.\d+[-\w]*[+\w]*))\x00`)
)

// Extractor extracts packages from buildinfo inside go binaries files.
type Extractor struct {

	// Stats is a stats collector for reporting metrics.
	Stats stats.Collector

	// maxFileSizeBytes is the maximum size of a file that can be extracted.
	// If this limit is greater than zero and a file is encountered that is larger
	// than this limit, the file is ignored by returning false for `FileRequired`.
	maxFileSizeBytes int64

	// versionFromBinary enables extracting the module version from the binary content.
	// This operation is expensive because it uses a regexp to parse the binary content.
	versionFromContent bool

	// extractDependencyRelations enables reconstructing the inter-module dependency graph
	// and populating ParentIDs on packages.
	extractDependencyRelations bool
}

// New returns a Go binary extractor.
func New(cfg *cpb.PluginConfig) (filesystem.Extractor, error) {
	e := &Extractor{maxFileSizeBytes: cfg.MaxFileSizeBytes}
	specific := plugin.FindConfig(cfg, func(c *cpb.PluginSpecificConfig) *cpb.GoBinaryConfig { return c.GetGoBinary() })
	e.versionFromContent = specific.GetVersionFromContent()
	e.extractDependencyRelations = specific.GetExtractDependencyRelations()
	return e, nil
}

// Name of the extractor.
func (e *Extractor) Name() string { return Name }

// Version of the extractor.
func (e *Extractor) Version() int { return 0 }

// Requirements of the extractor.
func (e *Extractor) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// FileRequired returns true if the specified file is marked executable.
func (e *Extractor) FileRequired(api filesystem.FileAPI) bool {
	if !filesystem.IsInterestingExecutable(api) {
		return false
	}

	fileinfo, err := api.Stat()
	if err != nil {
		return false
	}

	if e.maxFileSizeBytes > 0 && fileinfo.Size() > e.maxFileSizeBytes {
		e.reportFileRequired(api.Path(), fileinfo.Size(), stats.FileRequiredResultSizeLimitExceeded)
		return false
	}

	e.reportFileRequired(api.Path(), fileinfo.Size(), stats.FileRequiredResultOK)
	return true
}

func (e *Extractor) reportFileRequired(path string, fileSizeBytes int64, result stats.FileRequiredResult) {
	if e.Stats == nil {
		return
	}
	e.Stats.AfterFileRequired(e.Name(), &stats.FileRequiredStats{
		Path:          path,
		Result:        result,
		FileSizeBytes: fileSizeBytes,
	})
}

// Extract returns a list of installed third party dependencies in a Go binary.
func (e *Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	var readerAt io.ReaderAt
	if fileWithReaderAt, ok := input.Reader.(io.ReaderAt); ok {
		readerAt = fileWithReaderAt
	} else {
		buf := bytes.NewBuffer([]byte{})
		_, err := io.Copy(buf, input.Reader)
		if err != nil {
			return inventory.Inventory{}, err
		}
		readerAt = bytes.NewReader(buf.Bytes())
	}

	binfo, err := buildinfo.Read(readerAt)
	if err != nil {
		log.Debugf("error parsing the contents of Go binary (%s) for extraction: %v", input.Path, err)
		e.reportFileExtracted(input.Path, input.Info, err)
		return inventory.Inventory{}, nil
	}

	pkg := e.extractPackagesFromBuildInfo(binfo, input.Path)
	mainPkg := mainModule(binfo, input.Path)
	if mainPkg != nil {
		if mainPkg.Version == devel && e.versionFromContent {
			if version := extractVersionFromConent(input.Reader); version != "" {
				mainPkg.Version = version
			}
		}
		gocommon.SetVersionMetadata(mainPkg)
		pkg = append(pkg, mainPkg)
	}
	if e.extractDependencyRelations {
		edges, err := ExtractDependencyGraph(readerAt, binfo)
		if err != nil {
			log.Warnf("failed to extract dependency graph from Go binary (%s): %v", input.Path, err)
		} else {
			if err := LinkParentIDs(edges, pkg); err != nil {
				log.Warnf("failed to link dependency graph for Go binary (%s): %v", input.Path, err)
			}
		}
	}
	e.reportFileExtracted(input.Path, input.Info, nil)
	return inventory.Inventory{Packages: pkg}, nil
}

func (e *Extractor) reportFileExtracted(path string, fileinfo fs.FileInfo, err error) {
	if e.Stats == nil {
		return
	}
	var fileSizeBytes int64
	if fileinfo != nil {
		fileSizeBytes = fileinfo.Size()
	}
	e.Stats.AfterFileExtracted(e.Name(), &stats.FileExtractedStats{
		Path:          path,
		Result:        filesystem.ExtractorErrorToFileExtractedResult(err),
		FileSizeBytes: fileSizeBytes,
	})
}

// MaxFileSizeBytes returns the maximum size of a file that can be extracted.
func (e *Extractor) MaxFileSizeBytes() int64 {
	return e.maxFileSizeBytes
}

// VersionFromContent returns whether module version extraction
// from binary content is enabled.
func (e *Extractor) VersionFromContent() bool {
	return e.versionFromContent
}

func (e *Extractor) extractPackagesFromBuildInfo(binfo *buildinfo.BuildInfo, filename string) []*extractor.Package {
	res := []*extractor.Package{}

	validatedGoVers, err := validateGoVersion(binfo.GoVersion)
	if err != nil {
		log.Warnf("failed to validate the Go version from buildinfo (%v): %v", binfo, err)
	}
	if validatedGoVers != "" {
		res = append(res, &extractor.Package{
			Name:     "go",
			Version:  validatedGoVers,
			PURLType: purl.TypeGolang,
			Location: extractor.LocationFromPath(filename),
		})
	}

	for _, dep := range binfo.Deps {
		pkg := &extractor.Package{
			Name:     dep.Path,
			Version:  strings.TrimPrefix(dep.Version, "v"),
			PURLType: purl.TypeGolang,
			Location: extractor.LocationFromPath(filename),
		}
		if dep.Replace != nil {
			gocommon.ApplyReplacement(pkg, dep.Replace.Path, dep.Replace.Version)
		} else {
			gocommon.SetVersionMetadata(pkg)
		}
		if pkg.Name == "" {
			continue
		}
		res = append(res, pkg)
	}

	return res
}

func validateGoVersion(vers string) (string, error) {
	if vers == "" {
		return "", errors.New("can't validate empty Go version")
	}

	// The Go version can have multiple parts, in particular for development
	// versions of Go. The actual Go version should be the first part (e.g.
	// 'go1.20-pre3 +a813be86df' -> 'go1.20-pre3')
	goVersion, _, _ := strings.Cut(vers, " ")

	// The Go linker appends an experiment suffix to release versions built
	// with non-default GOEXPERIMENTs (e.g. go1.26.1-X:nodwarf5). It is build
	// metadata rather than part of the release version, so drop it to avoid
	// matching advisories already fixed in the underlying release.
	if release, _, found := strings.Cut(goVersion, "-X:"); found {
		goVersion = release
	}

	// Strip the "go" prefix from the Go version. (e.g. go1.16.3 => 1.16.3)
	res := strings.TrimPrefix(goVersion, "go")
	return res, nil
}

func mainModule(binfo *buildinfo.BuildInfo, filename string) *extractor.Package {
	if binfo.Main.Path == "" {
		return nil
	}
	version := strings.TrimPrefix(binfo.Main.Version, "v")
	return &extractor.Package{
		Name:     binfo.Main.Path,
		Version:  version,
		PURLType: purl.TypeGolang,
		Location: extractor.LocationFromPath(filename),
	}
}

func extractVersionFromConent(reader io.Reader) string {
	buf := bytes.NewBuffer([]byte{})
	if _, err := io.Copy(buf, reader); err != nil {
		return ""
	}
	matches := reVersion.FindSubmatch(buf.Bytes())
	if len(matches) == 0 {
		return ""
	}

	var version string
	for i, name := range reVersion.SubexpNames() {
		if name == "version" {
			version = string(matches[i])
			log.Infof("name: %q, matches[i]: %q", name, matches[i])
		}
	}

	version = strings.TrimPrefix(version, "v")
	return version
}

// LinkParentIDs creates parent-child dependency relationships on the target packages.
func LinkParentIDs(edges []ModuleEdge, pkgs []*extractor.Package) error {
	pkgsByName := make(map[string]*extractor.Package, len(pkgs))
	for _, p := range pkgs {
		pkgsByName[p.Name] = p
	}

	var unlinked int
	for _, edge := range edges {
		fromPkg := pkgsByName[edge.Module]
		toPkg := pkgsByName[edge.DependsOn]
		if fromPkg == nil || toPkg == nil || fromPkg == toPkg {
			unlinked++
			log.Debugf("unable to link dependency edge (%s -> %s): package not found in inventory", edge.Module, edge.DependsOn)
			continue
		}
		parentID, err := fromPkg.RequireID()
		if err != nil {
			return fmt.Errorf("failed to generate ID for %s: %w", fromPkg.Name, err)
		}
		if toPkg.ParentIDs == nil {
			toPkg.ParentIDs = make(map[string]bool)
		}
		toPkg.ParentIDs[parentID] = true
	}
	if unlinked > 0 {
		log.Warnf("could not link %d dependency edge(s) out of %d: package not found in inventory", unlinked, len(edges))
	}
	return nil
}
