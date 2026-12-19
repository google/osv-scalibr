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

package sbomassert

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/CycloneDX/cyclonedx-go"
	gocmp "github.com/google/go-cmp/cmp"
	"github.com/package-url/packageurl-go"
	spdxjson "github.com/spdx/tools-golang/json"
	spdxcommon "github.com/spdx/tools-golang/spdx/v2/common"
	spdx23 "github.com/spdx/tools-golang/spdx/v2/v2_3"

	"github.com/google/osv-scalibr/converter/spdx"

	spb "github.com/google/osv-scalibr/binary/proto/scan_result_go_proto"
)

// CanonicalOptions configures Layer 3 canonical projection behavior.
type CanonicalOptions struct {
	// IgnoreFileChecksums clears all SPDX file SHA-256 checksums in addition to
	// always normalizing the tarball-mode empty file digest.
	IgnoreFileChecksums bool
}

// CanonicalSBOM is a deterministic semantic projection of ScanResult, SPDX 2.3, and CycloneDX outputs.
type CanonicalSBOM struct {
	Packages []CanonicalPackage `json:"packages,omitempty"`
	SPDX     *CanonicalSPDX     `json:"spdx,omitempty"`
	CDX      *CanonicalCDX      `json:"cdx,omitempty"`
}

// CanonicalPackage is the stable semantic projection of a ScanResult package.
type CanonicalPackage struct {
	Name       string               `json:"name"`
	Version    string               `json:"version,omitempty"`
	PURL       string               `json:"purl,omitempty"`
	Plugins    []string             `json:"plugins,omitempty"`
	Locations  []string             `json:"locations,omitempty"`
	VEXSignals []CanonicalVEXSignal `json:"vex_signals,omitempty"`
}

// CanonicalVEXSignal is the stable semantic projection of a PackageExploitabilitySignal.
type CanonicalVEXSignal struct {
	Plugin          string   `json:"plugin"`
	Justification   string   `json:"justification"`
	MatchesAllVulns bool     `json:"matches_all_vulns,omitempty"`
	VulnIDs         []string `json:"vuln_ids,omitempty"`
}

// CanonicalSPDX is the stable semantic projection of an SPDX 2.3 document.
type CanonicalSPDX struct {
	SPDXVersion   string                  `json:"spdx_version"`
	DataLicense   string                  `json:"data_license"`
	Packages      []CanonicalSPDXPackage  `json:"packages"`
	Files         []CanonicalSPDXFile     `json:"files,omitempty"`
	Relationships []CanonicalRelationship `json:"relationships,omitempty"`
}

// CanonicalSPDXPackage is the stable semantic projection of an SPDX package node.
type CanonicalSPDXPackage struct {
	Name             string `json:"name"`
	Version          string `json:"version,omitempty"`
	PURL             string `json:"purl,omitempty"`
	LicenseConcluded string `json:"license_concluded,omitempty"`
	SourceInfo       string `json:"source_info,omitempty"`
}

// CanonicalSPDXFile is the stable semantic projection of an SPDX file node.
type CanonicalSPDXFile struct {
	FileName string `json:"file_name"`
	SHA256   string `json:"sha256,omitempty"`
}

// CanonicalRelationship rewrites SPDX element IDs into semantic (From, Type, To) triples.
type CanonicalRelationship struct {
	From string `json:"from"`
	Type string `json:"type"`
	To   string `json:"to"`
}

// CanonicalCDX is the stable semantic projection of a CycloneDX BOM.
type CanonicalCDX struct {
	BOMFormat   string                  `json:"bom_format"`
	SpecVersion string                  `json:"spec_version"`
	Components  []CanonicalCDXComponent `json:"components"`
}

// CanonicalCDXComponent is the stable semantic projection of a CycloneDX component.
type CanonicalCDXComponent struct {
	Name        string   `json:"name"`
	Version     string   `json:"version,omitempty"`
	PURL        string   `json:"purl,omitempty"`
	Type        string   `json:"type,omitempty"`
	CPE         string   `json:"cpe,omitempty"`
	Occurrences []string `json:"occurrences,omitempty"`
}

var (
	// Matches SCALIBR SequentialIDGenerator IDs: pkg-<32 hex chars>-<counter>.
	sequentialPkgIDRe = regexp.MustCompile(`(pkg-[0-9a-f]{32})-\d+$`)
	// Matches a trailing -<uuid> suffix appended by RandomIDGenerator.
	trailingUUIDRe = regexp.MustCompile(`-[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// StripSequentialID removes concurrency-sensitive sequential counter suffixes or UUIDs from an ID.
func StripSequentialID(id string) string {
	out := sequentialPkgIDRe.ReplaceAllString(id, "$1")
	out = trailingUUIDRe.ReplaceAllString(out, "")
	return out
}

// Canonicalize projects ScanResult and optional SPDX/CycloneDX JSON payloads into a deterministic CanonicalSBOM.
func Canonicalize(res *spb.ScanResult, spdxJSON, cdxJSON []byte, opts CanonicalOptions) (*CanonicalSBOM, error) {
	if res == nil && len(spdxJSON) == 0 && len(cdxJSON) == 0 {
		return nil, errors.New("at least one input (ScanResult, SPDX JSON, or CycloneDX JSON) must be provided")
	}

	out := &CanonicalSBOM{}

	if res != nil {
		pkgs := make([]CanonicalPackage, 0, len(res.GetInventory().GetPackages()))
		for _, pkg := range res.GetInventory().GetPackages() {
			pkgs = append(pkgs, projectPackage(pkg))
		}
		slices.SortFunc(pkgs, compareCanonicalPackages)
		out.Packages = pkgs
	}

	if len(spdxJSON) > 0 {
		cSPDX, err := canonicalizeSPDX(spdxJSON, opts)
		if err != nil {
			return nil, err
		}
		out.SPDX = cSPDX
	}

	if len(cdxJSON) > 0 {
		cCDX, err := canonicalizeCDX(cdxJSON)
		if err != nil {
			return nil, err
		}
		out.CDX = cCDX
	}

	return out, nil
}

// MarshalCanonicalJSON encodes c as deterministic indented JSON with a trailing newline.
func MarshalCanonicalJSON(c *CanonicalSBOM) ([]byte, error) {
	if c == nil {
		return nil, errors.New("canonical SBOM is nil")
	}
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling canonical SBOM: %w", err)
	}
	return append(b, '\n'), nil
}

// DiffCanonical returns a human-readable diff between want and got, or "" if equal.
func DiffCanonical(want, got *CanonicalSBOM) string {
	return gocmp.Diff(want, got)
}

func projectPackage(pkg *spb.Package) CanonicalPackage {
	purlStr := canonicalizePURL(pkg.GetPurl().GetPurl())

	plugins := sortedUniqueStrings(pkg.GetPlugins())
	locations := packageLocations(pkg)

	var signals []CanonicalVEXSignal
	for _, sig := range pkg.GetExploitabilitySignals() {
		cs := CanonicalVEXSignal{
			Plugin:          sig.GetPlugin(),
			Justification:   sig.GetJustification().String(),
			MatchesAllVulns: sig.GetMatchesAllVulns(),
			VulnIDs:         sortedUniqueStrings(sig.GetVulnIdentifiers().GetIdentifiers()),
		}
		signals = append(signals, cs)
	}
	slices.SortFunc(signals, compareCanonicalVEXSignals)

	return CanonicalPackage{
		Name:       pkg.GetName(),
		Version:    pkg.GetVersion(),
		PURL:       purlStr,
		Plugins:    plugins,
		Locations:  locations,
		VEXSignals: signals,
	}
}

func canonicalizeSPDX(spdxJSON []byte, opts CanonicalOptions) (*CanonicalSPDX, error) {
	doc, err := spdxjson.Read(bytes.NewReader(spdxJSON))
	if err != nil {
		return nil, fmt.Errorf("parsing SPDX JSON: %w", err)
	}

	idToSemantic := map[string]string{
		normalizeSPDXID(string(doc.SPDXIdentifier)): "DOCUMENT",
	}

	packages := make([]CanonicalSPDXPackage, 0, len(doc.Packages))
	for _, pkg := range doc.Packages {
		if pkg == nil {
			continue
		}
		purlStr := spdxPackagePURL(pkg)
		id := normalizeSPDXID(string(pkg.PackageSPDXIdentifier))
		if purlStr != "" {
			idToSemantic[id] = purlStr
		} else if pkg.PackageName == "main" {
			idToSemantic[id] = "package:main"
		} else {
			idToSemantic[id] = "package:" + pkg.PackageName + "@" + pkg.PackageVersion
		}

		packages = append(packages, CanonicalSPDXPackage{
			Name:             pkg.PackageName,
			Version:          pkg.PackageVersion,
			PURL:             purlStr,
			LicenseConcluded: pkg.PackageLicenseConcluded,
			SourceInfo:       pkg.PackageSourceInfo,
		})
	}
	slices.SortFunc(packages, func(a, b CanonicalSPDXPackage) int {
		return cmp.Or(
			cmp.Compare(a.PURL, b.PURL),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Version, b.Version),
			cmp.Compare(a.LicenseConcluded, b.LicenseConcluded),
			cmp.Compare(a.SourceInfo, b.SourceInfo),
		)
	})

	files := make([]CanonicalSPDXFile, 0, len(doc.Files))
	for _, f := range doc.Files {
		if f == nil {
			continue
		}
		normName := normalizePath(f.FileName)
		idToSemantic[normalizeSPDXID(string(f.FileSPDXIdentifier))] = "file:" + normName

		sha256Val := ""
		if !opts.IgnoreFileChecksums {
			for _, cs := range f.Checksums {
				if cs.Algorithm == spdxcommon.SHA256 {
					if cs.Value != spdx.EmptyFileDigest {
						sha256Val = cs.Value
					}
					break
				}
			}
		}
		files = append(files, CanonicalSPDXFile{
			FileName: normName,
			SHA256:   sha256Val,
		})
	}
	slices.SortFunc(files, func(a, b CanonicalSPDXFile) int {
		return cmp.Or(
			cmp.Compare(a.FileName, b.FileName),
			cmp.Compare(a.SHA256, b.SHA256),
		)
	})

	seenRel := make(map[CanonicalRelationship]struct{}, len(doc.Relationships))
	rels := make([]CanonicalRelationship, 0, len(doc.Relationships))
	for _, rel := range doc.Relationships {
		if rel == nil {
			continue
		}
		cr := CanonicalRelationship{
			From: resolveSPDXSemanticRef(rel.RefA, idToSemantic),
			Type: rel.Relationship,
			To:   resolveSPDXSemanticRef(rel.RefB, idToSemantic),
		}
		if _, dup := seenRel[cr]; dup {
			continue
		}
		seenRel[cr] = struct{}{}
		rels = append(rels, cr)
	}
	slices.SortFunc(rels, func(a, b CanonicalRelationship) int {
		return cmp.Or(
			cmp.Compare(a.From, b.From),
			cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.To, b.To),
		)
	})

	return &CanonicalSPDX{
		SPDXVersion:   doc.SPDXVersion,
		DataLicense:   doc.DataLicense,
		Packages:      packages,
		Files:         files,
		Relationships: rels,
	}, nil
}

func resolveSPDXSemanticRef(ref spdxcommon.DocElementID, idToSemantic map[string]string) string {
	if ref.SpecialID != "" {
		return ref.SpecialID
	}
	id := normalizeSPDXID(string(ref.ElementRefID))
	if ref.DocumentRefID != "" {
		return "DocumentRef-" + normalizeDocumentID(string(ref.DocumentRefID)) + ":" + StripSequentialID(id)
	}
	if label, ok := idToSemantic[id]; ok {
		return label
	}
	return StripSequentialID(id)
}

func spdxPackagePURL(pkg *spdx23.Package) string {
	for _, ref := range pkg.PackageExternalReferences {
		if ref != nil && ref.RefType == "purl" && ref.Locator != "" {
			return canonicalizePURL(ref.Locator)
		}
	}
	return ""
}

func canonicalizeCDX(cdxJSON []byte) (*CanonicalCDX, error) {
	var bom cyclonedx.BOM
	if err := cyclonedx.NewBOMDecoder(bytes.NewReader(cdxJSON), cyclonedx.BOMFileFormatJSON).Decode(&bom); err != nil {
		return nil, fmt.Errorf("parsing CycloneDX JSON: %w", err)
	}

	var comps []CanonicalCDXComponent
	if bom.Components != nil {
		comps = make([]CanonicalCDXComponent, 0, len(*bom.Components))
		for _, comp := range *bom.Components {
			var occs []string
			if comp.Evidence != nil && comp.Evidence.Occurrences != nil {
				for _, occ := range *comp.Evidence.Occurrences {
					if norm := normalizePath(occ.Location); norm != "" {
						occs = append(occs, norm)
					}
				}
				occs = sortedUniqueStrings(occs)
			}
			comps = append(comps, CanonicalCDXComponent{
				Name:        comp.Name,
				Version:     comp.Version,
				PURL:        canonicalizePURL(comp.PackageURL),
				Type:        string(comp.Type),
				CPE:         comp.CPE,
				Occurrences: occs,
			})
		}
	}
	slices.SortFunc(comps, func(a, b CanonicalCDXComponent) int {
		return cmp.Or(
			cmp.Compare(a.PURL, b.PURL),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Version, b.Version),
			cmp.Compare(a.Type, b.Type),
			cmp.Compare(a.CPE, b.CPE),
			slices.Compare(a.Occurrences, b.Occurrences),
		)
	})

	return &CanonicalCDX{
		BOMFormat:   bom.BOMFormat,
		SpecVersion: bom.SpecVersion.String(),
		Components:  comps,
	}, nil
}

func canonicalizePURL(raw string) string {
	if raw == "" {
		return ""
	}
	parsed, err := packageurl.FromString(raw)
	if err != nil {
		return raw
	}
	return parsed.String()
}

func sortedUniqueStrings(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out)
}

func compareCanonicalVEXSignals(a, b CanonicalVEXSignal) int {
	return cmp.Or(
		cmp.Compare(a.Plugin, b.Plugin),
		cmp.Compare(a.Justification, b.Justification),
		compareBool(a.MatchesAllVulns, b.MatchesAllVulns),
		slices.Compare(a.VulnIDs, b.VulnIDs),
	)
}

func compareCanonicalPackages(a, b CanonicalPackage) int {
	res := cmp.Or(
		cmp.Compare(a.PURL, b.PURL),
		cmp.Compare(a.Name, b.Name),
		cmp.Compare(a.Version, b.Version),
		slices.Compare(a.Plugins, b.Plugins),
		slices.Compare(a.Locations, b.Locations),
		cmp.Compare(len(a.VEXSignals), len(b.VEXSignals)),
	)
	if res != 0 {
		return res
	}
	for i := range a.VEXSignals {
		if r := compareCanonicalVEXSignals(a.VEXSignals[i], b.VEXSignals[i]); r != 0 {
			return r
		}
	}
	return 0
}

func compareBool(a, b bool) int {
	if a == b {
		return 0
	}
	if !a && b {
		return -1
	}
	return 1
}
