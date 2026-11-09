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

// Package converter provides utility functions for converting SCALIBR's scan results to
// standardized inventory formats.
package converter

import (
	"slices"
	"strings"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/google/osv-scalibr/converter/spdx"
	"github.com/google/osv-scalibr/extractor"
	cdxmeta "github.com/google/osv-scalibr/extractor/filesystem/sbom/cdx/metadata"
	spdxmeta "github.com/google/osv-scalibr/extractor/filesystem/sbom/spdx/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/location"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/uuid"
	"github.com/spdx/tools-golang/spdx/v2/v2_3"
)

// ToPURL converts a SCALIBR package structure into a package URL.
//
// Deprecated: use p.PURL() directly
func ToPURL(p *extractor.Package) *purl.PackageURL {
	return p.PURL()
}

// ToSPDX23 converts the SCALIBR scan results into an SPDX v2.3 document.
func ToSPDX23(i inventory.Inventory, c spdx.Config) *v2_3.Document {
	return spdx.ToSPDX23(i, c)
}

// CDXConfig describes custom settings that should be applied to the generated CDX file.
type CDXConfig struct {
	ComponentName    string
	ComponentVersion string
	ComponentType    string
	Authors          []string
	// Timestamp is written as the BOM's creation time. The zero value means
	// the current time.
	Timestamp time.Time
}

// ToCDX converts the SCALIBR scan results into a CycloneDX document.
func ToCDX(i inventory.Inventory, c CDXConfig) *cyclonedx.BOM {
	timestamp := c.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now()
	}
	bom := cyclonedx.NewBOM()
	bom.Metadata = &cyclonedx.Metadata{
		Timestamp: timestamp.UTC().Format("2006-01-02T15:04:05Z"),
		Tools: &cyclonedx.ToolsChoice{
			Components: &[]cyclonedx.Component{
				{
					Type: cyclonedx.ComponentTypeApplication,
					Name: "SCALIBR",
					ExternalReferences: &[]cyclonedx.ExternalReference{
						{
							URL:  "https://github.com/google/osv-scalibr",
							Type: cyclonedx.ERTypeWebsite,
						},
					},
				},
			},
		},
	}
	// the component is optional, but requires a name and type when present
	if c.ComponentName != "" {
		componentType := cyclonedx.ComponentType(c.ComponentType)
		if componentType == "" {
			componentType = cyclonedx.ComponentTypeApplication
		}

		id, err := extractor.GetIDGenerator().GenerateID(c.ComponentName)
		if err != nil {
			log.Warnf("Failed to generate ID for component %q: %v", c.ComponentName, err)
			id = uuid.New().String()
		}
		bom.Metadata.Component = &cyclonedx.Component{
			Name:    c.ComponentName,
			Version: c.ComponentVersion,
			Type:    componentType,
			BOMRef:  id,
		}
	}
	if len(c.Authors) > 0 {
		authors := make([]cyclonedx.OrganizationalContact, 0, len(c.Authors))
		for _, author := range c.Authors {
			authors = append(authors, cyclonedx.OrganizationalContact{
				Name: author,
			})
		}
		bom.Metadata.Authors = &authors
	}

	pkgRefs := make(map[*extractor.Package]string)
	comps := make([]cyclonedx.Component, 0, len(i.Packages))
	for _, pkg := range i.Packages {
		id, err := pkg.GetIDOrGenerate()
		if err != nil {
			log.Warnf("Failed to get or generate ID for package %v: %v", pkg, err)
			continue
		}
		comp := cyclonedx.Component{
			BOMRef:  id,
			Type:    cyclonedx.ComponentTypeLibrary,
			Name:    pkg.Name,
			Version: pkg.Version,
		}
		pkgRefs[pkg] = comp.BOMRef
		if p := pkg.PURL(); p != nil {
			comp.PackageURL = p.String()
		}
		if cpes := extractCPEs(pkg); len(cpes) > 0 {
			comp.CPE = cpes[0]
		}
		// TODO: use the cdx "list" form for licenses when an expression cannot be built,
		//  rather than mirroring the lossy NOASSERTION route spdx takes
		if expr, _ := spdx.LicenseExpression(pkg.Licenses); expr != spdx.NoAssertion {
			comp.Licenses = &cyclonedx.Licenses{{Expression: expr}}
		}
		occ := []cyclonedx.EvidenceOccurrence{}
		occ = appendOccurrenceFromLocation(pkg.Location.Descriptor, occ)
		for _, r := range pkg.Location.Related {
			occ = appendOccurrenceFromLocation(&r, occ)
		}
		if len(occ) > 0 {
			comp.Evidence = &cyclonedx.Evidence{
				Occurrences: &occ,
			}
		}
		comps = append(comps, comp)
	}
	bom.Components = &comps
	bom.Vulnerabilities = buildCDXVulnerabilities(i.PackageVulns, pkgRefs)

	return bom
}

func buildCDXVulnerabilities(vulns []*inventory.PackageVuln, pkgRefs map[*extractor.Package]string) *[]cyclonedx.Vulnerability {
	if len(vulns) == 0 {
		return nil
	}

	cdxVulns := make(map[string]*cyclonedx.Vulnerability)

	for _, pv := range vulns {
		if _, ok := cdxVulns[pv.Vulnerability.GetId()]; !ok {
			// TODO: fill out this data
			cdxVulns[pv.Vulnerability.GetId()] = &cyclonedx.Vulnerability{
				BOMRef: uuid.New().String(),
				ID:     pv.Vulnerability.GetId(),
				// Source:         nil,
				References: buildCDXReferences(pv.Vulnerability),
				Ratings:    buildCDXRatings(pv.Vulnerability),
				// CWEs:           nil,
				Description: pv.Vulnerability.GetSummary(),
				Detail:      pv.Vulnerability.GetDetails(),
				// Recommendation: "",
				// Workaround:     "",
				// ProofOfConcept: nil,
				Advisories: buildCDXAdvisories(pv.Vulnerability),
				Published:  formatDateIfExists(pv.Vulnerability.GetPublished()),
				Updated:    formatDateIfExists(pv.Vulnerability.GetModified()),
				Rejected:   formatDateIfExists(pv.Vulnerability.GetWithdrawn()),
				Credits:    buildCDXCredits(pv.Vulnerability),
				// Tools:          nil,
				// Analysis:       nil,
				Affects: &[]cyclonedx.Affects{},
				// Properties:     nil,
			}
		}

		if ref, ok := pkgRefs[pv.Package]; ok {
			cdxVuln := cdxVulns[pv.Vulnerability.GetId()]

			found := false

			for _, affect := range *cdxVuln.Affects {
				found = affect.Ref == ref

				if found {
					break
				}
			}

			if !found {
				*cdxVuln.Affects = append(*cdxVuln.Affects, cyclonedx.Affects{Ref: ref})
			}
		}
	}

	sliced := make([]cyclonedx.Vulnerability, 0, len(cdxVulns))
	for _, cdxVuln := range cdxVulns {
		sliced = append(sliced, *cdxVuln)
	}

	slices.SortFunc(sliced, func(a, b cyclonedx.Vulnerability) int {
		return strings.Compare(a.ID, b.ID)
	})

	return &sliced
}

func extractCPEs(p *extractor.Package) []string {
	// Only the two SBOM package types support storing CPEs.
	if m, ok := p.Metadata.(*spdxmeta.Metadata); ok {
		return m.CPEs
	}
	if m, ok := p.Metadata.(*cdxmeta.Metadata); ok {
		return m.CPEs
	}
	return nil
}

func appendOccurrenceFromLocation(l *location.Location, occ []cyclonedx.EvidenceOccurrence) []cyclonedx.EvidenceOccurrence {
	if l != nil && l.File != nil {
		occ = append(occ, cyclonedx.EvidenceOccurrence{
			Location: l.File.Path,
		})
	}
	return occ
}
