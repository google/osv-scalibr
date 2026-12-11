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

// Package sbomassert provides a 3-layer assertion and canonicalization engine
// for verifying SCALIBR ScanResult protos alongside SPDX 2.3 and CycloneDX
// SBOM outputs.
package sbomassert

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/CycloneDX/cyclonedx-go"
	gocmp "github.com/google/go-cmp/cmp"
	"github.com/package-url/packageurl-go"
	spdxjson "github.com/spdx/tools-golang/json"
	spdxcommon "github.com/spdx/tools-golang/spdx/v2/common"
	spdx23 "github.com/spdx/tools-golang/spdx/v2/v2_3"

	spb "github.com/google/osv-scalibr/binary/proto/scan_result_go_proto"
)

// PackageMatcher declaratively selects packages in a ScanResult.
// Every non-empty field must match (logical AND). An all-empty matcher is rejected.
type PackageMatcher struct {
	Name           string
	Version        string
	VersionPrefix  string
	PURL           string
	PURLPrefix     string
	PURLType       string
	Plugin         string
	Location       string
	LocationSuffix string
}

// IsEmpty reports whether all matcher criteria are unset.
func (m PackageMatcher) IsEmpty() bool {
	return m.Name == "" &&
		m.Version == "" &&
		m.VersionPrefix == "" &&
		m.PURL == "" &&
		m.PURLPrefix == "" &&
		m.PURLType == "" &&
		m.Plugin == "" &&
		m.Location == "" &&
		m.LocationSuffix == ""
}

// Matches reports whether pkg satisfies every non-empty field of m.
func (m PackageMatcher) Matches(pkg *spb.Package) bool {
	if pkg == nil || m.IsEmpty() {
		return false
	}
	if m.Name != "" && pkg.GetName() != m.Name {
		return false
	}
	if m.Version != "" && pkg.GetVersion() != m.Version {
		return false
	}
	if m.VersionPrefix != "" && !strings.HasPrefix(pkg.GetVersion(), m.VersionPrefix) {
		return false
	}
	purlStr := pkg.GetPurl().GetPurl()
	if m.PURL != "" && purlStr != m.PURL {
		return false
	}
	if m.PURLPrefix != "" && !strings.HasPrefix(purlStr, m.PURLPrefix) {
		return false
	}
	if m.PURLType != "" && pkg.GetPurl().GetType() != m.PURLType {
		return false
	}
	if m.Plugin != "" && !slices.Contains(pkg.GetPlugins(), m.Plugin) {
		return false
	}
	if m.Location != "" || m.LocationSuffix != "" {
		locs := packageLocations(pkg)
		if m.Location != "" {
			wantLoc := normalizePath(m.Location)
			if !slices.Contains(locs, wantLoc) {
				return false
			}
		}
		if m.LocationSuffix != "" {
			wantSuffix := normalizePath(m.LocationSuffix)
			matchedSuffix := false
			for _, loc := range locs {
				if strings.HasSuffix(loc, wantSuffix) {
					matchedSuffix = true
					break
				}
			}
			if !matchedSuffix {
				return false
			}
		}
	}
	return true
}

// String returns a concise human-readable representation of m.
func (m PackageMatcher) String() string {
	var parts []string
	if m.Name != "" {
		parts = append(parts, fmt.Sprintf("name=%q", m.Name))
	}
	if m.Version != "" {
		parts = append(parts, fmt.Sprintf("version=%q", m.Version))
	}
	if m.VersionPrefix != "" {
		parts = append(parts, fmt.Sprintf("version_prefix=%q", m.VersionPrefix))
	}
	if m.PURL != "" {
		parts = append(parts, fmt.Sprintf("purl=%q", m.PURL))
	}
	if m.PURLPrefix != "" {
		parts = append(parts, fmt.Sprintf("purl_prefix=%q", m.PURLPrefix))
	}
	if m.PURLType != "" {
		parts = append(parts, fmt.Sprintf("purl_type=%q", m.PURLType))
	}
	if m.Plugin != "" {
		parts = append(parts, fmt.Sprintf("plugin=%q", m.Plugin))
	}
	if m.Location != "" {
		parts = append(parts, fmt.Sprintf("location=%q", m.Location))
	}
	if m.LocationSuffix != "" {
		parts = append(parts, fmt.Sprintf("location_suffix=%q", m.LocationSuffix))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// VEXExpectation asserts the presence or absence of an ExploitabilitySignal
// on packages matching Package in a ScanResult.
type VEXExpectation struct {
	Package         PackageMatcher
	Plugin          string
	Justification   spb.VexJustification
	MatchesAllVulns *bool
}

func (v VEXExpectation) matchesSignal(sig *spb.PackageExploitabilitySignal) bool {
	if sig == nil {
		return false
	}
	if v.Plugin != "" && sig.GetPlugin() != v.Plugin {
		return false
	}
	if v.Justification != spb.VexJustification_VEX_JUSTIFICATION_UNSPECIFIED && sig.GetJustification() != v.Justification {
		return false
	}
	if v.MatchesAllVulns != nil && sig.GetMatchesAllVulns() != *v.MatchesAllVulns {
		return false
	}
	return true
}

// Expectations defines Layer 1 declarative invariants evaluated against a ScanResult.
type Expectations struct {
	RequireScanSucceeded bool
	RequiredPlugins      []string
	MustContain          []PackageMatcher
	MustNotContain       []PackageMatcher
	MustHaveVEXSignal    []VEXExpectation
	// MustNotHaveVEXSignal verifies that at least one package matches Package
	// and none of the matching packages carry a matching ExploitabilitySignal.
	MustNotHaveVEXSignal []VEXExpectation
	MinPackages          int
	MaxPackages          int
	MaxScanDurationMs    int64
}

// CrossModeParityOptions configures live-vs-tarball ScanResult parity checks.
type CrossModeParityOptions struct {
	IgnorePlugins   []string
	IgnoreVEX       bool
	IgnoreLocations bool
}

type pkgKey struct {
	PURL    string
	Name    string
	Version string
}

var validSPDXIDRe = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)

func (k pkgKey) String() string {
	return fmt.Sprintf("(purl=%q, name=%q, version=%q)", k.PURL, k.Name, k.Version)
}

// CheckExpectations evaluates Layer 1 declarative invariants against res.
// VEX ExploitabilitySignals are verified here on ScanResult because SCALIBR's
// SPDX 2.3 and CycloneDX converters do not serialize ExploitabilitySignals.
func CheckExpectations(res *spb.ScanResult, exp Expectations) error {
	if res == nil {
		return errors.New("scan result is nil")
	}

	var errs []error
	if exp.RequireScanSucceeded {
		if got := res.GetStatus().GetStatus(); got != spb.ScanStatus_SUCCEEDED {
			errs = append(errs, fmt.Errorf("scan status = %v (reason: %q), want SUCCEEDED", got, res.GetStatus().GetFailureReason()))
		}
		for _, ps := range res.GetPluginStatus() {
			if got := ps.GetStatus().GetStatus(); got != spb.ScanStatus_SUCCEEDED {
				errs = append(errs, fmt.Errorf("plugin %q status = %v (reason: %q), want SUCCEEDED", ps.GetName(), got, ps.GetStatus().GetFailureReason()))
			}
		}
	}

	if len(exp.RequiredPlugins) > 0 {
		pluginStatuses := make(map[string]spb.ScanStatus_ScanStatusEnum, len(res.GetPluginStatus()))
		for _, ps := range res.GetPluginStatus() {
			pluginStatuses[ps.GetName()] = ps.GetStatus().GetStatus()
		}
		for _, req := range exp.RequiredPlugins {
			st, ok := pluginStatuses[req]
			if !ok {
				errs = append(errs, fmt.Errorf("required plugin %q missing from plugin_status", req))
			} else if st != spb.ScanStatus_SUCCEEDED {
				errs = append(errs, fmt.Errorf("required plugin %q status = %v, want SUCCEEDED", req, st))
			}
		}
	}

	pkgs := res.GetInventory().GetPackages()
	if exp.MinPackages > 0 && len(pkgs) < exp.MinPackages {
		errs = append(errs, fmt.Errorf("package count = %d, want >= %d", len(pkgs), exp.MinPackages))
	}
	if exp.MaxPackages > 0 && len(pkgs) > exp.MaxPackages {
		errs = append(errs, fmt.Errorf("package count = %d, want <= %d", len(pkgs), exp.MaxPackages))
	}

	if exp.MaxScanDurationMs > 0 {
		if res.GetStartTime() == nil || res.GetEndTime() == nil {
			errs = append(errs, errors.New("start_time and end_time must be set when max_scan_duration_ms is configured"))
		} else {
			dur := res.GetEndTime().AsTime().Sub(res.GetStartTime().AsTime())
			maxDur := time.Duration(exp.MaxScanDurationMs) * time.Millisecond
			if dur < 0 {
				errs = append(errs, fmt.Errorf("scan duration = %v is negative", dur))
			} else if dur > maxDur {
				errs = append(errs, fmt.Errorf("scan duration = %v, want <= %v", dur, maxDur))
			}
		}
	}

	for i, m := range exp.MustContain {
		if m.IsEmpty() {
			errs = append(errs, fmt.Errorf("must_contain[%d]: empty package matcher", i))
			continue
		}
		if len(matchingPackages(pkgs, m)) == 0 {
			errs = append(errs, fmt.Errorf("must_contain[%d]: no package matched %s", i, m))
		}
	}

	for i, m := range exp.MustNotContain {
		if m.IsEmpty() {
			errs = append(errs, fmt.Errorf("must_not_contain[%d]: empty package matcher", i))
			continue
		}
		if matched := matchingPackages(pkgs, m); len(matched) > 0 {
			errs = append(errs, fmt.Errorf("must_not_contain[%d]: matched %d unexpected package(s) for %s (first: %s@%s)", i, len(matched), m, matched[0].GetName(), matched[0].GetVersion()))
		}
	}

	for i, ve := range exp.MustHaveVEXSignal {
		if ve.Package.IsEmpty() {
			errs = append(errs, fmt.Errorf("must_have_vex_signal[%d]: empty package matcher", i))
			continue
		}
		matched := matchingPackages(pkgs, ve.Package)
		if len(matched) == 0 {
			errs = append(errs, fmt.Errorf("must_have_vex_signal[%d]: no package matched %s", i, ve.Package))
			continue
		}
		hasSignal := false
		for _, pkg := range matched {
			for _, sig := range pkg.GetExploitabilitySignals() {
				if ve.matchesSignal(sig) {
					hasSignal = true
					break
				}
			}
			if hasSignal {
				break
			}
		}
		if !hasSignal {
			errs = append(errs, fmt.Errorf("must_have_vex_signal[%d]: package %s missing expected VEX signal (plugin=%q, justification=%v)", i, ve.Package, ve.Plugin, ve.Justification))
		}
	}

	for i, ve := range exp.MustNotHaveVEXSignal {
		if ve.Package.IsEmpty() {
			errs = append(errs, fmt.Errorf("must_not_have_vex_signal[%d]: empty package matcher", i))
			continue
		}
		matched := matchingPackages(pkgs, ve.Package)
		if len(matched) == 0 {
			errs = append(errs, fmt.Errorf("must_not_have_vex_signal[%d]: no package matched %s", i, ve.Package))
			continue
		}
		for _, pkg := range matched {
			for _, sig := range pkg.GetExploitabilitySignals() {
				if ve.matchesSignal(sig) {
					errs = append(errs, fmt.Errorf("must_not_have_vex_signal[%d]: package %s@%s has unexpected VEX signal (plugin=%q, justification=%v)", i, pkg.GetName(), pkg.GetVersion(), sig.GetPlugin(), sig.GetJustification()))
					break
				}
			}
		}
	}

	return errors.Join(errs...)
}

// AssertCrossModeParity checks that live and tarball scans report equivalent package multisets.
func AssertCrossModeParity(live, tarball *spb.ScanResult, opts CrossModeParityOptions) error {
	if live == nil {
		return errors.New("live scan result is nil")
	}
	if tarball == nil {
		return errors.New("tarball scan result is nil")
	}

	ignored := make(map[string]struct{}, len(opts.IgnorePlugins))
	for _, p := range opts.IgnorePlugins {
		ignored[p] = struct{}{}
	}

	livePkgs := projectPackagesForParity(live.GetInventory().GetPackages(), ignored, opts)
	tarballPkgs := projectPackagesForParity(tarball.GetInventory().GetPackages(), ignored, opts)

	if diff := gocmp.Diff(livePkgs, tarballPkgs); diff != "" {
		return fmt.Errorf("cross-mode parity mismatch (-live +tarball):\n%s", diff)
	}
	return nil
}

// CheckSBOMFormats validates Layer 2 SPDX 2.3 JSON, CycloneDX JSON, PURL syntax,
// SPDX relationship graph integrity, and ScanResult <-> SPDX <-> CycloneDX multiset parity.
func CheckSBOMFormats(res *spb.ScanResult, spdxJSON, cdxJSON []byte) error {
	if res == nil {
		return errors.New("scan result is nil")
	}
	if len(spdxJSON) == 0 && len(cdxJSON) == 0 {
		return errors.New("at least one SBOM payload (SPDX or CycloneDX) must be provided")
	}

	var errs []error

	// Validate every PURL emitted on ScanResult packages.
	for i, pkg := range res.GetInventory().GetPackages() {
		raw := pkg.GetPurl().GetPurl()
		if raw == "" {
			continue
		}
		if _, err := packageurl.FromString(raw); err != nil {
			errs = append(errs, fmt.Errorf("scan result package[%d] (%s@%s) has invalid PURL %q: %w", i, pkg.GetName(), pkg.GetVersion(), raw, err))
		}
	}

	var spdxMultiset map[pkgKey]int
	if len(spdxJSON) > 0 {
		ms, err := checkSPDXFormat(res, spdxJSON)
		if err != nil {
			errs = append(errs, err)
		} else {
			spdxMultiset = ms
		}
	}

	var cdxPURLMultiset map[pkgKey]int
	if len(cdxJSON) > 0 {
		ms, err := checkCDXFormat(res, cdxJSON)
		if err != nil {
			errs = append(errs, err)
		} else {
			cdxPURLMultiset = ms
		}
	}

	if spdxMultiset != nil && cdxPURLMultiset != nil {
		if err := compareMultisets("SPDX", spdxMultiset, "CycloneDX", cdxPURLMultiset); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func checkSPDXFormat(res *spb.ScanResult, spdxJSON []byte) (map[pkgKey]int, error) {
	var header struct {
		SPDXVersion string `json:"spdxVersion"`
	}
	if err := json.Unmarshal(spdxJSON, &header); err != nil {
		return nil, fmt.Errorf("parsing SPDX JSON header: %w", err)
	}
	if header.SPDXVersion != spdx23.Version {
		return nil, fmt.Errorf("invalid SPDX spdxVersion = %q, want %q", header.SPDXVersion, spdx23.Version)
	}

	doc, err := spdxjson.Read(bytes.NewReader(spdxJSON))
	if err != nil {
		return nil, fmt.Errorf("parsing SPDX JSON: %w", err)
	}

	var errs []error
	if doc.SPDXVersion != spdx23.Version {
		errs = append(errs, fmt.Errorf("invalid SPDX spdxVersion = %q, want %q", doc.SPDXVersion, spdx23.Version))
	}
	if doc.DataLicense != spdx23.DataLicense {
		errs = append(errs, fmt.Errorf("invalid SPDX dataLicense = %q, want %q", doc.DataLicense, spdx23.DataLicense))
	}
	docID := normalizeSPDXID(string(doc.SPDXIdentifier))
	if docID != "DOCUMENT" {
		errs = append(errs, fmt.Errorf("invalid SPDX SPDXID = %q, want %q", doc.SPDXIdentifier, "DOCUMENT"))
	}
	if doc.DocumentName == "" {
		errs = append(errs, errors.New("missing SPDX document name"))
	}
	if doc.DocumentNamespace == "" {
		errs = append(errs, errors.New("missing SPDX documentNamespace"))
	}
	if doc.CreationInfo == nil {
		errs = append(errs, errors.New("missing SPDX creationInfo"))
	} else {
		if doc.CreationInfo.Created == "" {
			errs = append(errs, errors.New("missing SPDX creationInfo.created"))
		} else if _, err := time.Parse(time.RFC3339, doc.CreationInfo.Created); err != nil {
			errs = append(errs, fmt.Errorf("invalid SPDX creationInfo.created %q (not RFC3339): %w", doc.CreationInfo.Created, err))
		}
		if len(doc.CreationInfo.Creators) == 0 {
			errs = append(errs, errors.New("missing SPDX creationInfo.creators"))
		}
	}

	definedIDs := map[string]bool{docID: true}
	extDocs := make(map[string]bool, len(doc.ExternalDocumentReferences))
	for _, ref := range doc.ExternalDocumentReferences {
		extDocs[normalizeDocumentID(string(ref.DocumentRefID))] = true
	}

	pkgPURLByID := make(map[string]string, len(doc.Packages))

	for i, pkg := range doc.Packages {
		if pkg == nil {
			errs = append(errs, fmt.Errorf("nil SPDX packages[%d]", i))
			continue
		}
		id := normalizeSPDXID(string(pkg.PackageSPDXIdentifier))
		if id == "" || !validSPDXIDRe.MatchString(id) {
			errs = append(errs, fmt.Errorf("invalid SPDXID %q on SPDX packages[%d] (%q)", pkg.PackageSPDXIdentifier, i, pkg.PackageName))
		} else if definedIDs[id] {
			errs = append(errs, fmt.Errorf("duplicate SPDX SPDXID %q", id))
		} else {
			definedIDs[id] = true
		}
		if pkg.PackageName == "" {
			errs = append(errs, fmt.Errorf("empty name on SPDX packages[%d] (SPDXID=%q)", i, id))
		}
		for _, extRef := range pkg.PackageExternalReferences {
			if extRef == nil || extRef.RefType != "purl" {
				continue
			}
			parsed, err := packageurl.FromString(extRef.Locator)
			if err != nil {
				errs = append(errs, fmt.Errorf("invalid PURL %q on SPDX package %q: %w", extRef.Locator, pkg.PackageName, err))
				continue
			}
			pkgPURLByID[id] = parsed.String()
		}
	}

	for i, f := range doc.Files {
		if f == nil {
			errs = append(errs, fmt.Errorf("nil SPDX files[%d]", i))
			continue
		}
		id := normalizeSPDXID(string(f.FileSPDXIdentifier))
		if id == "" || !validSPDXIDRe.MatchString(id) {
			errs = append(errs, fmt.Errorf("invalid SPDXID %q on SPDX files[%d] (%q)", f.FileSPDXIdentifier, i, f.FileName))
		} else if definedIDs[id] {
			errs = append(errs, fmt.Errorf("duplicate SPDX file SPDXID %q", id))
		} else {
			definedIDs[id] = true
		}
	}

	for _, s := range doc.Snippets {
		id := normalizeSPDXID(string(s.SnippetSPDXIdentifier))
		if id != "" {
			definedIDs[id] = true
		}
	}

	// Track SPDX relationship graph integrity and identify synthetic/source-ancestor nodes.
	hasDocumentDescribes := false
	containsTargets := make(map[string]bool)
	descendantTargets := make(map[string]bool)

	for i, rel := range doc.Relationships {
		if rel == nil {
			errs = append(errs, fmt.Errorf("nil SPDX relationships[%d]", i))
			continue
		}
		if rel.Relationship == "" {
			errs = append(errs, fmt.Errorf("empty relationshipType on SPDX relationships[%d]", i))
		}
		if err := checkSPDXDocElementRef(rel.RefA, definedIDs, extDocs); err != nil {
			errs = append(errs, fmt.Errorf("invalid SPDX relationships[%d] (%s) RefA: %w", i, rel.Relationship, err))
		}
		if err := checkSPDXDocElementRef(rel.RefB, definedIDs, extDocs); err != nil {
			errs = append(errs, fmt.Errorf("invalid SPDX relationships[%d] (%s) RefB: %w", i, rel.Relationship, err))
		}

		refAID := normalizeSPDXID(string(rel.RefA.ElementRefID))
		refBID := normalizeSPDXID(string(rel.RefB.ElementRefID))
		if rel.Relationship == "DESCRIBES" && rel.RefA.DocumentRefID == "" && refAID == docID {
			hasDocumentDescribes = true
		}
		if rel.RefB.DocumentRefID == "" && refBID != "" {
			if rel.Relationship == "CONTAINS" {
				containsTargets[refBID] = true
			}
			if rel.Relationship == "DESCENDANT_OF" {
				descendantTargets[refBID] = true
			}
		}
	}
	if !hasDocumentDescribes {
		errs = append(errs, errors.New("missing DESCRIBES relationship from SPDXRef-DOCUMENT"))
	}

	// Build SPDX package multiset (excluding synthetic root "main" package and
	// upstream source-code packages linked solely via DESCENDANT_OF).
	actualSPDX := make(map[pkgKey]int)
	for _, pkg := range doc.Packages {
		if pkg == nil {
			continue
		}
		id := normalizeSPDXID(string(pkg.PackageSPDXIdentifier))
		purlStr, hasPURL := pkgPURLByID[id]
		if !hasPURL && pkg.PackageName == "main" {
			continue
		}
		if descendantTargets[id] && !containsTargets[id] {
			continue
		}
		if !hasPURL {
			errs = append(errs, fmt.Errorf("missing purl externalRef on SPDX package %q (SPDXID=%q)", pkg.PackageName, id))
			continue
		}
		key := pkgKey{
			PURL:    purlStr,
			Name:    pkg.PackageName,
			Version: pkg.PackageVersion,
		}
		actualSPDX[key]++
	}

	// Build expected SPDX multiset from ScanResult packages with valid PURLs.
	// SCALIBR's spdx.ToSPDX23 emits PackageName=purl.Name and PackageVersion=purl.Version.
	wantSPDX := make(map[pkgKey]int)
	for _, pkg := range res.GetInventory().GetPackages() {
		rawPURL := pkg.GetPurl().GetPurl()
		if rawPURL == "" {
			continue
		}
		parsed, err := packageurl.FromString(rawPURL)
		if err != nil || parsed.Name == "" {
			continue
		}
		key := pkgKey{
			PURL:    parsed.String(),
			Name:    parsed.Name,
			Version: parsed.Version,
		}
		wantSPDX[key]++
	}

	if err := compareMultisets("ScanResult", wantSPDX, "SPDX", actualSPDX); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return actualSPDX, nil
}

func checkSPDXDocElementRef(ref spdxcommon.DocElementID, definedIDs, extDocs map[string]bool) error {
	if ref.SpecialID != "" {
		if ref.SpecialID == "NOASSERTION" || ref.SpecialID == "NONE" {
			return nil
		}
		return fmt.Errorf("unsupported special SPDX reference %q", ref.SpecialID)
	}
	if ref.DocumentRefID != "" {
		extID := normalizeDocumentID(string(ref.DocumentRefID))
		if !extDocs[extID] {
			return fmt.Errorf("dangling external document reference %q", extID)
		}
		return nil
	}
	id := normalizeSPDXID(string(ref.ElementRefID))
	if id == "" {
		return errors.New("empty SPDX element reference")
	}
	if !definedIDs[id] {
		return fmt.Errorf("dangling SPDX reference %q", id)
	}
	return nil
}

func checkCDXFormat(res *spb.ScanResult, cdxJSON []byte) (map[pkgKey]int, error) {
	var bom cyclonedx.BOM
	if err := cyclonedx.NewBOMDecoder(bytes.NewReader(cdxJSON), cyclonedx.BOMFileFormatJSON).Decode(&bom); err != nil {
		return nil, fmt.Errorf("parsing CycloneDX JSON: %w", err)
	}

	var errs []error
	if bom.BOMFormat != "CycloneDX" {
		errs = append(errs, fmt.Errorf("invalid CycloneDX bomFormat = %q, want %q", bom.BOMFormat, "CycloneDX"))
	}
	if bom.SpecVersion == 0 {
		errs = append(errs, errors.New("missing CycloneDX specVersion"))
	}
	if bom.Metadata != nil && bom.Metadata.Timestamp != "" {
		if _, err := time.Parse(time.RFC3339, bom.Metadata.Timestamp); err != nil {
			errs = append(errs, fmt.Errorf("invalid CycloneDX metadata.timestamp %q (not RFC3339): %w", bom.Metadata.Timestamp, err))
		}
	}

	seenBOMRefs := make(map[string]bool)
	actualCDX := make(map[pkgKey]int)
	cdxPURLMultiset := make(map[pkgKey]int)

	if bom.Components != nil {
		for i, comp := range *bom.Components {
			if comp.BOMRef != "" {
				if seenBOMRefs[comp.BOMRef] {
					errs = append(errs, fmt.Errorf("duplicate CycloneDX bom-ref %q", comp.BOMRef))
				}
				seenBOMRefs[comp.BOMRef] = true
			}
			canonicalPURL := ""
			if comp.PackageURL != "" {
				parsed, err := packageurl.FromString(comp.PackageURL)
				if err != nil {
					errs = append(errs, fmt.Errorf("invalid purl %q on CycloneDX component[%d] (%q): %w", comp.PackageURL, i, comp.Name, err))
				} else {
					canonicalPURL = parsed.String()
					if parsed.Name != "" {
						cdxPURLMultiset[pkgKey{
							PURL:    canonicalPURL,
							Name:    parsed.Name,
							Version: parsed.Version,
						}]++
					}
				}
			}
			actualCDX[pkgKey{
				PURL:    canonicalPURL,
				Name:    comp.Name,
				Version: comp.Version,
			}]++
		}
	}

	wantCDX := make(map[pkgKey]int)
	for _, pkg := range res.GetInventory().GetPackages() {
		wantCDX[pkgKey{
			PURL:    canonicalizePURL(pkg.GetPurl().GetPurl()),
			Name:    pkg.GetName(),
			Version: pkg.GetVersion(),
		}]++
	}

	if err := compareMultisets("ScanResult", wantCDX, "CycloneDX", actualCDX); err != nil {
		errs = append(errs, err)
	}

	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return cdxPURLMultiset, nil
}

func compareMultisets(leftName string, left map[pkgKey]int, rightName string, right map[pkgKey]int) error {
	keys := make(map[pkgKey]struct{}, len(left)+len(right))
	for k := range left {
		keys[k] = struct{}{}
	}
	for k := range right {
		keys[k] = struct{}{}
	}

	sortedKeys := make([]pkgKey, 0, len(keys))
	for k := range keys {
		sortedKeys = append(sortedKeys, k)
	}
	slices.SortFunc(sortedKeys, func(a, b pkgKey) int {
		return cmp.Or(
			cmp.Compare(a.PURL, b.PURL),
			cmp.Compare(a.Name, b.Name),
			cmp.Compare(a.Version, b.Version),
		)
	})

	var diffs []string
	for _, k := range sortedKeys {
		lc, rc := left[k], right[k]
		if lc != rc {
			diffs = append(diffs, fmt.Sprintf("%s: %s=%d, %s=%d", k, leftName, lc, rightName, rc))
		}
	}
	if len(diffs) > 0 {
		return fmt.Errorf("%s vs %s package multiset mismatch:\n  %s", leftName, rightName, strings.Join(diffs, "\n  "))
	}
	return nil
}

func matchingPackages(pkgs []*spb.Package, m PackageMatcher) []*spb.Package {
	var out []*spb.Package
	for _, pkg := range pkgs {
		if m.Matches(pkg) {
			out = append(out, pkg)
		}
	}
	return out
}

func packageLocations(pkg *spb.Package) []string {
	if pkg == nil {
		return nil
	}
	seen := make(map[string]struct{})
	add := func(p string) {
		p = normalizePath(p)
		if p != "" {
			seen[p] = struct{}{}
		}
	}
	add(pkg.GetLocation().GetDesc().GetFile().GetPath())
	for _, rel := range pkg.GetLocation().GetRelated() {
		add(rel.GetFile().GetPath())
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	slices.Sort(out)
	return out
}

func normalizePath(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	return strings.TrimPrefix(p, "/")
}

func normalizeSPDXID(id string) string {
	return strings.TrimPrefix(id, "SPDXRef-")
}

func normalizeDocumentID(id string) string {
	return strings.TrimPrefix(id, "DocumentRef-")
}

func projectPackagesForParity(pkgs []*spb.Package, ignoredPlugins map[string]struct{}, opts CrossModeParityOptions) []CanonicalPackage {
	var out []CanonicalPackage
	for _, pkg := range pkgs {
		if len(ignoredPlugins) > 0 && hasAnyIgnoredPlugin(pkg.GetPlugins(), ignoredPlugins) {
			continue
		}
		cp := projectPackage(pkg)
		if opts.IgnoreVEX {
			cp.VEXSignals = nil
		}
		if opts.IgnoreLocations {
			cp.Locations = nil
		}
		out = append(out, cp)
	}
	slices.SortFunc(out, compareCanonicalPackages)
	return out
}

func hasAnyIgnoredPlugin(plugins []string, ignored map[string]struct{}) bool {
	for _, p := range plugins {
		if _, ok := ignored[p]; ok {
			return true
		}
	}
	return false
}
