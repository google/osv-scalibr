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

// Package cve202438474 implements a SCALIBR detector for CVE-2024-38474
// (Apache HTTP Server mod_rewrite substitution encoding vulnerability).
package cve202438474

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"path"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"

	"github.com/google/osv-scalibr/detector"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem/os/apk"
	apkmeta "github.com/google/osv-scalibr/extractor/filesystem/os/apk/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/os/dpkg"
	dpkgmeta "github.com/google/osv-scalibr/extractor/filesystem/os/dpkg/metadata"
	"github.com/google/osv-scalibr/extractor/filesystem/os/osrelease"
	"github.com/google/osv-scalibr/extractor/filesystem/os/rpm"
	rpmmeta "github.com/google/osv-scalibr/extractor/filesystem/os/rpm/metadata"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/semantic"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this detector.
	Name = "cve/cve-2024-38474"

	minUpstreamVersion = "2.4.0"
	fixedUpstreamVer   = "2.4.60"

	maxConfigFileBytes       = 2 << 20
	maxTotalConfigBytes      = 16 << 20
	maxBinaryScanBytes       = 32 << 20
	binaryChunkBytes         = 64 << 10
	binaryOverlapBytes       = 64
	maxConsecutiveEmptyReads = 8
	maxIncludeDepth          = 8
	maxIncludedFiles         = 256
	maxIncludeResolutions    = 512
	maxReadDirCalls          = 256
	maxDirEntries            = 512
	maxDirectives            = 65536
	maxScopeDepth            = 64
	maxTotalScopes           = 4096
	maxDocRoots              = 64
	maxPatternBytes          = 1024
)

type fixedSpec struct {
	ecosystem string
	version   string
}

// distroFixedVersions maps normalized "<os_id>:<release>" keys to the first
// distribution package version that backports the CVE-2024-38474 fix.
var distroFixedVersions = map[string]fixedSpec{
	"debian:11":       {ecosystem: "Debian", version: "2.4.61-1~deb11u1"},
	"debian:bullseye": {ecosystem: "Debian", version: "2.4.61-1~deb11u1"},
	"debian:12":       {ecosystem: "Debian", version: "2.4.61-1~deb12u1"},
	"debian:bookworm": {ecosystem: "Debian", version: "2.4.61-1~deb12u1"},
	"debian:13":       {ecosystem: "Debian", version: "2.4.60"},
	"debian:trixie":   {ecosystem: "Debian", version: "2.4.60"},
	"debian:testing":  {ecosystem: "Debian", version: "2.4.60"},
	"debian:unstable": {ecosystem: "Debian", version: "2.4.60"},
	"debian:sid":      {ecosystem: "Debian", version: "2.4.60"},
	// USN-6885-1 first patched releases for CVE-2024-38474.
	"ubuntu:20.04":    {ecosystem: "Ubuntu", version: "2.4.41-4ubuntu3.18"},
	"ubuntu:focal":    {ecosystem: "Ubuntu", version: "2.4.41-4ubuntu3.18"},
	"ubuntu:22.04":    {ecosystem: "Ubuntu", version: "2.4.52-1ubuntu4.10"},
	"ubuntu:jammy":    {ecosystem: "Ubuntu", version: "2.4.52-1ubuntu4.10"},
	"ubuntu:24.04":    {ecosystem: "Ubuntu", version: "2.4.58-1ubuntu8.3"},
	"ubuntu:noble":    {ecosystem: "Ubuntu", version: "2.4.58-1ubuntu8.3"},
	"ubuntu:24.10":    {ecosystem: "Ubuntu", version: "2.4.60"},
	"ubuntu:oracular": {ecosystem: "Ubuntu", version: "2.4.60"},
	// Explicit RHEL EUS minor streams must precede major-version fallbacks so
	// patched 8.8 / 9.0 / 9.2 EUS releases do not false-positive against 8.10 / 9.4.
	"rhel:8.8":    {ecosystem: "Red Hat", version: "2.4.37-56.module+el8.8.0+22164+f083b079.7"},
	"rhel:8.10":   {ecosystem: "Red Hat", version: "2.4.37-65"},
	"rhel:8":      {ecosystem: "Red Hat", version: "2.4.37-65"},
	"rocky:8":     {ecosystem: "Red Hat", version: "2.4.37-65"},
	"almalinux:8": {ecosystem: "Red Hat", version: "2.4.37-65"},
	"centos:8":    {ecosystem: "Red Hat", version: "2.4.37-65"},
	"ol:8":        {ecosystem: "Red Hat", version: "2.4.37-65"},
	"rhel:9.0":    {ecosystem: "Red Hat", version: "2.4.51-7.el9_0.10"},
	"rhel:9.2":    {ecosystem: "Red Hat", version: "2.4.53-11.el9_2.11"},
	"rhel:9.4":    {ecosystem: "Red Hat", version: "2.4.57-11.el9_4"},
	"rhel:9":      {ecosystem: "Red Hat", version: "2.4.57-11.el9_4"},
	"rocky:9":     {ecosystem: "Red Hat", version: "2.4.57-11.el9_4"},
	"almalinux:9": {ecosystem: "Red Hat", version: "2.4.57-11.el9_4"},
	"centos:9":    {ecosystem: "Red Hat", version: "2.4.57-11.el9_4"},
	"ol:9":        {ecosystem: "Red Hat", version: "2.4.57-11.el9_4"},
	"amzn:2":      {ecosystem: "Red Hat", version: "2.4.61-1.amzn2"},
	"amzn:2023":   {ecosystem: "Red Hat", version: "2.4.61-1.amzn2023"},
	"alpine:*":    {ecosystem: "Alpine", version: "2.4.60-r0"},
}

type apacheInstallSpec struct {
	name        string
	isSystem    bool
	isHomebrew  bool
	rootConfig  string
	defaultRoot string
	binaryPaths []string
}

var canonicalInstallations = []apacheInstallSpec{
	{
		name:        "system-debian",
		isSystem:    true,
		rootConfig:  "etc/apache2/apache2.conf",
		defaultRoot: "etc/apache2",
	},
	{
		name:        "system-alpine",
		isSystem:    true,
		rootConfig:  "etc/apache2/httpd.conf",
		defaultRoot: "etc/apache2",
	},
	{
		name:        "system-rhel",
		isSystem:    true,
		rootConfig:  "etc/httpd/conf/httpd.conf",
		defaultRoot: "etc/httpd",
	},
	{
		name:        "homebrew-arm64",
		isHomebrew:  true,
		rootConfig:  "opt/homebrew/etc/httpd/httpd.conf",
		defaultRoot: "opt/homebrew",
		binaryPaths: []string{"opt/homebrew/bin/httpd"},
	},
	{
		name:        "homebrew-x86",
		isHomebrew:  true,
		rootConfig:  "usr/local/etc/httpd/httpd.conf",
		defaultRoot: "usr/local",
		binaryPaths: []string{"usr/local/bin/httpd"},
	},
	{
		name:        "local-apache2",
		rootConfig:  "usr/local/apache2/conf/httpd.conf",
		defaultRoot: "usr/local/apache2",
		binaryPaths: []string{"usr/local/apache2/bin/httpd"},
	},
	{
		name:        "opt-apache2",
		rootConfig:  "opt/apache2/conf/httpd.conf",
		defaultRoot: "opt/apache2",
		binaryPaths: []string{"opt/apache2/bin/httpd"},
	},
	{
		name:        "opt-httpd",
		rootConfig:  "opt/httpd/conf/httpd.conf",
		defaultRoot: "opt/httpd",
		binaryPaths: []string{"opt/httpd/bin/httpd"},
	},
}

// relevantConfigTags restricts retained XML-like tags to Apache rewrite and
// document-root scopes so deeply nested unrelated tags cannot bloat memory.
var relevantConfigTags = map[string]bool{
	"virtualhost":    true,
	"directory":      true,
	"directorymatch": true,
	"location":       true,
	"locationmatch":  true,
	"files":          true,
	"filesmatch":     true,
	"if":             true,
	"ifmodule":       true,
	"ifdefine":       true,
	"ifversion":      true,
}

var relevantDirectives = map[string]bool{
	"loadmodule":      true,
	"serverroot":      true,
	"include":         true,
	"includeoptional": true,
	"documentroot":    true,
	"allowoverride":   true,
	"rewriteengine":   true,
	"rewriteoptions":  true,
	"rewritecond":     true,
	"rewriterule":     true,
}

var (
	apacheBannerRe   = regexp.MustCompile(`Apache/(2\.4\.[0-9]+)`)
	upstreamSemverRe = regexp.MustCompile(`^(?:[0-9]+:)?(2\.4\.[0-9]+)`)
	backrefRe        = regexp.MustCompile(`([\$%])([0-9])`)
	rhelEUSStreamRe  = regexp.MustCompile(`(?:^|[.+_])el([0-9]+)[._]([0-9]+)`)
)

var (
	_ detector.Detector                   = (*Detector)(nil)
	_ detector.OptionalExtractorsProvider = (*Detector)(nil)
)

// Detector is a SCALIBR detector for CVE-2024-38474.
type Detector struct{}

// New returns a new CVE-2024-38474 detector.
func New(_ *cpb.PluginConfig) (detector.Detector, error) { return &Detector{}, nil }

// Name returns the unique name of the detector.
func (*Detector) Name() string { return Name }

// Version returns the detector version.
func (*Detector) Version() int { return 0 }

// Requirements returns the scanning environment capabilities required by the detector.
func (*Detector) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// RequiredExtractors returns an empty slice so single-OS ExplicitPlugins configs
// do not abort when other OS extractors are disabled.
func (*Detector) RequiredExtractors() []string { return []string{} }

// OptionalExtractors returns the cross-OS Linux package extractors used for
// distro backport checks. Homebrew packages (os/homebrew, OSUnix) are consumed
// passively from PackageIndex to stay compatible with Windows scans.
func (*Detector) OptionalExtractors() []string { return []string{dpkg.Name, rpm.Name, apk.Name} }

// DetectedFinding returns generic vulnerability metadata for CVE-2024-38474.
func (*Detector) DetectedFinding() inventory.Finding { return newFinding(nil) }

type versionVerdict struct {
	found      bool
	vulnerable bool
	version    string
	source     string
}

type configDirective struct {
	file  string
	line  int
	name  string
	args  []string
	isTag bool
	isEnd bool
}

type vulnerableRule struct {
	file string
	line int
}

// Scan checks scanRoot and px for vulnerable Apache HTTP Server installations
// with mod_rewrite enabled and an unsafe backreference substitution RewriteRule
// in main configs, included files, or AllowOverride-enabled DocumentRoot .htaccess files.
func (*Detector) Scan(ctx context.Context, scanRoot *scalibrfs.ScanRoot, px *packageindex.PackageIndex) (inventory.Finding, error) {
	if err := ctx.Err(); err != nil {
		return inventory.Finding{}, err
	}
	if scanRoot == nil || scanRoot.FS == nil {
		return inventory.Finding{}, nil
	}

	fsys := scanRoot.FS
	osRel, _ := osrelease.GetOSRelease(fsys)
	osVerdict := evaluateSystemOSPackages(px, osRel)
	brewVerdict := evaluateHomebrewPackages(px)

	var instances []string
	for _, spec := range canonicalInstallations {
		if err := ctx.Err(); err != nil {
			return inventory.Finding{}, err
		}
		if _, ok := readConfigBounded(fsys, spec.rootConfig); !ok {
			continue
		}

		verdict := resolveInstallVersion(ctx, fsys, spec, osVerdict, brewVerdict)
		if !verdict.vulnerable {
			continue
		}

		rules := analyzeApacheConfig(ctx, fsys, spec.rootConfig, spec.defaultRoot)
		for _, r := range rules {
			// Emit only sanitized coordinates; omit raw RewriteRule arguments so
			// query tokens or [E=...] secrets never leak into Target.Extra.
			instances = append(instances, fmt.Sprintf(
				"install=%s; version=%s; source=%s; config=%s:%d",
				spec.name, verdict.version, verdict.source, r.file, r.line,
			))
		}
	}

	if len(instances) == 0 {
		return inventory.Finding{}, nil
	}
	slices.Sort(instances)
	instances = slices.Compact(instances)
	return newFinding(&inventory.GenericFindingTargetDetails{
		Extra: strings.Join(instances, "\n"),
	}), nil
}

func newFinding(target *inventory.GenericFindingTargetDetails) inventory.Finding {
	finding := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID: &inventory.AdvisoryID{
				Publisher: "SCALIBR",
				Reference: "CVE-2024-38474",
			},
			Title: "CVE-2024-38474 - Apache HTTP Server mod_rewrite Substitution Encoding Vulnerability",
			Description: "Apache HTTP Server versions 2.4.0 through 2.4.59 with mod_rewrite " +
				"enabled and a RewriteRule substituting unescaped backreferences into a " +
				"filesystem path allow attackers to inject encoded question marks (%3F) " +
				"to truncate path suffixes and execute unintended scripts.",
			Recommendation: "Upgrade Apache HTTP Server to 2.4.60+ (or apply the vendor " +
				"backport such as Debian DSA-5729, Ubuntu USN-6885, or RHEL RHSA-2024:4720), " +
				"or restrict RewriteRule captures so they cannot match '?' or add the [B] flag.",
			Sev: inventory.SeverityCritical,
		},
	}
	if target != nil {
		finding.Target = target
	}
	return inventory.Finding{GenericFindings: []*inventory.GenericFinding{finding}}
}

func resolveInstallVersion(ctx context.Context, fsys scalibrfs.FS, spec apacheInstallSpec, osVerdict, brewVerdict versionVerdict) versionVerdict {
	if spec.isSystem {
		// System packages must be verified via OS package metadata; never fall
		// back to raw /usr/sbin/apache2 banners because distro backports retain
		// the upstream banner string.
		return osVerdict
	}
	if spec.isHomebrew && brewVerdict.found {
		return brewVerdict
	}
	for _, binPath := range spec.binaryPaths {
		if ctx.Err() != nil {
			return versionVerdict{}
		}
		if ver, ok := scanApacheBinaryBanner(ctx, fsys, binPath); ok {
			return versionVerdict{
				found:      true,
				vulnerable: isUpstreamVulnerable(ver),
				version:    ver,
				source:     "binary:" + binPath,
			}
		}
	}
	return versionVerdict{}
}

func evaluateHomebrewPackages(px *packageindex.PackageIndex) versionVerdict {
	if px == nil {
		return versionVerdict{}
	}
	var verdicts []versionVerdict
	for _, pkg := range px.GetSpecific("httpd", purl.TypeBrew) {
		if pkg == nil || strings.TrimSpace(pkg.Version) == "" {
			continue
		}
		m := upstreamSemverRe.FindStringSubmatch(strings.TrimSpace(pkg.Version))
		if len(m) != 2 {
			continue
		}
		verdicts = append(verdicts, versionVerdict{
			found:      true,
			vulnerable: isUpstreamVulnerable(m[1]),
			version:    pkg.Version,
			source:     "brew:httpd",
		})
	}
	if len(verdicts) == 0 {
		return versionVerdict{}
	}
	for _, v := range verdicts {
		if !v.vulnerable {
			return v
		}
	}
	return verdicts[0]
}

func evaluateSystemOSPackages(px *packageindex.PackageIndex, osRel map[string]string) versionVerdict {
	if px == nil {
		return versionVerdict{}
	}

	type pkgQuery struct {
		name      string
		purlType  string
		isBinCore bool
	}
	// Prefer binary-bearing packages (apache2-bin, httpd-core) over metapackages
	// when both are installed. Include SUSE's apache2 RPM so it fails closed
	// cleanly on unknown backport tracks.
	queries := []pkgQuery{
		{name: "apache2-bin", purlType: purl.TypeDebian, isBinCore: true},
		{name: "httpd-core", purlType: purl.TypeRPM, isBinCore: true},
		{name: "apache2", purlType: purl.TypeDebian},
		{name: "httpd", purlType: purl.TypeRPM},
		{name: "apache2", purlType: purl.TypeRPM},
		{name: "apache2", purlType: purl.TypeApk, isBinCore: true},
	}

	var coreVerdicts []versionVerdict
	var metaVerdicts []versionVerdict
	for _, q := range queries {
		for _, pkg := range px.GetSpecific(q.name, q.purlType) {
			v := evaluateOSPackage(pkg, osRel)
			if !v.found {
				continue
			}
			if q.isBinCore {
				coreVerdicts = append(coreVerdicts, v)
			} else {
				metaVerdicts = append(metaVerdicts, v)
			}
		}
	}

	pool := coreVerdicts
	if len(pool) == 0 {
		pool = metaVerdicts
	}
	if len(pool) == 0 {
		return versionVerdict{}
	}
	// If any authoritative binary package is patched, treat the system install
	// as patched to avoid metapackage drift false positives.
	for _, v := range pool {
		if !v.vulnerable {
			return v
		}
	}
	return pool[0]
}

func evaluateOSPackage(pkg *extractor.Package, osRel map[string]string) versionVerdict {
	if pkg == nil || strings.TrimSpace(pkg.Version) == "" {
		return versionVerdict{}
	}
	// Drydock runs os/dpkg with IncludeNotInstalled=true, emitting removed
	// packages with status "deinstall ok config-files". Ignore non-installed entries.
	if m, ok := pkg.Metadata.(*dpkgmeta.Metadata); ok && m != nil && strings.TrimSpace(m.Status) != "" {
		parts := strings.Fields(m.Status)
		if len(parts) < 3 || parts[2] != "installed" {
			return versionVerdict{}
		}
	}

	source := fmt.Sprintf("%s:%s", pkg.PURLType, pkg.Name)
	rawVer := strings.TrimSpace(pkg.Version)
	upstreamMatch := upstreamSemverRe.FindStringSubmatch(rawVer)
	if len(upstreamMatch) != 2 {
		return versionVerdict{found: true, vulnerable: false, version: rawVer, source: source}
	}
	if !isUpstreamVulnerable(upstreamMatch[1]) {
		return versionVerdict{found: true, vulnerable: false, version: rawVer, source: source}
	}

	spec, hasSpec := lookupDistroFixedSpec(pkg, osRel, rawVer)
	if !hasSpec {
		// Fail closed on unknown backporting distros or EUS streams to prevent FPs.
		return versionVerdict{found: true, vulnerable: false, version: rawVer, source: source}
	}

	// Align epoch prefixes before comparison so an RPM with Epoch > 0 does not
	// outrank an epoch-0 fixed version and falsely appear patched.
	verForCompare := rawVer
	if !strings.Contains(spec.version, ":") {
		if _, after, hasEpoch := strings.Cut(verForCompare, ":"); hasEpoch {
			verForCompare = after
		}
	} else if m, ok := pkg.Metadata.(*rpmmeta.Metadata); ok && m != nil && m.Epoch > 0 && !strings.Contains(verForCompare, ":") {
		verForCompare = fmt.Sprintf("%d:%s", m.Epoch, verForCompare)
	}

	parsedVer, err := semantic.Parse(verForCompare, spec.ecosystem)
	if err != nil {
		return versionVerdict{found: true, vulnerable: false, version: rawVer, source: source}
	}
	cmpRes, err := parsedVer.CompareStr(spec.version)
	if err != nil {
		return versionVerdict{found: true, vulnerable: false, version: rawVer, source: source}
	}
	return versionVerdict{
		found:      true,
		vulnerable: cmpRes < 0,
		version:    rawVer,
		source:     source,
	}
}

func lookupDistroFixedSpec(pkg *extractor.Package, osRel map[string]string, rawVer string) (fixedSpec, bool) {
	var osID, versionID, codename string
	switch m := pkg.Metadata.(type) {
	case *dpkgmeta.Metadata:
		if m != nil {
			osID = strings.ToLower(strings.TrimSpace(m.OSID))
			versionID = strings.ToLower(strings.TrimSpace(m.OSVersionID))
			codename = strings.ToLower(strings.TrimSpace(m.OSVersionCodename))
		}
	case *rpmmeta.Metadata:
		if m != nil {
			osID = strings.ToLower(strings.TrimSpace(m.OSID))
			versionID = strings.ToLower(strings.TrimSpace(m.OSVersionID))
		}
	case *apkmeta.Metadata:
		if m != nil {
			osID = strings.ToLower(strings.TrimSpace(m.OSID))
			versionID = strings.ToLower(strings.TrimSpace(m.OSVersionID))
		}
	}

	if osID == "" {
		osID = strings.ToLower(strings.TrimSpace(osRel["ID"]))
	}
	if versionID == "" {
		versionID = strings.ToLower(strings.TrimSpace(osRel["VERSION_ID"]))
	}
	if codename == "" {
		codename = strings.ToLower(strings.TrimSpace(osRel["VERSION_CODENAME"]))
	}

	if pkg.PURLType == purl.TypeApk {
		if osID != "" && osID != "alpine" {
			return fixedSpec{}, false
		}
		spec, ok := distroFixedVersions["alpine:*"]
		return spec, ok
	}

	// If an RPM version string explicitly encodes an older RHEL EUS minor stream
	// (e.g. .el8.8 / .el9_2 / .el8_6), match that exact stream or fail closed so
	// EUS security backports do not FP against the latest minor stream's threshold.
	if pkg.PURLType == purl.TypeRPM && isRHELFamily(osID) {
		if eus := extractRHELEUSMinor(rawVer, versionID); eus != "" {
			// RHEL 8.8 EUS modular builds embed Red Hat-specific build IDs (+22164+);
			// fail closed for non-RHEL clones on 8.8 to avoid build-ID FPs.
			if eus == "8.8" && osID != "rhel" {
				return fixedSpec{}, false
			}
			if spec, ok := distroFixedVersions["rhel:"+eus]; ok {
				return spec, true
			}
			// Fail closed on unmodeled older EUS streams (e.g. 8.4, 8.6).
			if isOlderRHELMinor(eus) {
				return fixedSpec{}, false
			}
		}
	}

	for _, key := range []string{
		osID + ":" + codename,
		osID + ":" + versionID,
		osID + ":" + majorVersion(versionID),
	} {
		if spec, ok := distroFixedVersions[key]; ok {
			return spec, true
		}
	}
	return fixedSpec{}, false
}

func isRHELFamily(osID string) bool {
	switch osID {
	case "rhel", "rocky", "almalinux", "centos", "ol":
		return true
	}
	return false
}

func extractRHELEUSMinor(rawVer, versionID string) string {
	if m := rhelEUSStreamRe.FindStringSubmatch(strings.ToLower(rawVer)); len(m) == 3 {
		return m[1] + "." + m[2]
	}
	if strings.Contains(versionID, ".") {
		return versionID
	}
	return ""
}

func isOlderRHELMinor(minor string) bool {
	major, minPart, ok := strings.Cut(minor, ".")
	if !ok {
		return false
	}
	n, err := strconv.Atoi(minPart)
	if err != nil {
		return false
	}
	return (major == "8" && n < 10) || (major == "9" && n < 4)
}

func majorVersion(v string) string {
	major, _, _ := strings.Cut(strings.TrimSpace(v), ".")
	return major
}

func isUpstreamVulnerable(verStr string) bool {
	ver, err := semantic.Parse(strings.TrimSpace(verStr), "npm")
	if err != nil {
		return false
	}
	cMin, err := ver.CompareStr(minUpstreamVersion)
	if err != nil || cMin < 0 {
		return false
	}
	cFix, err := ver.CompareStr(fixedUpstreamVer)
	if err != nil || cFix >= 0 {
		return false
	}
	return true
}

// scanApacheBinaryBanner streams up to maxBinaryScanBytes in bounded chunks
// with overlap so an Apache/2.4.X banner is detected without loading the binary
// into memory or parsing untrusted ELF headers.
func scanApacheBinaryBanner(ctx context.Context, fsys scalibrfs.FS, relPath string) (string, bool) {
	if relPath == "" || !fs.ValidPath(relPath) {
		return "", false
	}
	info, err := fsys.Stat(relPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
		return "", false
	}
	f, err := fsys.Open(relPath)
	if err != nil {
		return "", false
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, binaryChunkBytes+binaryOverlapBytes)
	overlapLen := 0
	var totalRead int64
	emptyReads := 0
	for totalRead < maxBinaryScanBytes {
		if ctx.Err() != nil {
			return "", false
		}
		n, readErr := f.Read(buf[overlapLen:])
		if n == 0 {
			emptyReads++
			if readErr != nil || emptyReads >= maxConsecutiveEmptyReads {
				break
			}
			continue
		}
		emptyReads = 0
		totalRead += int64(n)
		window := buf[:overlapLen+n]
		if m := apacheBannerRe.FindSubmatch(window); len(m) == 2 {
			return string(m[1]), true
		}
		if len(window) >= binaryOverlapBytes {
			copy(buf[:binaryOverlapBytes], window[len(window)-binaryOverlapBytes:])
			overlapLen = binaryOverlapBytes
		} else {
			overlapLen = len(window)
		}
		if readErr != nil {
			break
		}
	}
	return "", false
}

type configLoader struct {
	fsys               scalibrfs.FS
	serverRoot         string
	visited            map[string]bool
	readDirCache       map[string][]fs.DirEntry
	fileCount          int
	includeResolutions int
	readDirCalls       int
	totalBytes         int64
	rewriteLoaded      bool
	condStack          []bool
	skippedCondDepth   int
	directives         []configDirective
}

func analyzeApacheConfig(ctx context.Context, fsys scalibrfs.FS, rootConfig, defaultRoot string) []vulnerableRule {
	loader := &configLoader{
		fsys:         fsys,
		serverRoot:   defaultRoot,
		visited:      make(map[string]bool),
		readDirCache: make(map[string][]fs.DirEntry),
		condStack:    []bool{true},
	}
	loader.loadFile(ctx, rootConfig, 0)
	if !loader.rewriteLoaded {
		return nil
	}
	hits, htaccessDirs := evaluateDirectives(loader.directives, loader.rewriteLoaded)

	// Check bounded per-DocumentRoot .htaccess files only when AllowOverride
	// permits FileInfo/All (zero WalkDir; O(vhosts) lookups).
	for _, docRoot := range htaccessDirs {
		if ctx.Err() != nil || loader.totalBytes >= maxTotalConfigBytes {
			break
		}
		htPath := joinRel(docRoot, ".htaccess")
		data, ok := readConfigBounded(fsys, htPath)
		if !ok || loader.totalBytes+int64(len(data)) > maxTotalConfigBytes {
			continue
		}
		loader.totalBytes += int64(len(data))
		htDirs := parseConfigLines(htPath, string(data))
		htHits, _ := evaluateDirectives(htDirs, true)
		hits = append(hits, htHits...)
	}
	return hits
}

func (l *configLoader) condActive() bool {
	return l.skippedCondDepth == 0 && l.condStack[len(l.condStack)-1]
}

func (l *configLoader) appendDirective(d configDirective) {
	if len(l.directives) < maxDirectives {
		l.directives = append(l.directives, d)
	}
}

func (l *configLoader) loadFile(ctx context.Context, relPath string, depth int) {
	if ctx.Err() != nil || depth > maxIncludeDepth || l.fileCount >= maxIncludedFiles || l.totalBytes >= maxTotalConfigBytes {
		return
	}
	norm := normalizeRelPath(relPath)
	if norm == "" || l.visited[norm] {
		return
	}
	data, ok := readConfigBounded(l.fsys, norm)
	if !ok {
		return
	}
	if l.totalBytes+int64(len(data)) > maxTotalConfigBytes {
		return
	}
	l.visited[norm] = true
	l.fileCount++
	l.totalBytes += int64(len(data))

	savedCondDepth := len(l.condStack)
	savedSkippedCondDepth := l.skippedCondDepth
	defer func() {
		if len(l.condStack) > savedCondDepth {
			l.condStack = l.condStack[:savedCondDepth]
		}
		if l.skippedCondDepth > savedSkippedCondDepth {
			l.skippedCondDepth = savedSkippedCondDepth
		}
	}()

	parsed := parseConfigLines(norm, string(data))
	for _, d := range parsed {
		if ctx.Err() != nil {
			return
		}
		if d.isTag && (d.name == "ifmodule" || d.name == "ifdefine" || d.name == "ifversion") {
			if d.isEnd {
				if l.skippedCondDepth > 0 {
					l.skippedCondDepth--
					continue
				}
				if len(l.condStack) > 1 {
					l.condStack = l.condStack[:len(l.condStack)-1]
				}
				l.appendDirective(d)
				continue
			}
			if l.skippedCondDepth > 0 || len(l.condStack) >= maxScopeDepth {
				l.skippedCondDepth++
				continue
			}
			active := l.condActive()
			if active && d.name == "ifmodule" && len(d.args) >= 1 {
				active = evalIfModule(d.args[0], l.rewriteLoaded)
			} else if active && d.name == "ifdefine" && len(d.args) >= 1 {
				// Without runtime -D flags, negated <IfDefine !X> is active and
				// positive <IfDefine X> is inactive.
				active = strings.HasPrefix(strings.TrimSpace(d.args[0]), "!")
			}
			l.condStack = append(l.condStack, active)
			l.appendDirective(d)
			continue
		}
		if !l.condActive() {
			continue
		}
		if !d.isTag && d.name == "loadmodule" && len(d.args) >= 1 {
			if strings.EqualFold(d.args[0], "rewrite_module") {
				l.rewriteLoaded = true
			}
			l.appendDirective(d)
			continue
		}
		if !d.isTag && d.name == "serverroot" && len(d.args) >= 1 {
			if sr := normalizeRelPath(d.args[0]); sr != "" {
				l.serverRoot = sr
			}
			continue
		}
		if !d.isTag && (d.name == "include" || d.name == "includeoptional") && len(d.args) >= 1 {
			if l.includeResolutions >= maxIncludeResolutions {
				continue
			}
			l.includeResolutions++
			for _, t := range l.resolveIncludePattern(ctx, d.args[0]) {
				l.loadFile(ctx, t, depth+1)
			}
			continue
		}
		l.appendDirective(d)
	}
}

func (l *configLoader) cachedReadDir(ctx context.Context, dir string) []fs.DirEntry {
	if ctx.Err() != nil {
		return nil
	}
	if entries, ok := l.readDirCache[dir]; ok {
		return entries
	}
	if l.readDirCalls >= maxReadDirCalls {
		return nil
	}
	l.readDirCalls++
	entries, err := l.fsys.ReadDir(dir)
	if err != nil {
		l.readDirCache[dir] = nil
		return nil
	}
	l.readDirCache[dir] = entries
	return entries
}

func (l *configLoader) resolveIncludePattern(ctx context.Context, pattern string) []string {
	if ctx.Err() != nil {
		return nil
	}
	cleaned := strings.TrimSpace(pattern)
	if cleaned == "" {
		return nil
	}
	var resolved string
	if strings.HasPrefix(cleaned, "/") {
		resolved = normalizeRelPath(cleaned)
	} else {
		resolved = normalizeRelPath(joinRel(l.serverRoot, cleaned))
	}
	if resolved == "" {
		return nil
	}

	if !strings.ContainsAny(resolved, "*?[") {
		info, err := l.fsys.Stat(resolved)
		if err != nil {
			return nil
		}
		if !info.IsDir() {
			return []string{resolved}
		}
		return l.listDirFiles(ctx, resolved, "*")
	}

	dir := path.Dir(resolved)
	base := path.Base(resolved)
	if dir == "." {
		dir = ""
	}
	if !strings.ContainsAny(dir, "*?[") {
		return l.listDirFiles(ctx, dir, base)
	}
	// Support one bounded wildcard directory segment (e.g. vhosts.d/*/*.conf).
	parent := path.Dir(dir)
	dirGlob := path.Base(dir)
	if parent == "." {
		parent = ""
	}
	if strings.ContainsAny(parent, "*?[") {
		return nil
	}
	var out []string
	for _, subDir := range l.listSubDirs(ctx, parent, dirGlob) {
		if ctx.Err() != nil || len(out) >= maxIncludedFiles {
			break
		}
		out = append(out, l.listDirFiles(ctx, subDir, base)...)
	}
	slices.Sort(out)
	return out
}

func (l *configLoader) listSubDirs(ctx context.Context, parent, glob string) []string {
	if parent == "" {
		parent = "."
	}
	entries := l.cachedReadDir(ctx, parent)
	if len(entries) == 0 {
		return nil
	}
	var out []string
	count := 0
	for _, e := range entries {
		if ctx.Err() != nil || count >= maxDirEntries {
			break
		}
		count++
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		matched, err := path.Match(glob, e.Name())
		if err != nil || !matched {
			continue
		}
		if parent == "." {
			out = append(out, e.Name())
		} else {
			out = append(out, path.Join(parent, e.Name()))
		}
	}
	slices.Sort(out)
	return out
}

func (l *configLoader) listDirFiles(ctx context.Context, dir, glob string) []string {
	if dir == "" {
		dir = "."
	}
	entries := l.cachedReadDir(ctx, dir)
	if len(entries) == 0 {
		return nil
	}
	var out []string
	count := 0
	for _, e := range entries {
		if ctx.Err() != nil || count >= maxDirEntries {
			break
		}
		count++
		name := e.Name()
		if strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") || strings.HasSuffix(name, ".bak") {
			continue
		}
		if e.IsDir() {
			continue
		}
		matched, err := path.Match(glob, name)
		if err != nil || !matched {
			continue
		}
		if dir == "." {
			out = append(out, name)
		} else {
			out = append(out, path.Join(dir, name))
		}
	}
	slices.Sort(out)
	return out
}

func parseConfigLines(file, content string) []configDirective {
	lines := strings.Split(content, "\n")
	var out []configDirective
	var logical strings.Builder
	startLine := 0

	flush := func() {
		raw := strings.TrimSpace(logical.String())
		logical.Reset()
		if raw == "" || strings.HasPrefix(raw, "#") {
			return
		}
		if d, ok := parseDirective(file, startLine, raw); ok && len(out) < maxDirectives {
			out = append(out, d)
		}
	}

	for idx, rawLine := range lines {
		trimmed := strings.TrimRight(rawLine, "\r")
		if logical.Len() == 0 {
			if strings.TrimSpace(trimmed) == "" || strings.HasPrefix(strings.TrimSpace(trimmed), "#") {
				continue
			}
			startLine = idx + 1
		}
		if strings.HasSuffix(trimmed, `\`) {
			logical.WriteString(strings.TrimSuffix(trimmed, `\`))
			logical.WriteByte(' ')
			continue
		}
		logical.WriteString(trimmed)
		flush()
	}
	flush()
	return out
}

func parseDirective(file string, line int, raw string) (configDirective, bool) {
	if strings.HasPrefix(raw, "<") && strings.HasSuffix(raw, ">") {
		inner := strings.TrimSpace(raw[1 : len(raw)-1])
		isEnd := false
		if strings.HasPrefix(inner, "/") {
			isEnd = true
			inner = strings.TrimSpace(inner[1:])
		}
		toks := splitApacheTokens(inner)
		if len(toks) == 0 {
			return configDirective{}, false
		}
		name := strings.ToLower(toks[0])
		if !relevantConfigTags[name] {
			return configDirective{}, false
		}
		return configDirective{
			file:  file,
			line:  line,
			name:  name,
			args:  toks[1:],
			isTag: true,
			isEnd: isEnd,
		}, true
	}

	toks := splitApacheTokens(raw)
	if len(toks) == 0 {
		return configDirective{}, false
	}
	name := strings.ToLower(toks[0])
	if !relevantDirectives[name] {
		return configDirective{}, false
	}
	return configDirective{
		file: file,
		line: line,
		name: name,
		args: toks[1:],
	}, true
}

// splitApacheTokens tokenizes an Apache config line like ap_getword_conf.
// Inside quotes, only an escaped matching quote or backslash is unescaped so
// PCRE escapes such as `\.` and `\S` inside quoted RewriteRule patterns stay intact.
func splitApacheTokens(s string) []string {
	var toks []string
	var cur strings.Builder
	var quote byte
	inTok := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '\\' && i+1 < len(s) && (s[i+1] == quote || s[i+1] == '\\') {
				i++
				cur.WriteByte(s[i])
				continue
			}
			if ch == quote {
				quote = 0
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			inTok = true
			continue
		}
		if ch == ' ' || ch == '\t' {
			if inTok {
				toks = append(toks, cur.String())
				cur.Reset()
				inTok = false
			}
			continue
		}
		cur.WriteByte(ch)
		inTok = true
	}
	if inTok {
		toks = append(toks, cur.String())
	}
	return toks
}

type ruleCandidate struct {
	file         string
	line         int
	args         []string
	condPatterns []string
}

type scopeFrame struct {
	kind              string
	dirPath           string
	rewriteEngineSet  bool
	rewriteEngineOn   bool
	inheritFromParent bool
	inheritDown       bool
	pendingConds      []string
	candidates        []ruleCandidate
	children          []*scopeFrame
}

func evaluateDirectives(directives []configDirective, rewriteLoaded bool) ([]vulnerableRule, []string) {
	root := &scopeFrame{kind: "server"}
	scopeStack := []*scopeFrame{root}
	// Transparent conditional blocks (<IfModule>, <IfDefine>, <IfVersion>) gate
	// execution without creating a separate Apache rewrite scope, so mutations
	// like RewriteEngine On inside <IfModule mod_rewrite.c> persist in the
	// enclosing real scope.
	condActiveStack := []bool{true}
	skippedCondDepth := 0
	skippedScopeDepth := 0
	totalScopes := 1
	var docRoots []string
	allowOverrideDirs := make(map[string]bool)

	for _, d := range directives {
		curScope := scopeStack[len(scopeStack)-1]
		active := skippedCondDepth == 0 && condActiveStack[len(condActiveStack)-1]

		if d.isTag {
			if d.name == "ifmodule" || d.name == "ifdefine" || d.name == "ifversion" {
				if d.isEnd {
					if skippedCondDepth > 0 {
						skippedCondDepth--
						continue
					}
					if len(condActiveStack) > 1 {
						condActiveStack = condActiveStack[:len(condActiveStack)-1]
					}
					continue
				}
				if skippedCondDepth > 0 || len(condActiveStack) >= maxScopeDepth {
					skippedCondDepth++
					continue
				}
				childActive := active
				if childActive && d.name == "ifmodule" && len(d.args) >= 1 {
					childActive = evalIfModule(d.args[0], rewriteLoaded)
				} else if childActive && d.name == "ifdefine" && len(d.args) >= 1 {
					childActive = strings.HasPrefix(strings.TrimSpace(d.args[0]), "!")
				}
				condActiveStack = append(condActiveStack, childActive)
				continue
			}

			if d.isEnd {
				if skippedScopeDepth > 0 {
					skippedScopeDepth--
					continue
				}
				if len(scopeStack) > 1 {
					scopeStack = scopeStack[:len(scopeStack)-1]
				}
				continue
			}

			if skippedScopeDepth > 0 || len(scopeStack) >= maxScopeDepth || totalScopes >= maxTotalScopes {
				skippedScopeDepth++
				continue
			}
			child := &scopeFrame{kind: d.name}
			if d.name == "directory" && len(d.args) >= 1 {
				child.dirPath = normalizeRelPath(d.args[0])
			}
			totalScopes++
			if active {
				curScope.children = append(curScope.children, child)
			}
			scopeStack = append(scopeStack, child)
			continue
		}

		if !active || skippedScopeDepth > 0 {
			continue
		}

		switch d.name {
		case "documentroot":
			if len(d.args) >= 1 {
				if dr := normalizeRelPath(d.args[0]); dr != "" && len(docRoots) < maxDocRoots {
					docRoots = append(docRoots, dr)
				}
			}
		case "allowoverride":
			if curScope.kind == "directory" && curScope.dirPath != "" {
				allowOverrideDirs[curScope.dirPath] = allowOverridePermitsRewrite(d.args)
			}
		case "rewriteengine":
			if len(d.args) >= 1 {
				val := strings.ToLower(d.args[0])
				if val == "on" {
					curScope.rewriteEngineSet = true
					curScope.rewriteEngineOn = true
				} else if val == "off" {
					curScope.rewriteEngineSet = true
					curScope.rewriteEngineOn = false
				}
			}
		case "rewriteoptions":
			for _, opt := range d.args {
				switch strings.ToLower(opt) {
				case "inherit", "inheritbefore":
					curScope.inheritFromParent = true
				case "inheritdown", "inheritdownbefore":
					curScope.inheritDown = true
				}
			}
		case "rewritecond":
			if len(d.args) >= 2 {
				curScope.pendingConds = append(curScope.pendingConds, d.args[1])
			}
		case "rewriterule":
			conds := slices.Clone(curScope.pendingConds)
			curScope.pendingConds = nil
			curScope.candidates = append(curScope.candidates, ruleCandidate{
				file:         d.file,
				line:         d.line,
				args:         d.args,
				condPatterns: conds,
			})
		}
	}

	hits := collectScopeHitsIterative(root)
	htaccessDirs := selectHTAccessDirs(docRoots, allowOverrideDirs)
	return hits, htaccessDirs
}

func allowOverridePermitsRewrite(args []string) bool {
	for _, raw := range args {
		tok := strings.ToLower(strings.TrimSpace(raw))
		if tok == "none" {
			return false
		}
		if tok == "all" || tok == "fileinfo" {
			return true
		}
	}
	return false
}

func selectHTAccessDirs(docRoots []string, allowOverrideDirs map[string]bool) []string {
	if len(docRoots) == 0 || len(allowOverrideDirs) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, docRoot := range docRoots {
		if seen[docRoot] {
			continue
		}
		seen[docRoot] = true
		if effectiveAllowOverride(docRoot, allowOverrideDirs) {
			out = append(out, docRoot)
		}
	}
	slices.Sort(out)
	return out
}

func effectiveAllowOverride(docRoot string, allowOverrideDirs map[string]bool) bool {
	// Most specific matching <Directory> ancestor wins (Apache Directory merge).
	bestLen := -1
	allowed := false
	for dir, permits := range allowOverrideDirs {
		if docRoot == dir || strings.HasPrefix(docRoot, dir+"/") {
			if len(dir) > bestLen {
				bestLen = len(dir)
				allowed = permits
			}
		}
	}
	return allowed
}

func collectScopeHitsIterative(root *scopeFrame) []vulnerableRule {
	type workItem struct {
		frame             *scopeFrame
		parentEngineOn    bool
		parentInheritDown bool
	}
	stack := []workItem{{frame: root}}
	var hits []vulnerableRule
	for len(stack) > 0 {
		item := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		frame := item.frame

		effectiveEngine := false
		if frame.rewriteEngineSet {
			effectiveEngine = frame.rewriteEngineOn
		} else if item.parentEngineOn && (item.parentInheritDown || frame.inheritFromParent) {
			effectiveEngine = true
		}
		effectiveInheritDown := frame.inheritDown || item.parentInheritDown

		if effectiveEngine {
			for _, c := range frame.candidates {
				if isVulnerableRewriteRule(c.args, c.condPatterns) {
					hits = append(hits, vulnerableRule{file: c.file, line: c.line})
				}
			}
		}
		// Push children in reverse order so traversal stays deterministic top-down.
		for i := len(frame.children) - 1; i >= 0; i-- {
			stack = append(stack, workItem{
				frame:             frame.children[i],
				parentEngineOn:    effectiveEngine,
				parentInheritDown: effectiveInheritDown,
			})
		}
	}
	return hits
}

func evalIfModule(arg string, rewriteLoaded bool) bool {
	negated := false
	mod := strings.TrimSpace(arg)
	if strings.HasPrefix(mod, "!") {
		negated = true
		mod = strings.TrimSpace(mod[1:])
	}
	lower := strings.ToLower(mod)
	if lower == "mod_rewrite.c" || lower == "rewrite_module" {
		if negated {
			return !rewriteLoaded
		}
		return rewriteLoaded
	}
	return !negated
}

func isVulnerableRewriteRule(args []string, condPatterns []string) bool {
	if len(args) < 2 {
		return false
	}
	pattern := args[0]
	substitution := args[1]
	if substitution == "" || substitution == "-" {
		return false
	}

	lowerSub := strings.ToLower(substitution)
	for _, scheme := range []string{"http://", "https://", "ftp://", "ws://", "wss://", "//"} {
		if strings.HasPrefix(lowerSub, scheme) {
			return false
		}
	}

	if len(args) >= 3 && hasMitigatingFlags(args[2]) {
		return false
	}

	pathPart, _, _ := strings.Cut(substitution, "?")
	matches := backrefRe.FindAllStringSubmatchIndex(pathPart, -1)
	if len(matches) == 0 {
		return false
	}

	// Deduplicate backreferences ($0..$9 and %0..$9) and require a non-empty
	// trailing path suffix after the backref (CVE-2024-38474 truncates suffixes
	// after the injected %3F; prefix-only rewrites like `/new/$1` have no suffix).
	var seenDollar [10]bool
	var seenPercent [10]bool
	hasDollar := false
	hasPercent := false
	for _, idx := range matches {
		matchEnd := idx[1]
		if matchEnd >= len(pathPart) {
			continue
		}
		sigil := pathPart[idx[2]]
		digit := int(pathPart[idx[4]] - '0')
		if digit < 0 || digit > 9 {
			continue
		}
		if sigil == '%' {
			seenPercent[digit] = true
			hasPercent = true
		} else {
			seenDollar[digit] = true
			hasDollar = true
		}
	}

	if hasPercent && len(condPatterns) > 0 {
		condPattern, ok := lastRegexCondPattern(condPatterns)
		if ok {
			condRe, parseOK := parseRewritePattern(condPattern)
			for digit, used := range seenPercent {
				if !used {
					continue
				}
				if !parseOK || parsedCaptureCanMatchQuestionMark(condRe, digit) {
					return true
				}
			}
		}
	}

	if hasDollar {
		patRe, parseOK := parseRewritePattern(pattern)
		for digit, used := range seenDollar {
			if !used {
				continue
			}
			if !parseOK || parsedCaptureCanMatchQuestionMark(patRe, digit) {
				return true
			}
		}
	}
	return false
}

func lastRegexCondPattern(condPatterns []string) (string, bool) {
	// Apache binds %N to the last matched regex RewriteCond; non-regex file or
	// lexical comparison tests (!-f, !-d, =str, <str, >str) do not overwrite %N.
	for i := len(condPatterns) - 1; i >= 0; i-- {
		cond := strings.TrimPrefix(strings.TrimSpace(condPatterns[i]), "!")
		if cond == "" || strings.HasPrefix(cond, "-") || strings.HasPrefix(cond, "=") ||
			strings.HasPrefix(cond, "<") || strings.HasPrefix(cond, ">") {
			continue
		}
		return cond, true
	}
	return "", false
}

func hasMitigatingFlags(rawFlags string) bool {
	trimmed := strings.TrimSpace(rawFlags)
	if !strings.HasPrefix(trimmed, "[") || !strings.HasSuffix(trimmed, "]") {
		return false
	}
	inner := trimmed[1 : len(trimmed)-1]
	escapesQuestionMark := false
	excludesQuestionMark := false
	for _, rawTok := range strings.Split(inner, ",") {
		tok := strings.TrimSpace(rawTok)
		if tok == "" {
			continue
		}
		key, val, hasVal := strings.Cut(tok, "=")
		switch strings.ToUpper(strings.TrimSpace(key)) {
		case "R", "REDIRECT", "F", "FORBIDDEN", "G", "GONE", "P", "PROXY":
			return true
		case "B":
			// Unqualified [B] escapes all non-alphanumerics including '?'.
			// [B=chars] mitigates only when '?' is included (note Apache also
			// treats empty [B=] as escaping all characters; [B=x] does not
			// escape '?'). [BNP] alone or [B=x,BNP] does NOT escape '?'.
			if !hasVal || val == "" || strings.ContainsRune(val, '?') {
				escapesQuestionMark = true
			}
		case "BNE":
			if hasVal && strings.ContainsRune(val, '?') {
				excludesQuestionMark = true
			}
		}
	}
	return escapesQuestionMark && !excludesQuestionMark
}

func parseRewritePattern(pattern string) (*syntax.Regexp, bool) {
	if len(pattern) > maxPatternBytes {
		return nil, false
	}
	cleanPattern := strings.TrimPrefix(pattern, "!")
	re, err := syntax.Parse(cleanPattern, syntax.Perl)
	if err != nil {
		return nil, false
	}
	return re, true
}

func parsedCaptureCanMatchQuestionMark(re *syntax.Regexp, capIdx int) bool {
	if capIdx == 0 {
		return syntaxNodeMatchesQuestionMark(re)
	}
	capNode := findCaptureGroup(re, capIdx)
	if capNode == nil {
		return false
	}
	return syntaxNodeMatchesQuestionMark(capNode)
}

func findCaptureGroup(node *syntax.Regexp, capIdx int) *syntax.Regexp {
	if node == nil {
		return nil
	}
	if node.Op == syntax.OpCapture && node.Cap == capIdx {
		return node
	}
	for _, sub := range node.Sub {
		if found := findCaptureGroup(sub, capIdx); found != nil {
			return found
		}
	}
	return nil
}

func syntaxNodeMatchesQuestionMark(node *syntax.Regexp) bool {
	if node == nil {
		return false
	}
	const qmark = '?'
	switch node.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return true
	case syntax.OpLiteral:
		return slices.Contains(node.Rune, qmark)
	case syntax.OpCharClass:
		for i := 0; i+1 < len(node.Rune); i += 2 {
			if node.Rune[i] <= qmark && qmark <= node.Rune[i+1] {
				return true
			}
		}
		return false
	default:
		for _, sub := range node.Sub {
			if syntaxNodeMatchesQuestionMark(sub) {
				return true
			}
		}
		return false
	}
}

func readConfigBounded(fsys scalibrfs.FS, relPath string) ([]byte, bool) {
	if relPath == "" || !fs.ValidPath(relPath) {
		return nil, false
	}
	info, err := fsys.Stat(relPath)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > maxConfigFileBytes {
		return nil, false
	}
	f, err := fsys.Open(relPath)
	if err != nil {
		return nil, false
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxConfigFileBytes))
	if err != nil {
		return nil, false
	}
	return data, true
}

func normalizeRelPath(raw string) string {
	cleaned := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	cleaned = strings.TrimPrefix(cleaned, "/")
	cleaned = path.Clean(cleaned)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return ""
	}
	return cleaned
}

func joinRel(dir, elem string) string {
	if dir == "" || dir == "." {
		return elem
	}
	return path.Join(dir, elem)
}
