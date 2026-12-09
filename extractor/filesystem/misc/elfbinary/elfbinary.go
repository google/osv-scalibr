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

// Package elfbinary extracts software versions from standalone ELF application
// binaries (covering C, C++, and other compiled ELF binaries) by statically
// scanning their .rodata section (and .data for binaries whose version strings
// live in .data, such as HAProxy). It is strictly ELF-only and does not parse
// Windows PE or macOS Mach-O binaries.
package elfbinary

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"math"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/units"
	elfbinarymeta "github.com/google/osv-scalibr/extractor/filesystem/misc/elfbinary/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this extractor.
	Name = "misc/elfbinary"

	defaultMaxFileSizeBytes = 350 * units.MiB
	maxRodataScanBytes      = 128 * units.MiB
	// Cap distinct fallback version candidates tracked per section to bound
	// memory and CPU on crafted binaries with many version-like strings.
	maxFallbackVersions = 4096
	scanChunkSize       = int(64 * units.KiB)
	scanOverlapSize     = 256
)

type elfSectionRange struct {
	offset    int64
	size      int64
	truncated bool
}

var elfMagic = [4]byte{0x7f, 'E', 'L', 'F'}

// Extractor extracts software inventory from standalone ELF application binaries.
type Extractor struct {
	Stats            stats.Collector
	maxFileSizeBytes int64
}

// New returns a new ELF binary extractor configured from cfg.
func New(cfg *cpb.PluginConfig) (filesystem.Extractor, error) {
	maxFileSizeBytes := defaultMaxFileSizeBytes
	if cfg.GetMaxFileSizeBytes() > 0 {
		maxFileSizeBytes = cfg.GetMaxFileSizeBytes()
	}
	specific := plugin.FindConfig(cfg, func(c *cpb.PluginSpecificConfig) *cpb.ElfBinaryConfig {
		return c.GetElfBinary()
	})
	if specific.GetMaxFileSizeBytes() > 0 {
		maxFileSizeBytes = specific.GetMaxFileSizeBytes()
	}
	return &Extractor{maxFileSizeBytes: maxFileSizeBytes}, nil
}

// Name returns the unique name of this extractor.
func (e *Extractor) Name() string { return Name }

// Version returns the version of this extractor.
func (e *Extractor) Version() int { return 0 }

// Requirements returns the capabilities required by this extractor.
func (e *Extractor) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }

// FileRequired returns true if the file matches a supported binary basename,
// is a regular file, and does not exceed the configured size limit.
func (e *Extractor) FileRequired(api filesystem.FileAPI) bool {
	base := path.Base(filepath.ToSlash(api.Path()))
	if _, ok := binarySpecs[base]; !ok {
		return false
	}

	fileinfo, err := api.Stat()
	if err != nil {
		return false
	}
	if !fileinfo.Mode().IsRegular() {
		return false
	}
	if e.maxFileSizeBytes > 0 && fileinfo.Size() > e.maxFileSizeBytes {
		e.reportFileRequired(api.Path(), fileinfo.Size(), stats.FileRequiredResultSizeLimitExceeded)
		return false
	}

	e.reportFileRequired(api.Path(), fileinfo.Size(), stats.FileRequiredResultOK)
	return true
}

// Extract statically inspects the ELF .rodata section (and .data when enabled
// for the binary family, such as HAProxy) of a standalone ELF application
// binary and returns the detected software package.
func (e *Extractor) Extract(ctx context.Context, input *filesystem.ScanInput) (inventory.Inventory, error) {
	if err := ctx.Err(); err != nil {
		return inventory.Inventory{}, err
	}
	if input == nil || input.Reader == nil {
		return inventory.Inventory{}, errors.New("input or input.Reader is nil")
	}

	base := path.Base(filepath.ToSlash(input.Path))
	spec, ok := binarySpecs[base]
	if !ok {
		return inventory.Inventory{}, nil
	}

	// Streaming inputs verify the 4-byte ELF magic and enforce maxFileSizeBytes
	// before buffering into memory; io.ReaderAt inputs rely on FileRequired.
	ra, ok := input.Reader.(io.ReaderAt)
	if !ok {
		var magic [4]byte
		if _, err := io.ReadFull(input.Reader, magic[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return inventory.Inventory{}, nil
			}
			return inventory.Inventory{}, fmt.Errorf("read ELF magic for %q: %w", input.Path, err)
		}
		if magic != elfMagic {
			return inventory.Inventory{}, nil
		}

		limit := e.maxFileSizeBytes
		if limit <= 0 {
			limit = defaultMaxFileSizeBytes
		}
		if limit < int64(len(magic)) {
			return inventory.Inventory{}, fmt.Errorf("%w: %s read more than %d bytes from %q",
				filesystem.ErrExtractorMemoryLimitExceeded, e.Name(), limit, input.Path)
		}
		rest, err := io.ReadAll(io.LimitReader(input.Reader, limit-int64(len(magic))+1))
		if err != nil {
			return inventory.Inventory{}, fmt.Errorf("read streaming input for %q: %w", input.Path, err)
		}
		if int64(len(rest))+int64(len(magic)) > limit {
			return inventory.Inventory{}, fmt.Errorf("%w: %s read more than %d bytes from %q",
				filesystem.ErrExtractorMemoryLimitExceeded, e.Name(), limit, input.Path)
		}
		buf := make([]byte, len(magic)+len(rest))
		copy(buf, magic[:])
		copy(buf[len(magic):], rest)
		ra = bytes.NewReader(buf)
	} else if !hasELFMagic(ra) {
		return inventory.Inventory{}, nil
	}

	sections := findELFSections(ra, spec.scanData)
	if len(sections) == 0 {
		return inventory.Inventory{}, nil
	}

	var version string
	for _, sec := range sections {
		sr := io.NewSectionReader(ra, sec.offset, sec.size)
		v, excluded, err := scanSection(ctx, sr, spec, sec.truncated)
		if err != nil {
			return inventory.Inventory{}, err
		}
		// An exclusion marker in any section identifies the entire binary as a
		// fork/derivative (e.g., OpenResty/Angie or Valkey) sharing the same
		// basename, so later sections cannot belong to the target product.
		if excluded {
			return inventory.Inventory{}, nil
		}
		if version == "" && v != "" {
			version = v
			// When excludeMarkers are configured, continue scanning remaining
			// sections solely to verify no later section contains an exclusion
			// marker; version remains pinned to the first match.
			if len(spec.excludeMarkers) == 0 {
				break
			}
		}
	}
	if version == "" {
		return inventory.Inventory{}, nil
	}

	pkg := &extractor.Package{
		Name:     spec.product,
		Version:  version,
		PURLType: purl.TypeGeneric,
		Location: extractor.LocationFromPath(input.Path),
		Metadata: &elfbinarymeta.Metadata{
			Vendor:  spec.vendor,
			Product: spec.product,
		},
	}
	return inventory.Inventory{Packages: []*extractor.Package{pkg}}, nil
}

func (e *Extractor) reportFileRequired(filePath string, fileSizeBytes int64, result stats.FileRequiredResult) {
	if e.Stats == nil {
		return
	}
	e.Stats.AfterFileRequired(e.Name(), &stats.FileRequiredStats{
		Path:          filePath,
		Result:        result,
		FileSizeBytes: fileSizeBytes,
	})
}

func hasELFMagic(ra io.ReaderAt) bool {
	var magic [4]byte
	n, err := ra.ReadAt(magic[:], 0)
	if n != len(magic) || (err != nil && !errors.Is(err, io.EOF)) {
		return false
	}
	return magic == elfMagic
}

// findELFSections parses the ELF header via debug/elf.NewFile and returns
// valid, non-empty, uncompressed target sections in priority order: .rodata
// first, followed by .data when includeData is true. Each section's scan
// size is capped at maxRodataScanBytes (128 MiB), with truncated set to true
// when the section's declared size exceeds the cap.
func findELFSections(ra io.ReaderAt, includeData bool) []elfSectionRange {
	f, err := elf.NewFile(ra)
	if err != nil {
		return nil
	}
	if f.Type != elf.ET_EXEC && f.Type != elf.ET_DYN {
		return nil
	}

	names := []string{".rodata"}
	if includeData {
		names = append(names, ".data")
	}
	var out []elfSectionRange
	for _, name := range names {
		sec := f.Section(name)
		if sec == nil || sec.Type == elf.SHT_NOBITS || sec.Flags&elf.SHF_COMPRESSED != 0 || sec.Size == 0 {
			continue
		}
		scanSize := int64(min(sec.Size, uint64(maxRodataScanBytes)))
		if sec.Offset > uint64(math.MaxInt64)-uint64(scanSize) {
			continue
		}
		out = append(out, elfSectionRange{
			offset:    int64(sec.Offset),
			size:      scanSize,
			truncated: sec.Size > uint64(maxRodataScanBytes),
		})
	}
	return out
}

// scanSection streams an ELF section in overlapping windows and returns the
// extracted version string (empty when excluded or if no anchored or fallback
// match was found), a boolean reporting whether any exclusion marker in
// spec.excludeMarkers was matched, and any context cancellation error.
func scanSection(ctx context.Context, sr *io.SectionReader, spec *binarySpec, truncated bool) (string, bool, error) {
	// Prepend a synthetic NUL only at true section start (offset 0) and append
	// a synthetic NUL only at true section EOF (not mid-section or at
	// maxRodataScanBytes) so anchored patterns require explicit delimiters and
	// cannot truncate or spuriously match at internal chunk boundaries.
	buf := make([]byte, scanOverlapSize+scanChunkSize+1)
	buf[0] = 0
	overlap := 1
	// chunkBaseOffset is the section offset of buf[0] (-1 for the synthetic leading NUL).
	chunkBaseOffset := int64(-1)
	hasExcludeMarkers := len(spec.excludeMarkers) > 0
	var anchoredVersion string
	var fallbackCounts map[string]int
	anyMarkerSeen := len(spec.fallbackAnyMarkers) == 0
	seenAllBytes := make([]bool, len(spec.fallbackAllBytes))
	seenAllBytesCount := 0
	seenAllPatterns := make([]bool, len(spec.fallbackAllPatterns))
	seenAllPatternsCount := 0
	hasFallbackGate := len(spec.fallbackAnyMarkers) > 0 || len(spec.fallbackAllBytes) > 0 || len(spec.fallbackAllPatterns) > 0
	lastCountedStart := int64(-1)

	for {
		if err := ctx.Err(); err != nil {
			return "", false, err
		}

		n, err := sr.Read(buf[overlap : overlap+scanChunkSize])
		windowLen := overlap + n
		reachedTrueEOF := errors.Is(err, io.EOF) && !truncated
		appendedEOF := false
		if reachedTrueEOF && windowLen > 1 {
			buf[windowLen] = 0
			windowLen++
			appendedEOF = true
		}

		if n > 0 || appendedEOF {
			window := buf[:windowLen]
			if hasExcludeMarkers {
				for _, marker := range spec.excludeMarkers {
					if containsASCIIFold(window, marker) {
						return "", true, nil
					}
				}
			}
			if anchoredVersion == "" {
				for _, re := range spec.anchoredPatterns {
					if m := re.FindSubmatch(window); len(m) >= 2 {
						if !hasExcludeMarkers {
							return string(m[1]), false, nil
						}
						anchoredVersion = string(m[1])
						break
					}
				}
			}
			// Some binaries (such as Chrome/Chromium and Bazel-built Envoy) store
			// product identity markers and version strings as separate NUL-delimited
			// .rodata strings rather than a single contiguous banner. Track required
			// markers and count standalone NUL-delimited version candidates as a
			// marker-gated fallback when no anchored pattern matches.
			if anchoredVersion == "" && spec.fallbackVersionRe != nil && hasFallbackGate {
				if !anyMarkerSeen {
					for _, marker := range spec.fallbackAnyMarkers {
						if bytes.Contains(window, marker) {
							anyMarkerSeen = true
							break
						}
					}
				}
				if seenAllBytesCount < len(spec.fallbackAllBytes) {
					for i, marker := range spec.fallbackAllBytes {
						if !seenAllBytes[i] && bytes.Contains(window, marker) {
							seenAllBytes[i] = true
							seenAllBytesCount++
						}
					}
				}
				if seenAllPatternsCount < len(spec.fallbackAllPatterns) {
					for i, re := range spec.fallbackAllPatterns {
						if !seenAllPatterns[i] && re.Match(window) {
							seenAllPatterns[i] = true
							seenAllPatternsCount++
						}
					}
				}
				if fallbackCounts == nil {
					fallbackCounts = map[string]int{}
				}
				collectFallbackMatches(window, chunkBaseOffset, spec.fallbackVersionRe, fallbackCounts, &lastCountedStart)
			}
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			// Gracefully stop on truncated/malformed section reads.
			log.Debugf("stopped scanning ELF section after read error: %v", err)
			break
		}

		if windowLen > scanOverlapSize {
			copy(buf[:scanOverlapSize], buf[windowLen-scanOverlapSize:windowLen])
			chunkBaseOffset += int64(windowLen - scanOverlapSize)
			overlap = scanOverlapSize
		} else {
			overlap = windowLen
		}
	}

	if anchoredVersion != "" {
		return anchoredVersion, false, nil
	}

	// No anchored signature matched; if all required fallback markers were seen,
	// pick the most frequent standalone version candidate.
	allRequiredSeen := anyMarkerSeen &&
		seenAllBytesCount == len(spec.fallbackAllBytes) &&
		seenAllPatternsCount == len(spec.fallbackAllPatterns)
	if hasFallbackGate && allRequiredSeen && len(fallbackCounts) > 0 {
		return selectBestFallbackVersion(fallbackCounts), false, nil
	}
	return "", false, nil
}

// containsASCIIFold reports whether haystack contains lowerNeedle using ASCII
// case-insensitive matching without allocating. lowerNeedle must be lowercase.
func containsASCIIFold(haystack, lowerNeedle []byte) bool {
	n := len(lowerNeedle)
	if n == 0 {
		return true
	}
	if n > len(haystack) {
		return false
	}
	first := lowerNeedle[0]
	firstUpper := first
	if first >= 'a' && first <= 'z' {
		firstUpper = first - ('a' - 'A')
	}
	limit := len(haystack) - n
	for i := range limit + 1 {
		c := haystack[i]
		if c != first && c != firstUpper {
			continue
		}
		matched := true
		for j := 1; j < n; j++ {
			b := haystack[i+j]
			if b >= 'A' && b <= 'Z' {
				b |= 0x20
			}
			if b != lowerNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			return true
		}
	}
	return false
}

func collectFallbackMatches(window []byte, chunkBaseOffset int64, re *regexp.Regexp, counts map[string]int, lastCountedStart *int64) {
	pos := 0
	for pos < len(window) {
		loc := re.FindSubmatchIndex(window[pos:])
		if len(loc) < 4 {
			return
		}
		absStart := chunkBaseOffset + int64(pos+loc[2])
		if absStart > *lastCountedStart {
			verBytes := window[pos+loc[2] : pos+loc[3]]
			if _, exists := counts[string(verBytes)]; exists {
				counts[string(verBytes)]++
			} else if len(counts) < maxFallbackVersions {
				counts[string(verBytes)] = 1
			}
			*lastCountedStart = absStart
		}
		// Advance to the end of capture group 1 (the trailing NUL byte) so
		// adjacent NUL-delimited version strings are not skipped.
		pos += loc[3]
	}
}

func selectBestFallbackVersion(counts map[string]int) string {
	var bestVer string
	bestCount := -1
	for ver, count := range counts {
		if count > bestCount || (count == bestCount && compareDottedVersion(ver, bestVer) > 0) {
			bestVer = ver
			bestCount = count
		}
	}
	return bestVer
}

// compareDottedVersion is a deterministic tiebreaker called only by
// selectBestFallbackVersion when two fallback version candidates (e.g., Chrome
// 4-part milestones or Envoy 1.x semvers) have identical occurrence counts. It
// compares dotted integer core tuples and prefers release versions over
// hyphenated prereleases before falling back to lexical order.
func compareDottedVersion(a, b string) int {
	aCore, _, aHasPre := strings.Cut(a, "-")
	bCore, _, bHasPre := strings.Cut(b, "-")
	ap := strings.Split(aCore, ".")
	bp := strings.Split(bCore, ".")
	maxLen := max(len(ap), len(bp))
	for i := range maxLen {
		var ai, bi int
		if i < len(ap) {
			ai, _ = strconv.Atoi(ap[i])
		}
		if i < len(bp) {
			bi, _ = strconv.Atoi(bp[i])
		}
		if ai != bi {
			if ai > bi {
				return 1
			}
			return -1
		}
	}
	if aHasPre != bHasPre {
		if !aHasPre {
			return 1
		}
		return -1
	}
	return strings.Compare(a, b)
}
