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

// Package cppbinary extracts software versions from standalone C/C++ ELF
// application binaries by statically scanning their .rodata section (and .data
// for binaries whose version strings live in .data, such as HAProxy).
//
// Extract uses scalibrfs.NewReaderAt for random-access reads of ELF headers and
// target sections: zero-copy when input.Reader implements io.ReaderAt, and
// bounded in-memory buffering (capped by maxFileSizeBytes) for streaming
// io.Reader inputs.
package cppbinary

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/filesystem"
	"github.com/google/osv-scalibr/extractor/filesystem/internal/units"
	cppbinarymeta "github.com/google/osv-scalibr/extractor/filesystem/misc/cppbinary/metadata"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/purl"
	"github.com/google/osv-scalibr/stats"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name is the unique name of this extractor.
	Name = "misc/cppbinary"

	defaultMaxFileSizeBytes = 350 * units.MiB
	maxRodataScanBytes      = 128 * units.MiB
	// Cap ELF section header table and .shstrtab allocations to prevent OOM DoS on crafted binaries.
	maxELFSectionCount = 4096
	maxShstrtabBytes   = 4 * units.MiB
	// Callers only match ".rodata" and ".data"; bounding section name lookup
	// prevents O(shnum * len(shstrtab)) scanning/allocation on crafted binaries.
	maxSectionNameBytes = len(".rodata") + 1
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

type elfSectionHeader struct {
	name   uint32
	typ    elf.SectionType
	flags  elf.SectionFlag
	offset uint64
	size   uint64
}

var elfMagic = [4]byte{0x7f, 'E', 'L', 'F'}

// Extractor extracts software inventory from C/C++ ELF application binaries.
type Extractor struct {
	Stats            stats.Collector
	maxFileSizeBytes int64
}

// New returns a new C/C++ binary extractor configured from cfg.
func New(cfg *cpb.PluginConfig) (filesystem.Extractor, error) {
	maxFileSizeBytes := defaultMaxFileSizeBytes
	if cfg.GetMaxFileSizeBytes() > 0 {
		maxFileSizeBytes = cfg.GetMaxFileSizeBytes()
	}
	specific := plugin.FindConfig(cfg, func(c *cpb.PluginSpecificConfig) *cpb.CppBinaryConfig {
		return c.GetCppBinary()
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
// for the binary family, such as HAProxy) of a C/C++ application binary and
// returns the detected software package.
//
// Extract converts input.Reader via scalibrfs.NewReaderAt, performing
// zero-copy random-access reads when input.Reader implements io.ReaderAt and
// bounded in-memory buffering (capped by maxFileSizeBytes) for streaming
// inputs.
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

	if e.maxFileSizeBytes > 0 && input.Info != nil && input.Info.Size() > e.maxFileSizeBytes {
		return inventory.Inventory{}, fmt.Errorf("file %q exceeds max file size limit of %d bytes", input.Path, e.maxFileSizeBytes)
	}

	r := input.Reader
	if _, isReaderAt := r.(io.ReaderAt); !isReaderAt && e.maxFileSizeBytes > 0 && e.maxFileSizeBytes < math.MaxInt64 {
		r = io.LimitReader(r, e.maxFileSizeBytes+1)
	}
	ra, err := scalibrfs.NewReaderAt(r)
	if err != nil {
		return inventory.Inventory{}, fmt.Errorf("create ReaderAt for %q: %w", input.Path, err)
	}
	if err := e.checkReaderAtSize(ra, input.Path); err != nil {
		return inventory.Inventory{}, err
	}
	if !hasELFMagic(ra) {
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
		if excluded {
			return inventory.Inventory{}, nil
		}
		if version == "" && v != "" {
			version = v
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
		Metadata: &cppbinarymeta.Metadata{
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

func (e *Extractor) checkReaderAtSize(ra io.ReaderAt, filePath string) error {
	if e.maxFileSizeBytes <= 0 {
		return nil
	}
	if statter, ok := ra.(interface{ Stat() (fs.FileInfo, error) }); ok {
		if info, err := statter.Stat(); err == nil && info != nil {
			if info.Size() > e.maxFileSizeBytes {
				return fmt.Errorf("file %q exceeds max file size limit of %d bytes", filePath, e.maxFileSizeBytes)
			}
			return nil
		}
	}
	// defaultMaxFileSizeBytes is already 350 MiB; checking < math.MaxInt64 is
	// solely an integer-overflow guard before probing offset e.maxFileSizeBytes
	// when a caller explicitly configures a custom MaxFileSizeBytes.
	if e.maxFileSizeBytes < math.MaxInt64 {
		var probe [1]byte
		n, err := ra.ReadAt(probe[:], e.maxFileSizeBytes)
		if n > 0 {
			return fmt.Errorf("file %q exceeds max file size limit of %d bytes", filePath, e.maxFileSizeBytes)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return fmt.Errorf("check size for %q: %w", filePath, err)
		}
	}
	return nil
}

func hasELFMagic(ra io.ReaderAt) bool {
	var magic [4]byte
	if err := readFullAt(ra, magic[:], 0); err != nil {
		return false
	}
	return magic == elfMagic
}

func readFullAt(ra io.ReaderAt, buf []byte, off int64) error {
	n, err := ra.ReadAt(buf, off)
	if n == len(buf) && (err == nil || errors.Is(err, io.EOF)) {
		return nil
	}
	if err != nil {
		return err
	}
	return io.ErrUnexpectedEOF
}

// findELFSections parses the ELF header, section header table, and
// uncompressed .shstrtab with strict allocation bounds (avoiding debug/elf.NewFile
// program-header allocation and SHF_COMPRESSED decompression bombs).
//
// It returns valid, non-empty, uncompressed target sections in priority order:
// .rodata first, followed by .data when includeData is true. Each section's
// scan size is capped at maxRodataScanBytes (128 MiB), with truncated set to
// true when the section's declared size exceeds the cap.
func findELFSections(ra io.ReaderAt, includeData bool) []elfSectionRange {
	var ident [elf.EI_NIDENT]byte
	if err := readFullAt(ra, ident[:], 0); err != nil {
		return nil
	}
	if [4]byte(ident[:4]) != elfMagic {
		return nil
	}

	class := elf.Class(ident[elf.EI_CLASS])
	data := elf.Data(ident[elf.EI_DATA])
	var order binary.ByteOrder
	if data == elf.ELFDATA2LSB {
		order = binary.LittleEndian
	} else if data == elf.ELFDATA2MSB {
		order = binary.BigEndian
	} else {
		return nil
	}

	var elfType elf.Type
	var shoff uint64
	var shentsize, shnum, shstrndx uint16
	var expectedEntSize uint16

	if class == elf.ELFCLASS64 {
		var hdr elf.Header64
		if err := binary.Read(io.NewSectionReader(ra, 0, int64(binary.Size(hdr))), order, &hdr); err != nil {
			return nil
		}
		elfType = elf.Type(hdr.Type)
		shoff = hdr.Shoff
		shentsize = hdr.Shentsize
		shnum = hdr.Shnum
		shstrndx = hdr.Shstrndx
		expectedEntSize = uint16(binary.Size(elf.Section64{}))
	} else if class == elf.ELFCLASS32 {
		var hdr elf.Header32
		if err := binary.Read(io.NewSectionReader(ra, 0, int64(binary.Size(hdr))), order, &hdr); err != nil {
			return nil
		}
		elfType = elf.Type(hdr.Type)
		shoff = uint64(hdr.Shoff)
		shentsize = hdr.Shentsize
		shnum = hdr.Shnum
		shstrndx = hdr.Shstrndx
		expectedEntSize = uint16(binary.Size(elf.Section32{}))
	} else {
		return nil
	}

	if elfType != elf.ET_EXEC && elfType != elf.ET_DYN {
		return nil
	}
	if shoff == 0 || shentsize != expectedEntSize || shnum == 0 || shnum > maxELFSectionCount {
		return nil
	}
	if shstrndx == uint16(elf.SHN_UNDEF) || shstrndx >= shnum {
		return nil
	}

	tableSize := uint64(shnum) * uint64(shentsize)
	if shoff > uint64(math.MaxInt64)-tableSize {
		return nil
	}

	tableBytes := make([]byte, int(tableSize))
	if err := readFullAt(ra, tableBytes, int64(shoff)); err != nil {
		return nil
	}

	entSize := int(shentsize)
	shstrOff := int(shstrndx) * entSize
	shstrSec := parseSectionHeader(tableBytes[shstrOff:shstrOff+entSize], order, class)
	if shstrSec.typ == elf.SHT_NOBITS || shstrSec.flags&elf.SHF_COMPRESSED != 0 {
		return nil
	}
	if shstrSec.size == 0 || shstrSec.size > uint64(maxShstrtabBytes) {
		return nil
	}
	if shstrSec.offset > uint64(math.MaxInt64)-shstrSec.size {
		return nil
	}

	shstrtab := make([]byte, int(shstrSec.size))
	if err := readFullAt(ra, shstrtab, int64(shstrSec.offset)); err != nil {
		return nil
	}

	var rodataSec, dataSec elfSectionRange
	var foundRodata, foundData bool

	for i := range int(shnum) {
		off := i * entSize
		sec := parseSectionHeader(tableBytes[off:off+entSize], order, class)
		name := sectionName(shstrtab, sec.name)
		if name != ".rodata" && (!includeData || name != ".data") {
			continue
		}
		if sec.typ == elf.SHT_NOBITS || sec.flags&elf.SHF_COMPRESSED != 0 || sec.size == 0 {
			continue
		}
		isTruncated := sec.size > uint64(maxRodataScanBytes)
		scanSize := int64(min(sec.size, uint64(maxRodataScanBytes)))
		if sec.offset > uint64(math.MaxInt64)-uint64(scanSize) {
			continue
		}
		r := elfSectionRange{
			offset:    int64(sec.offset),
			size:      scanSize,
			truncated: isTruncated,
		}
		if name == ".rodata" && !foundRodata {
			rodataSec = r
			foundRodata = true
		} else if name == ".data" && !foundData {
			dataSec = r
			foundData = true
		}
		if foundRodata && (!includeData || foundData) {
			break
		}
	}

	var out []elfSectionRange
	if foundRodata {
		out = append(out, rodataSec)
	}
	if foundData {
		out = append(out, dataSec)
	}
	return out
}

func parseSectionHeader(buf []byte, order binary.ByteOrder, class elf.Class) elfSectionHeader {
	if class == elf.ELFCLASS64 {
		return elfSectionHeader{
			name:   order.Uint32(buf[0:4]),
			typ:    elf.SectionType(order.Uint32(buf[4:8])),
			flags:  elf.SectionFlag(order.Uint64(buf[8:16])),
			offset: order.Uint64(buf[24:32]),
			size:   order.Uint64(buf[32:40]),
		}
	}
	return elfSectionHeader{
		name:   order.Uint32(buf[0:4]),
		typ:    elf.SectionType(order.Uint32(buf[4:8])),
		flags:  elf.SectionFlag(order.Uint32(buf[8:12])),
		offset: uint64(order.Uint32(buf[16:20])),
		size:   uint64(order.Uint32(buf[20:24])),
	}
}

func sectionName(shstrtab []byte, nameOff uint32) string {
	if uint64(nameOff) >= uint64(len(shstrtab)) {
		return ""
	}
	rest := shstrtab[nameOff:]
	if len(rest) > maxSectionNameBytes {
		rest = rest[:maxSectionNameBytes]
	}
	end := bytes.IndexByte(rest, 0)
	if end < 0 {
		return ""
	}
	switch string(rest[:end]) {
	case ".rodata":
		return ".rodata"
	case ".data":
		return ".data"
	default:
		return ""
	}
}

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
