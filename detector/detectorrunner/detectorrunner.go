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

// Package detectorrunner provides a Run function to help with running detectors
package detectorrunner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/google/osv-scalibr/detector"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/log"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/stats"
)

// Run runs the specified detectors and returns their findings,
// as well as info about whether the plugin runs completed successfully.
//
// Per-detector panics, malformed findings, and advisory mismatches are isolated
// to the offending detector's plugin.Status and stats.Collector.AfterDetectorRun
// rather than failing the entire scan. When multiple detectors emit different
// GenericFindingAdvisory values for the same AdvisoryID, findings for that
// AdvisoryID are dropped across all emitting detectors and each fails while
// preserving non-colliding findings and healthy detectors.
func Run(ctx context.Context, c stats.Collector, detectors []detector.Detector, scanRoot *scalibrfs.ScanRoot, index *packageindex.PackageIndex) (inventory.Finding, []*plugin.Status, error) {
	outcomes := make([]outcome, 0, len(detectors))
	for _, d := range detectors {
		if isNilDetector(d) {
			continue
		}
		if ctx.Err() != nil {
			for _, o := range outcomes {
				c.AfterDetectorRun(o.name, o.duration, o.finalErr())
			}
			return inventory.Finding{}, nil, ctx.Err()
		}
		start := time.Now()
		result, scanErr := scan(ctx, d, scanRoot, index)
		duration := time.Since(start)
		outcomes = append(outcomes, buildOutcome(d, duration, result, scanErr))
	}

	resolveCrossDetectorConflicts(outcomes)

	findings := inventory.Finding{}
	statuses := make([]*plugin.Status, 0, len(outcomes))
	for _, o := range outcomes {
		err := o.finalErr()
		c.AfterDetectorRun(o.det.Name(), o.duration, err)
		findings.PackageVulns = append(findings.PackageVulns, o.packageVulns...)
		findings.GenericFindings = append(findings.GenericFindings, o.genericFindings...)
		statuses = append(statuses, plugin.StatusFromErr(o.det, false, err, nil))
	}
	return findings, statuses, nil
}

type outcome struct {
	det             detector.Detector
	name            string
	duration        time.Duration
	errs            []error
	packageVulns    []*inventory.PackageVuln
	genericFindings []*inventory.GenericFinding
	advisories      map[inventory.AdvisoryID]inventory.GenericFindingAdvisory
}

func (o outcome) finalErr() error {
	switch len(o.errs) {
	case 0:
		return nil
	case 1:
		return o.errs[0]
	default:
		return errors.Join(o.errs...)
	}
}

func scan(ctx context.Context, d detector.Detector, scanRoot *scalibrfs.ScanRoot, index *packageindex.PackageIndex) (res inventory.Finding, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Errorf("detector %q panicked: %v\n%s", safeName(d), r, debug.Stack())
			res = inventory.Finding{}
			err = fmt.Errorf("detector %q panicked: %v", safeName(d), r)
		}
	}()
	return d.Scan(ctx, scanRoot, index)
}

func buildOutcome(d detector.Detector, duration time.Duration, result inventory.Finding, scanErr error) outcome {
	var (
		nilPkgVulnCount  int
		missingVulnCount int
		nilGenericCount  int
		missingAdvCount  int
		missingIDCount   int
	)

	var validPkgVulns []*inventory.PackageVuln
	for _, v := range result.PackageVulns {
		if v == nil {
			nilPkgVulnCount++
			continue
		}
		if v.Vulnerability == nil {
			missingVulnCount++
			continue
		}
		copyV := *v
		copyV.Plugins = []string{safeName(d)}
		validPkgVulns = append(validPkgVulns, &copyV)
	}

	advisories := make(map[inventory.AdvisoryID]inventory.GenericFindingAdvisory)
	selfConflicts := make(map[inventory.AdvisoryID]bool)
	var candidateGeneric []*inventory.GenericFinding
	for _, f := range result.GenericFindings {
		if f == nil {
			nilGenericCount++
			continue
		}
		if f.Adv == nil {
			missingAdvCount++
			continue
		}
		if f.Adv.ID == nil {
			missingIDCount++
			continue
		}
		id := *f.Adv.ID
		cloned := cloneAdvisory(f.Adv)
		if prev, ok := advisories[id]; ok {
			if !reflect.DeepEqual(prev, cloned) {
				selfConflicts[id] = true
			}
		} else {
			advisories[id] = cloned
		}
		candidateGeneric = append(candidateGeneric, f)
	}

	var errs []error
	if scanErr != nil {
		errs = append(errs, scanErr)
	}
	errs = appendCountedErr(errs, nilPkgVulnCount, "package vuln is nil")
	errs = appendCountedErr(errs, missingVulnCount, "package vuln has no vulnerability set")
	errs = appendCountedErr(errs, nilGenericCount, "generic finding is nil")
	errs = appendCountedErr(errs, missingAdvCount, "finding has no advisory set")
	errs = appendCountedErr(errs, missingIDCount, "finding has no advisory ID set")

	if len(selfConflicts) > 0 {
		for _, id := range sortedAdvisoryIDs(selfConflicts) {
			delete(advisories, id)
			errs = append(errs, fmt.Errorf("multiple non-identical advisories with ID %v", &id))
		}
	}

	var validGeneric []*inventory.GenericFinding
	for _, f := range candidateGeneric {
		if selfConflicts[*f.Adv.ID] {
			continue
		}
		copyF := *f
		advCopy := cloneAdvisory(f.Adv)
		copyF.Adv = &advCopy
		copyF.Plugins = []string{safeName(d)}
		validGeneric = append(validGeneric, &copyF)
	}

	return outcome{
		det:             d,
		name:            safeName(d),
		duration:        duration,
		errs:            errs,
		packageVulns:    validPkgVulns,
		genericFindings: validGeneric,
		advisories:      advisories,
	}
}

func appendCountedErr(errs []error, count int, msg string) []error {
	if count == 0 {
		return errs
	}
	if count == 1 {
		return append(errs, errors.New(msg))
	}
	return append(errs, fmt.Errorf("%s (%d findings)", msg, count))
}

func resolveCrossDetectorConflicts(outcomes []outcome) {
	emittersByID := make(map[inventory.AdvisoryID][]int)
	multiEmitterIDs := make(map[inventory.AdvisoryID]bool)
	for i, o := range outcomes {
		for id := range o.advisories {
			emittersByID[id] = append(emittersByID[id], i)
			if len(emittersByID[id]) > 1 {
				multiEmitterIDs[id] = true
			}
		}
	}

	if len(multiEmitterIDs) == 0 {
		return
	}

	dropped := make(map[int]map[inventory.AdvisoryID]bool)
	for _, id := range sortedAdvisoryIDs(multiEmitterIDs) {
		emitters := emittersByID[id]
		if !hasAdvisoryConflict(outcomes, emitters, id) {
			continue
		}
		for _, idx := range emitters {
			if dropped[idx] == nil {
				dropped[idx] = make(map[inventory.AdvisoryID]bool)
			}
			dropped[idx][id] = true
			outcomes[idx].errs = append(outcomes[idx].errs, crossConflictError(id, outcomes, emitters, idx))
		}
	}

	for idx, drop := range dropped {
		outcomes[idx].genericFindings = slices.DeleteFunc(outcomes[idx].genericFindings, func(f *inventory.GenericFinding) bool {
			return drop[*f.Adv.ID]
		})
	}
}

func hasAdvisoryConflict(outcomes []outcome, emitters []int, id inventory.AdvisoryID) bool {
	first := outcomes[emitters[0]].advisories[id]
	for _, idx := range emitters[1:] {
		if !reflect.DeepEqual(first, outcomes[idx].advisories[id]) {
			return true
		}
	}
	return false
}

func crossConflictError(id inventory.AdvisoryID, outcomes []outcome, emitters []int, selfIdx int) error {
	selfAdv := outcomes[selfIdx].advisories[id]
	peerSet := make(map[string]bool)
	for _, idx := range emitters {
		if idx == selfIdx {
			continue
		}
		if !reflect.DeepEqual(selfAdv, outcomes[idx].advisories[id]) {
			peerSet[outcomes[idx].name] = true
		}
	}
	peers := slices.Sorted(maps.Keys(peerSet))
	return fmt.Errorf("multiple non-identical advisories with ID %v (conflicts with %s)", &id, strings.Join(peers, ", "))
}

func cloneAdvisory(a *inventory.GenericFindingAdvisory) inventory.GenericFindingAdvisory {
	c := *a
	if a.ID != nil {
		id := *a.ID
		c.ID = &id
	}
	return c
}

func sortedAdvisoryIDs(set map[inventory.AdvisoryID]bool) []inventory.AdvisoryID {
	return slices.SortedFunc(maps.Keys(set), func(a, b inventory.AdvisoryID) int {
		return cmp.Or(
			cmp.Compare(a.Publisher, b.Publisher),
			cmp.Compare(a.Reference, b.Reference),
		)
	})
}

// safeName returns d.Name(), recovering if it panics, so a faulty detector
// cannot bypass per-detector panic isolation.
func safeName(d detector.Detector) (name string) {
	defer func() {
		if recover() != nil {
			name = "<unknown detector>"
		}
	}()
	return d.Name()
}

// isNilDetector reports whether d is nil, including a typed-nil pointer
// wrapped in the interface.
func isNilDetector(d detector.Detector) bool {
	if d == nil {
		return true
	}
	v := reflect.ValueOf(d)
	return v.Kind() == reflect.Pointer && v.IsNil()
}
