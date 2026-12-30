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

package detectorrunner_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/detector"
	"github.com/google/osv-scalibr/detector/detectorrunner"
	"github.com/google/osv-scalibr/extractor"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/location"
	"github.com/google/osv-scalibr/inventory/vex"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/stats"
	fd "github.com/google/osv-scalibr/testing/fakedetector"
	"github.com/google/osv-scalibr/testing/fakefs"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/testing/protocmp"
)

type customDetector struct {
	name        string
	version     int
	scanFinding inventory.Finding
	scanErr     error
	panicMsg    string
	panicName   bool
	onScan      func()
}

func (c *customDetector) Name() string {
	if c.panicName {
		panic("name boom")
	}
	return c.name
}
func (c *customDetector) Version() int                       { return c.version }
func (c *customDetector) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }
func (c *customDetector) RequiredExtractors() []string       { return nil }
func (c *customDetector) DetectedFinding() inventory.Finding { return inventory.Finding{} }
func (c *customDetector) Scan(_ context.Context, _ *scalibrfs.ScanRoot, _ *packageindex.PackageIndex) (inventory.Finding, error) {
	if c.onScan != nil {
		c.onScan()
	}
	if c.panicMsg != "" {
		panic(c.panicMsg)
	}
	return c.scanFinding, c.scanErr
}

type recordingStats struct {
	stats.NoopCollector

	detectorErrs map[string]error
	calledOrder  []string
}

func (r *recordingStats) AfterDetectorRun(name string, _ time.Duration, err error) {
	if r.detectorErrs == nil {
		r.detectorErrs = make(map[string]error)
	}
	r.detectorErrs[name] = err
	r.calledOrder = append(r.calledOrder, name)
}

func TestRun(t *testing.T) {
	finding1 := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID: &inventory.AdvisoryID{
				Publisher: "CVE",
				Reference: "CVE-1234",
			},
			Sev: inventory.SeverityMedium,
		},
	}
	identicalFinding1 := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID: &inventory.AdvisoryID{
				Publisher: "CVE",
				Reference: "CVE-1234",
			},
			Sev: inventory.SeverityMedium,
		},
	}
	conflictingFinding1 := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID:    finding1.Adv.ID,
			Title: "different title",
		},
	}
	finding2 := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID: &inventory.AdvisoryID{
				Publisher: "CVE",
				Reference: "CVE-5678",
			},
		},
	}
	conflictingFinding2 := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID:    finding2.Adv.ID,
			Title: "different title 2",
		},
	}
	findingADV := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID: &inventory.AdvisoryID{
				Publisher: "ADV",
				Reference: "ADV-0001",
			},
		},
	}
	conflictingFindingADV := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID:    findingADV.Adv.ID,
			Title: "different title adv",
		},
	}
	findingNoAdvisory := &inventory.GenericFinding{}
	findingNoAdvisoryID := &inventory.GenericFinding{Adv: &inventory.GenericFindingAdvisory{}}
	packageVuln := &inventory.PackageVuln{
		Vulnerability: &osvpb.Vulnerability{Id: "CVE-9012"},
	}
	det1 := fd.New().WithName("det1").WithVersion(1)
	det2 := fd.New().WithName("det2").WithVersion(2)
	det3 := fd.New().WithName("det3").WithVersion(3)
	success := &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}

	testCases := []struct {
		desc         string
		det          []detector.Detector
		wantFindings inventory.Finding
		wantStatus   []*plugin.Status
	}{
		{
			desc: "Plugins_successful",
			det: []detector.Detector{
				det1.WithGenericFinding(finding1),
				det2.WithGenericFinding(finding2),
			},
			wantFindings: inventory.Finding{
				GenericFindings: []*inventory.GenericFinding{
					withDetectorName(finding1, "det1"),
					withDetectorName(finding2, "det2"),
				},
			},
			wantStatus: []*plugin.Status{
				{Name: "det1", Version: 1, Status: success},
				{Name: "det2", Version: 2, Status: success},
			},
		},
		{
			desc: "One_plugin_failed",
			det: []detector.Detector{
				det1.WithGenericFinding(finding1),
				det2.WithErr(errors.New("detection failed")),
			},
			wantFindings: inventory.Finding{
				GenericFindings: []*inventory.GenericFinding{withDetectorName(finding1, "det1")},
			},
			wantStatus: []*plugin.Status{
				{Name: "det1", Version: 1, Status: success},
				{Name: "det2", Version: 2, Status: &plugin.ScanStatus{
					Status: plugin.ScanStatusFailed, FailureReason: "detection failed",
				}},
			},
		},
		{
			desc: "Duplicate_findings_with_identical_advisories",
			det: []detector.Detector{
				det1.WithGenericFinding(finding1),
				det2.WithGenericFinding(identicalFinding1),
			},
			wantFindings: inventory.Finding{GenericFindings: []*inventory.GenericFinding{
				withDetectorName(finding1, "det1"),
				withDetectorName(finding1, "det2"),
			}},
			wantStatus: []*plugin.Status{
				{Name: "det1", Version: 1, Status: success},
				{Name: "det2", Version: 2, Status: success},
			},
		},
		{
			// Single detector emitting multiple findings with the same AdvisoryID and identical Adv.
			desc: "Intra_detector_identical_advisories",
			det: []detector.Detector{
				&customDetector{
					name:    "det_multi_target",
					version: 1,
					scanFinding: inventory.Finding{
						GenericFindings: []*inventory.GenericFinding{
							{Adv: finding1.Adv, Target: &inventory.GenericFindingTargetDetails{Extra: "target-a"}},
							{Adv: identicalFinding1.Adv, Target: &inventory.GenericFindingTargetDetails{Extra: "target-b"}},
						},
					},
				},
			},
			wantFindings: inventory.Finding{
				GenericFindings: []*inventory.GenericFinding{
					withDetectorName(&inventory.GenericFinding{Adv: finding1.Adv, Target: &inventory.GenericFindingTargetDetails{Extra: "target-a"}}, "det_multi_target"),
					withDetectorName(&inventory.GenericFinding{Adv: finding1.Adv, Target: &inventory.GenericFindingTargetDetails{Extra: "target-b"}}, "det_multi_target"),
				},
			},
			wantStatus: []*plugin.Status{
				{Name: "det_multi_target", Version: 1, Status: success},
			},
		},
		{
			// Conflicting advisories between two detectors drop only the colliding ID and
			// fail those detectors while preserving their non-colliding findings, package
			// vulns, and unrelated healthy detectors.
			desc: "Cross_detector_advisory_conflict",
			det: []detector.Detector{
				&customDetector{
					name:    "det1",
					version: 1,
					scanFinding: inventory.Finding{
						GenericFindings: []*inventory.GenericFinding{finding1, finding2},
						PackageVulns:    []*inventory.PackageVuln{packageVuln},
					},
				},
				det2.WithGenericFinding(conflictingFinding1),
				det3.WithGenericFinding(finding2),
			},
			wantFindings: inventory.Finding{
				PackageVulns: []*inventory.PackageVuln{pkgVulnWithDetectorName(packageVuln, "det1")},
				GenericFindings: []*inventory.GenericFinding{
					withDetectorName(finding2, "det1"),
					withDetectorName(finding2, "det3"),
				},
			},
			wantStatus: []*plugin.Status{
				{Name: "det1", Version: 1, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: "multiple non-identical advisories with ID &{CVE CVE-1234} (conflicts with det2)",
				}},
				{Name: "det2", Version: 2, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: "multiple non-identical advisories with ID &{CVE CVE-1234} (conflicts with det1)",
				}},
				{Name: "det3", Version: 3, Status: success},
			},
		},
		{
			// Multiple conflicting AdvisoryIDs in a single Run are reported in deterministic
			// Publisher, then Reference order.
			desc: "Multiple_conflicting_advisory_ids",
			det: []detector.Detector{
				&customDetector{
					name:    "det1",
					version: 1,
					scanFinding: inventory.Finding{
						GenericFindings: []*inventory.GenericFinding{finding2, finding1, findingADV},
					},
				},
				&customDetector{
					name:    "det2",
					version: 2,
					scanFinding: inventory.Finding{
						GenericFindings: []*inventory.GenericFinding{conflictingFinding2, conflictingFinding1, conflictingFindingADV},
					},
				},
			},
			wantFindings: inventory.Finding{},
			wantStatus: []*plugin.Status{
				{Name: "det1", Version: 1, Status: &plugin.ScanStatus{
					Status: plugin.ScanStatusFailed,
					FailureReason: "multiple non-identical advisories with ID &{ADV ADV-0001} (conflicts with det2)\n" +
						"multiple non-identical advisories with ID &{CVE CVE-1234} (conflicts with det2)\n" +
						"multiple non-identical advisories with ID &{CVE CVE-5678} (conflicts with det2)",
				}},
				{Name: "det2", Version: 2, Status: &plugin.ScanStatus{
					Status: plugin.ScanStatusFailed,
					FailureReason: "multiple non-identical advisories with ID &{ADV ADV-0001} (conflicts with det1)\n" +
						"multiple non-identical advisories with ID &{CVE CVE-1234} (conflicts with det1)\n" +
						"multiple non-identical advisories with ID &{CVE CVE-5678} (conflicts with det1)",
				}},
			},
		},
		{
			// Intra-detector inconsistent advisories drop only the conflicting ID for that
			// detector while preserving non-colliding findings and healthy peer detectors.
			desc: "Intra_detector_advisory_conflict",
			det: []detector.Detector{
				&customDetector{
					name:    "det_self_conflict",
					version: 1,
					scanFinding: inventory.Finding{
						GenericFindings: []*inventory.GenericFinding{finding1, conflictingFinding1, finding2},
						PackageVulns:    []*inventory.PackageVuln{packageVuln},
					},
				},
				det2.WithGenericFinding(identicalFinding1),
			},
			wantFindings: inventory.Finding{
				PackageVulns: []*inventory.PackageVuln{pkgVulnWithDetectorName(packageVuln, "det_self_conflict")},
				GenericFindings: []*inventory.GenericFinding{
					withDetectorName(finding2, "det_self_conflict"),
					withDetectorName(finding1, "det2"),
				},
			},
			wantStatus: []*plugin.Status{
				{Name: "det_self_conflict", Version: 1, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: "multiple non-identical advisories with ID &{CVE CVE-1234}",
				}},
				{Name: "det2", Version: 2, Status: success},
			},
		},
		{
			// Repeated malformed findings from one detector are collapsed into counted errors.
			desc: "Repeated_invalid_findings_deduplicated",
			det: []detector.Detector{
				&customDetector{
					name:    "noisy_invalid",
					version: 1,
					scanFinding: inventory.Finding{
						GenericFindings: []*inventory.GenericFinding{
							findingNoAdvisory, findingNoAdvisory, findingNoAdvisory,
							findingNoAdvisoryID,
						},
					},
				},
				det2.WithGenericFinding(finding2),
			},
			wantFindings: inventory.Finding{
				GenericFindings: []*inventory.GenericFinding{
					withDetectorName(finding2, "det2"),
				},
			},
			wantStatus: []*plugin.Status{
				{Name: "noisy_invalid", Version: 1, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: "finding has no advisory set (3 findings)\nfinding has no advisory ID set",
				}},
				{Name: "det2", Version: 2, Status: success},
			},
		},
		{
			// Nil detectors, nil finding/vuln elements, and panics are isolated per detector.
			desc: "Nil_and_panic_isolated",
			det: []detector.Detector{
				nil,
				&customDetector{
					name:    "nil_emitter",
					version: 1,
					scanFinding: inventory.Finding{
						GenericFindings: []*inventory.GenericFinding{nil, finding2},
						PackageVulns:    []*inventory.PackageVuln{nil, {}, packageVuln},
					},
				},
				&customDetector{
					name:     "panicking_det",
					version:  1,
					panicMsg: "boom",
				},
				det3.WithGenericFinding(finding1),
			},
			wantFindings: inventory.Finding{
				PackageVulns: []*inventory.PackageVuln{pkgVulnWithDetectorName(packageVuln, "nil_emitter")},
				GenericFindings: []*inventory.GenericFinding{
					withDetectorName(finding2, "nil_emitter"),
					withDetectorName(finding1, "det3"),
				},
			},
			wantStatus: []*plugin.Status{
				{Name: "nil_emitter", Version: 1, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: "package vuln is nil\npackage vuln has no vulnerability set\ngeneric finding is nil",
				}},
				{Name: "panicking_det", Version: 1, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: `detector "panicking_det" panicked: boom`,
				}},
				{Name: "det3", Version: 3, Status: success},
			},
		},
		{
			// Scan errors and validation errors from the same detector are merged.
			desc: "Scan_and_validation_errors_merged",
			det: []detector.Detector{
				&customDetector{
					name:        "partial_err_det",
					version:     1,
					scanFinding: inventory.Finding{GenericFindings: []*inventory.GenericFinding{findingNoAdvisory}},
					scanErr:     errors.New("permission denied"),
				},
			},
			wantFindings: inventory.Finding{},
			wantStatus: []*plugin.Status{
				{Name: "partial_err_det", Version: 1, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: "permission denied\nfinding has no advisory set",
				}},
			},
		},
		{
			desc: "Three_detector_conflict",
			det: []detector.Detector{
				det1.WithGenericFinding(finding1),
				det2.WithGenericFinding(conflictingFinding1),
				det3.WithGenericFinding(identicalFinding1),
			},
			wantFindings: inventory.Finding{},
			wantStatus: []*plugin.Status{
				{Name: "det1", Version: 1, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: "multiple non-identical advisories with ID &{CVE CVE-1234} (conflicts with det2)",
				}},
				{Name: "det2", Version: 2, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: "multiple non-identical advisories with ID &{CVE CVE-1234} (conflicts with det1, det3)",
				}},
				{Name: "det3", Version: 3, Status: &plugin.ScanStatus{
					Status:        plugin.ScanStatusFailed,
					FailureReason: "multiple non-identical advisories with ID &{CVE CVE-1234} (conflicts with det2)",
				}},
			},
		},
		{
			desc: "Package_and_generic_vulns",
			det: []detector.Detector{
				det1.WithGenericFinding(finding1),
				det2.WithPackageVuln(packageVuln),
			},
			wantFindings: inventory.Finding{
				GenericFindings: []*inventory.GenericFinding{withDetectorName(finding1, "det1")},
				PackageVulns:    []*inventory.PackageVuln{pkgVulnWithDetectorName(packageVuln, "det2")},
			},
			wantStatus: []*plugin.Status{
				{Name: "det1", Version: 1, Status: success},
				{Name: "det2", Version: 2, Status: success},
			},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			px, _ := packageindex.New([]*extractor.Package{})
			tmp := t.TempDir()
			recStats := &recordingStats{}
			gotFindings, gotStatus, err := detectorrunner.Run(
				t.Context(), recStats, tc.det, fakefs.RealFSScanRoot(t, tmp), px,
			)
			if err != nil {
				t.Errorf("detectorrunner.Run(%s) err = %v, want nil", tc.desc, err)
			}
			if diff := cmp.Diff(tc.wantFindings, gotFindings, protocmp.Transform()); diff != "" {
				t.Errorf("detectorrunner.Run(%s) unexpected findings (-want +got):\n%s", tc.desc, diff)
			}
			if diff := cmp.Diff(tc.wantStatus, gotStatus); diff != "" {
				t.Errorf("detectorrunner.Run(%s) unexpected status (-want +got):\n%s", tc.desc, diff)
			}
			var wantOrder []string
			for _, s := range tc.wantStatus {
				wantOrder = append(wantOrder, s.Name)
				statErr, called := recStats.detectorErrs[s.Name]
				if !called {
					t.Errorf("detectorrunner.Run(%s): AfterDetectorRun(%q) was not called", tc.desc, s.Name)
					continue
				}
				if s.Status.Status == plugin.ScanStatusFailed {
					if statErr == nil || statErr.Error() != s.Status.FailureReason {
						t.Errorf("detectorrunner.Run(%s): AfterDetectorRun(%q) err = %v, want %q", tc.desc, s.Name, statErr, s.Status.FailureReason)
					}
				} else if statErr != nil {
					t.Errorf("detectorrunner.Run(%s): AfterDetectorRun(%q) err = %v, want nil", tc.desc, s.Name, statErr)
				}
			}
			if diff := cmp.Diff(wantOrder, recStats.calledOrder); diff != "" {
				t.Errorf("detectorrunner.Run(%s): AfterDetectorRun calledOrder diff (-want +got):\n%s", tc.desc, diff)
			}
		})
	}
}

func TestRunContextCancelledFlushesCompletedStatsOnly(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	finding1 := &inventory.GenericFinding{
		Adv: &inventory.GenericFindingAdvisory{
			ID: &inventory.AdvisoryID{Publisher: "CVE", Reference: "CVE-1234"},
		},
	}
	firstErr := errors.New("partial scan err")
	secondCalled := false
	dets := []detector.Detector{
		&customDetector{
			name:        "first",
			version:     1,
			scanFinding: inventory.Finding{GenericFindings: []*inventory.GenericFinding{finding1}},
			scanErr:     firstErr,
			onScan:      cancel,
		},
		&customDetector{
			name:    "second_skipped",
			version: 1,
			onScan:  func() { secondCalled = true },
		},
	}
	px, _ := packageindex.New(nil)
	recStats := &recordingStats{}
	gotFindings, gotStatus, err := detectorrunner.Run(ctx, recStats, dets, fakefs.RealFSScanRoot(t, t.TempDir()), px)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("detectorrunner.Run(canceled) err = %v, want %v", err, context.Canceled)
	}
	if diff := cmp.Diff(inventory.Finding{}, gotFindings, protocmp.Transform()); diff != "" {
		t.Errorf("detectorrunner.Run(canceled) findings diff (-want +got):\n%s", diff)
	}
	if gotStatus != nil {
		t.Errorf("detectorrunner.Run(canceled) status = %v, want nil", gotStatus)
	}
	if secondCalled {
		t.Error("second_skipped.Scan() was called after context cancellation, want skipped")
	}
	if diff := cmp.Diff([]string{"first"}, recStats.calledOrder); diff != "" {
		t.Errorf("detectorrunner.Run(canceled): AfterDetectorRun calledOrder diff (-want +got):\n%s", diff)
	}
	if !errors.Is(recStats.detectorErrs["first"], firstErr) {
		t.Errorf("detectorrunner.Run(canceled): AfterDetectorRun(%q) err = %v, want %v", "first", recStats.detectorErrs["first"], firstErr)
	}
}

func TestRunPreservesExactScanErrSentinel(t *testing.T) {
	sentinel := errors.New("boom sentinel")
	recStats := &recordingStats{}
	px, _ := packageindex.New(nil)
	_, _, err := detectorrunner.Run(
		t.Context(),
		recStats,
		[]detector.Detector{fd.New().WithName("det1").WithVersion(1).WithErr(sentinel)},
		fakefs.RealFSScanRoot(t, t.TempDir()),
		px,
	)
	if err != nil {
		t.Fatalf("detectorrunner.Run() err = %v, want nil", err)
	}
	//nolint:errorlint // Intentionally verify exact unwrapped sentinel identity.
	if recStats.detectorErrs["det1"] != sentinel {
		t.Errorf("detectorrunner.Run(): AfterDetectorRun(%q) err = %v, want exact sentinel %v", "det1", recStats.detectorErrs["det1"], sentinel)
	}
}

func withDetectorName(f *inventory.GenericFinding, det string) *inventory.GenericFinding {
	c := *f
	c.Plugins = []string{det}
	return &c
}

func pkgVulnWithDetectorName(v *inventory.PackageVuln, det string) *inventory.PackageVuln {
	c := *v
	c.Plugins = []string{det}
	return &c
}

func TestRunNamePanicIsolated(t *testing.T) {
	for _, tc := range []struct {
		desc     string
		det      *customDetector
		wantFail bool
	}{
		{desc: "name_panics_scan_ok", det: &customDetector{panicName: true, version: 1}},
		{desc: "name_panics_scan_panics", det: &customDetector{panicName: true, version: 1, panicMsg: "scan boom"}, wantFail: true},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			px, _ := packageindex.New(nil)
			_, statuses, err := detectorrunner.Run(t.Context(), &recordingStats{},
				[]detector.Detector{tc.det}, fakefs.RealFSScanRoot(t, t.TempDir()), px)
			if err != nil {
				t.Fatalf("Run() err = %v, want nil", err)
			}
			if len(statuses) != 1 || statuses[0].Name != "<unknown>" {
				t.Fatalf("statuses = %+v, want one <unknown>", statuses)
			}
			if tc.wantFail && statuses[0].Status.Status != plugin.ScanStatusFailed {
				t.Errorf("status = %v, want FAILED", statuses[0].Status)
			}
		})
	}
}

func TestRunTypedNilDetectorSkipped(t *testing.T) {
	var det *customDetector
	px, _ := packageindex.New(nil)
	_, statuses, err := detectorrunner.Run(t.Context(), &recordingStats{},
		[]detector.Detector{det}, fakefs.RealFSScanRoot(t, t.TempDir()), px)
	if err != nil || len(statuses) != 0 {
		t.Fatalf("Run() = statuses %v, err %v; want none, nil", statuses, err)
	}
}

type testMetadata struct{ Values []string }

func (*testMetadata) IsProtoable() {}

func TestRunDeepCopiesFindings(t *testing.T) {
	vuln := &osvpb.Vulnerability{Id: "CVE-1", Aliases: []string{"orig"}}
	meta := &testMetadata{Values: []string{"orig"}}
	pkg := &extractor.Package{
		Name: "orig", ParentIDs: map[string]bool{"p": true},
		SourceCode: &extractor.SourceCodeIdentifier{Repo: "orig"},
		Location: extractor.PackageLocation{
			Descriptor: &location.Location{File: &location.File{Path: "orig"}},
			Related:    []location.Location{{File: &location.File{Path: "orig"}}},
		},
		Plugins: []string{"orig"}, Licenses: []string{"orig"}, Metadata: meta,
		ExploitabilitySignals: []*vex.PackageExploitabilitySignal{{Plugin: "orig", VulnIdentifiers: []string{"orig"}}},
		LayerMetadata:         &extractor.LayerMetadata{Command: "orig", Attributes: []*extractor.LayerAttribute{{Value: "orig"}}},
	}
	sig := &vex.FindingExploitabilitySignal{Plugin: "orig"}
	target := &inventory.GenericFindingTargetDetails{Extra: "orig"}
	det := &customDetector{name: "det", version: 1, scanFinding: inventory.Finding{
		PackageVulns: []*inventory.PackageVuln{{Vulnerability: vuln, Package: pkg,
			ExploitabilitySignals: []*vex.FindingExploitabilitySignal{sig}}},
		GenericFindings: []*inventory.GenericFinding{{
			Adv:    &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{Publisher: "P", Reference: "R"}},
			Target: target, ExploitabilitySignals: []*vex.FindingExploitabilitySignal{sig}}},
	}}
	px, _ := packageindex.New(nil)
	findings, _, err := detectorrunner.Run(t.Context(), &recordingStats{},
		[]detector.Detector{det}, fakefs.RealFSScanRoot(t, t.TempDir()), px)
	if err != nil {
		t.Fatalf("Run() err = %v", err)
	}
	// Detector retains and mutates every pointer after Run returns.
	vuln.Id, vuln.Aliases[0] = "MUT", "MUT"
	pkg.Name, pkg.ParentIDs["p"], pkg.SourceCode.Repo = "MUT", false, "MUT"
	pkg.Location.Descriptor.File.Path, pkg.Location.Related[0].File.Path = "MUT", "MUT"
	pkg.Plugins[0], pkg.Licenses[0], meta.Values[0] = "MUT", "MUT", "MUT"
	pkg.ExploitabilitySignals[0].Plugin, pkg.ExploitabilitySignals[0].VulnIdentifiers[0] = "MUT", "MUT"
	pkg.LayerMetadata.Command, pkg.LayerMetadata.Attributes[0].Value = "MUT", "MUT"
	sig.Plugin, target.Extra = "MUT", "MUT"

	got := findings.PackageVulns[0]
	checks := map[string]bool{
		"vuln id": got.Vulnerability.Id == "CVE-1", "alias": got.Vulnerability.Aliases[0] == "orig",
		"pkg name": got.Package.Name == "orig", "parent": got.Package.ParentIDs["p"],
		"source":         got.Package.SourceCode.Repo == "orig",
		"loc":            got.Package.Location.Descriptor.File.Path == "orig",
		"related":        got.Package.Location.Related[0].File.Path == "orig",
		"licenses":       got.Package.Licenses[0] == "orig",
		"metadata":       got.Package.Metadata.(*testMetadata).Values[0] == "orig",
		"pkg signal":     got.Package.ExploitabilitySignals[0].Plugin == "orig",
		"pkg signal ids": got.Package.ExploitabilitySignals[0].VulnIdentifiers[0] == "orig",
		"layer":          got.Package.LayerMetadata.Command == "orig",
		"layer attr":     got.Package.LayerMetadata.Attributes[0].Value == "orig",
		"finding signal": got.ExploitabilitySignals[0].Plugin == "orig",
		"target":         findings.GenericFindings[0].Target.Extra == "orig",
	}
	for name, ok := range checks {
		if !ok {
			t.Errorf("%s mutated via retained detector pointer", name)
		}
	}
}

func TestRunEmptyAdvisoryIDTreatedAsMissing(t *testing.T) {
	mk := func(name, title string) *customDetector {
		return &customDetector{name: name, version: 1, scanFinding: inventory.Finding{
			GenericFindings: []*inventory.GenericFinding{
				{Adv: &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{}, Title: title}}}}}
	}
	px, _ := packageindex.New(nil)
	findings, statuses, err := detectorrunner.Run(t.Context(), &recordingStats{},
		[]detector.Detector{mk("a", "title-a"), mk("b", "title-b")},
		fakefs.RealFSScanRoot(t, t.TempDir()), px)
	if err != nil {
		t.Fatalf("Run() err = %v", err)
	}
	if len(findings.GenericFindings) != 0 {
		t.Errorf("findings = %v, want none", findings.GenericFindings)
	}
	for _, st := range statuses {
		if st.Status.Status != plugin.ScanStatusFailed ||
			st.Status.FailureReason != "finding has no advisory ID set" {
			t.Errorf("status = %v, want FAILED missing-ID (not cross-conflict)", st.Status)
		}
	}
}
