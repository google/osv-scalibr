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

package enricher_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/go-cpy/cpy"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/testing/fakeenricher"
	"google.golang.org/protobuf/proto"
)

func TestRun(t *testing.T) {
	inventory1 := &inventory.Inventory{
		Packages: []*extractor.Package{
			{Name: "package1", Version: "1.0"},
		},
		GenericFindings: []*inventory.GenericFinding{
			{Adv: &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{Publisher: "CVE", Reference: "CVE-2024-12345"}}},
		},
	}
	inventory2 := &inventory.Inventory{
		Packages: []*extractor.Package{
			{Name: "package2", Version: "2.0"},
			{Name: "package3", Version: "3.0"},
		},
		GenericFindings: []*inventory.GenericFinding{
			{Adv: &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{Publisher: "CVE", Reference: "CVE-2024-12345"}}},
			{
				Adv: &inventory.GenericFindingAdvisory{
					ID:             &inventory.AdvisoryID{Publisher: "CVE", Reference: "CVE-2024-67890"},
					Recommendation: "do something",
				},
				Target: &inventory.GenericFindingTargetDetails{Extra: "extra info"},
			},
		},
	}
	inventory3 := &inventory.Inventory{
		Packages: []*extractor.Package{
			{Name: "package2", Version: "2.0"},
			{Name: "package3", Version: "3.0"},
			{Name: "package4", Version: "4.0"},
		},
		GenericFindings: []*inventory.GenericFinding{
			{
				Adv:    &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{Publisher: "CVE", Reference: "CVE-2024-12345"}, Recommendation: "do something"},
				Target: &inventory.GenericFindingTargetDetails{Extra: "extra info"},
			},
			{
				Adv:    &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{Publisher: "CVE", Reference: "CVE-2024-67890"}, Recommendation: "do something else"},
				Target: &inventory.GenericFindingTargetDetails{Extra: "extra info"},
			},
			{Adv: &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{Publisher: "GHSA", Reference: "GHSA-2024-45678"}, Recommendation: "none"}},
		},
	}

	copier := cpy.New(
		cpy.Func(proto.Clone),
		cpy.IgnoreAllUnexported(),
	)

	tests := []struct {
		name    string
		cfg     *enricher.Config
		inv     *inventory.Inventory
		want    []*plugin.Status
		wantErr error
		wantInv *inventory.Inventory // Inventory after enrichment.
	}{
		{
			name: "no_enrichers",
			cfg:  &enricher.Config{},
			want: nil,
		},
		{
			name: "enricher_requires_FS_access_but_no_scan_root_is_provided",
			cfg: &enricher.Config{
				Enrichers: []enricher.Enricher{
					fakeenricher.MustNew(t, &fakeenricher.Config{
						Name: "enricher1", Version: 1,
						Capabilities: &plugin.Capabilities{DirectFS: true},
					}),
				},
			},
			inv:     inventory1,
			want:    nil,
			wantErr: enricher.ErrNoDirectFS,
			wantInv: inventory1, // Inventory is not modified.
		},
		{
			name: "some_enrichers_run_successfully",
			cfg: &enricher.Config{
				Enrichers: []enricher.Enricher{
					fakeenricher.MustNew(t, &fakeenricher.Config{
						Name: "enricher1", Version: 1,
						WantEnrich: map[uint64]fakeenricher.InventoryAndErr{
							fakeenricher.MustHash(t, &enricher.ScanInput{}, inventory1): fakeenricher.InventoryAndErr{Inventory: inventory2},
						},
					}),
					fakeenricher.MustNew(t, &fakeenricher.Config{
						Name: "enricher2", Version: 2,
						WantEnrich: map[uint64]fakeenricher.InventoryAndErr{
							fakeenricher.MustHash(t, &enricher.ScanInput{}, inventory2): fakeenricher.InventoryAndErr{Inventory: inventory3},
						},
					}),
				},
			},
			inv: inventory1,
			want: []*plugin.Status{
				{Name: "enricher1", Version: 1, Status: &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}},
				{Name: "enricher2", Version: 2, Status: &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}},
			},
			wantInv: inventory3,
		},
		{
			name: "some_fail_and_some_succeed",
			cfg: &enricher.Config{
				Enrichers: []enricher.Enricher{
					fakeenricher.MustNew(t, &fakeenricher.Config{
						Name: "enricher1", Version: 1,
						WantEnrich: map[uint64]fakeenricher.InventoryAndErr{
							fakeenricher.MustHash(t, &enricher.ScanInput{}, inventory1): fakeenricher.InventoryAndErr{Inventory: inventory2, Err: errors.New("some error")},
						},
					}),
					fakeenricher.MustNew(t, &fakeenricher.Config{
						Name: "enricher2", Version: 2,
						WantEnrich: map[uint64]fakeenricher.InventoryAndErr{
							fakeenricher.MustHash(t, &enricher.ScanInput{}, inventory2): fakeenricher.InventoryAndErr{Inventory: inventory3},
						},
					}),
				},
			},
			inv: inventory1,
			want: []*plugin.Status{
				{Name: "enricher1", Version: 1, Status: &plugin.ScanStatus{Status: plugin.ScanStatusFailed, FailureReason: "some error"}},
				{Name: "enricher2", Version: 2, Status: &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}},
			},
			wantInv: inventory3,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			// Deep copy the inventory to avoid modifying the original inventory that is used in other tests.
			inv := copier.Copy(tc.inv).(*inventory.Inventory)
			got, err := enricher.Run(t.Context(), tc.cfg, inv)
			if !cmp.Equal(err, tc.wantErr, cmpopts.EquateErrors()) {
				t.Errorf("Run(%+v) error: got %v, want %v\n", tc.cfg, err, tc.wantErr)
			}
			if diff := cmp.Diff(tc.want, got); diff != "" {
				t.Errorf("Run(%+v) returned an unexpected diff of statuses (-want +got): %v", tc.cfg, diff)
			}
			if diff := cmp.Diff(tc.wantInv, inv); diff != "" {
				t.Errorf("Run(%+v) returned an unexpected diff of mutated inventory (-want +got): %v", tc.cfg, diff)
			}
		})
	}
}

type fakeVulnMatcher struct{}

func (fakeVulnMatcher) Name() string                       { return "vulnmatch/osvdev" }
func (fakeVulnMatcher) Version() int                       { return 0 }
func (fakeVulnMatcher) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }
func (fakeVulnMatcher) RequiredPlugins() []string          { return nil }
func (fakeVulnMatcher) Enrich(_ context.Context, _ *enricher.ScanInput, inv *inventory.Inventory) error {
	inv.PackageVulns = append(inv.PackageVulns, &inventory.PackageVuln{})
	return nil
}

// Expects the fakeVulnMatcher plugin to run first.
type fakeVEXFilterer struct{}

func (fakeVEXFilterer) Name() string                       { return "vex/filter" }
func (fakeVEXFilterer) Version() int                       { return 0 }
func (fakeVEXFilterer) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }
func (fakeVEXFilterer) RequiredPlugins() []string          { return nil }
func (fakeVEXFilterer) Enrich(_ context.Context, _ *enricher.ScanInput, inv *inventory.Inventory) error {
	if len(inv.PackageVulns) == 0 {
		return errors.New("vuln matcher didn't run before vex filterer")
	}
	inv.PackageVulns = nil
	return nil
}

// A third enricher that can run in any order.
type fakePackageAdder struct{}

func (fakePackageAdder) Name() string                       { return "fake-package-adder" }
func (fakePackageAdder) Version() int                       { return 0 }
func (fakePackageAdder) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }
func (fakePackageAdder) RequiredPlugins() []string          { return nil }
func (fakePackageAdder) Enrich(_ context.Context, _ *enricher.ScanInput, inv *inventory.Inventory) error {
	inv.Packages = append(inv.Packages, &extractor.Package{})
	return nil
}

func TestRunEnricherOrdering(t *testing.T) {
	cfg := &enricher.Config{
		Enrichers: []enricher.Enricher{
			&fakePackageAdder{},
			&fakeVEXFilterer{},
			&fakeVulnMatcher{},
		},
	}
	inv := &inventory.Inventory{}

	wantInv := &inventory.Inventory{
		// One package (added by fakePackageAdder)
		Packages: []*extractor.Package{{}},
		// No vulns (removed by fakeVEXFilterer)
		PackageVulns: nil,
	}
	wantStatus := []*plugin.Status{
		{Name: "vulnmatch/osvdev", Version: 0, Status: &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}},
		{Name: "vex/filter", Version: 0, Status: &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}},
		{Name: "fake-package-adder", Version: 0, Status: &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}},
	}

	gotStatus, err := enricher.Run(t.Context(), cfg, inv)
	if err != nil {
		t.Errorf("Run(%+v) error: %v", cfg, err)
	}
	if diff := cmp.Diff(wantStatus, gotStatus); diff != "" {
		t.Errorf("Run(%+v) returned an unexpected diff of statuses (-want +got): %v", cfg, diff)
	}
	if diff := cmp.Diff(wantInv, inv); diff != "" {
		t.Errorf("Run(%+v) returned an unexpected diff of mutated inventory (-want +got): %v", cfg, diff)
	}
}

type ctxEnricher struct {
	name   string
	enrich func(ctx context.Context) error
	calls  int
}

func (e *ctxEnricher) Name() string                       { return e.name }
func (e *ctxEnricher) Version() int                       { return 1 }
func (e *ctxEnricher) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }
func (e *ctxEnricher) RequiredPlugins() []string          { return nil }
func (e *ctxEnricher) Enrich(ctx context.Context, _ *enricher.ScanInput, _ *inventory.Inventory) error {
	e.calls++
	if e.enrich != nil {
		return e.enrich(ctx)
	}
	return nil
}

func TestRun_ContextError(t *testing.T) {
	type enrSpec struct {
		name          string
		cancelParent  bool
		childDeadline bool
		returnCtxErr  bool
	}

	tests := []struct {
		name         string
		preCancel    bool
		pastDeadline bool
		enrichers    []enrSpec
		wantErr      error
		wantStatuses []*plugin.Status
		wantCalls    []int
	}{
		{
			name:      "pre_canceled_context",
			preCancel: true,
			enrichers: []enrSpec{
				{name: "e1"},
				{name: "e2"},
			},
			wantErr:      context.Canceled,
			wantStatuses: nil,
			wantCalls:    []int{0, 0},
		},
		{
			name:         "deadline_exceeded_context",
			pastDeadline: true,
			enrichers: []enrSpec{
				{name: "e1"},
				{name: "e2"},
			},
			wantErr:      context.DeadlineExceeded,
			wantStatuses: nil,
			wantCalls:    []int{0, 0},
		},
		{
			name: "canceled_mid_run_returning_ctx_err",
			enrichers: []enrSpec{
				{name: "e1", cancelParent: true, returnCtxErr: true},
				{name: "e2"},
			},
			wantErr: context.Canceled,
			wantStatuses: []*plugin.Status{
				{Name: "e1", Version: 1, Status: &plugin.ScanStatus{Status: plugin.ScanStatusFailed}},
			},
			wantCalls: []int{1, 0},
		},
		{
			name: "canceled_mid_run_returning_nil",
			enrichers: []enrSpec{
				{name: "e1", cancelParent: true, returnCtxErr: false},
				{name: "e2"},
			},
			wantErr: context.Canceled,
			wantStatuses: []*plugin.Status{
				{Name: "e1", Version: 1, Status: &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}},
			},
			wantCalls: []int{1, 0},
		},
		{
			name: "canceled_on_single_enricher_err",
			enrichers: []enrSpec{
				{name: "e1", cancelParent: true, returnCtxErr: true},
			},
			wantErr: context.Canceled,
			wantStatuses: []*plugin.Status{
				{Name: "e1", Version: 1, Status: &plugin.ScanStatus{Status: plugin.ScanStatusFailed}},
			},
			wantCalls: []int{1},
		},
		{
			name: "canceled_on_single_enricher_nil",
			enrichers: []enrSpec{
				{name: "e1", cancelParent: true, returnCtxErr: false},
			},
			wantErr: context.Canceled,
			wantStatuses: []*plugin.Status{
				{Name: "e1", Version: 1, Status: &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}},
			},
			wantCalls: []int{1},
		},
		{
			name: "child_deadline_exceeded_with_active_parent",
			enrichers: []enrSpec{
				{name: "e1", childDeadline: true},
				{name: "e2"},
			},
			wantErr: nil,
			wantStatuses: []*plugin.Status{
				{Name: "e1", Version: 1, Status: &plugin.ScanStatus{Status: plugin.ScanStatusFailed}},
				{Name: "e2", Version: 1, Status: &plugin.ScanStatus{Status: plugin.ScanStatusSucceeded}},
			},
			wantCalls: []int{1, 1},
		},
		{
			name:         "empty_enrichers_with_canceled_context",
			preCancel:    true,
			enrichers:    nil,
			wantErr:      nil,
			wantStatuses: nil,
			wantCalls:    nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var ctx context.Context
			var cancel context.CancelFunc
			if tc.pastDeadline {
				ctx, cancel = context.WithDeadline(t.Context(), time.Time{})
			} else {
				ctx, cancel = context.WithCancel(t.Context())
			}
			defer cancel()
			if tc.preCancel {
				cancel()
			}

			var enrs []*ctxEnricher
			var cfgEnrs []enricher.Enricher
			for _, spec := range tc.enrichers {
				e := &ctxEnricher{
					name: spec.name,
					enrich: func(runCtx context.Context) error {
						if spec.cancelParent {
							cancel()
							if spec.returnCtxErr {
								return runCtx.Err()
							}
							return nil
						}
						if spec.childDeadline {
							childCtx, childCancel := context.WithDeadline(runCtx, time.Time{})
							defer childCancel()
							return childCtx.Err()
						}
						return nil
					},
				}
				enrs = append(enrs, e)
				cfgEnrs = append(cfgEnrs, e)
			}

			cfg := &enricher.Config{Enrichers: cfgEnrs}
			got, err := enricher.Run(ctx, cfg, &inventory.Inventory{})
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("enricher.Run(%s) error = %v, want %v", tc.name, err, tc.wantErr)
			}
			if diff := cmp.Diff(tc.wantStatuses, got, cmpopts.IgnoreFields(plugin.ScanStatus{}, "FailureReason")); diff != "" {
				t.Errorf("enricher.Run(%s) statuses diff (-want +got):\n%s", tc.name, diff)
			}
			for i, st := range got {
				if st.Status.Status == plugin.ScanStatusFailed && st.Status.FailureReason == "" {
					t.Errorf("enricher.Run(%s) status[%d] FailureReason = %q, want non-empty", tc.name, i, st.Status.FailureReason)
				}
			}

			var gotCalls []int
			for _, e := range enrs {
				gotCalls = append(gotCalls, e.calls)
			}
			if diff := cmp.Diff(tc.wantCalls, gotCalls); diff != "" {
				t.Errorf("enricher.Run(%s) call counts diff (-want +got):\n%s", tc.name, diff)
			}
		})
	}
}
