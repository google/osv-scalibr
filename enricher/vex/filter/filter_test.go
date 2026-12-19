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

package filter_test

import (
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cpy/cpy"
	"github.com/google/osv-scalibr/enricher/vex/filter"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/vex"
	"google.golang.org/protobuf/testing/protocmp"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
)

func TestEnrich(t *testing.T) {
	tests := []struct {
		desc string
		inv  *inventory.Inventory
		want *inventory.Inventory
	}{
		{
			desc: "no_vulns",
			inv:  &inventory.Inventory{},
			want: &inventory.Inventory{},
		},
		{
			desc: "PackageVuln_with_VEX",
			inv: &inventory.Inventory{PackageVulns: []*inventory.PackageVuln{{
				Vulnerability:         &osvpb.Vulnerability{Id: "CVE-123"},
				ExploitabilitySignals: []*vex.FindingExploitabilitySignal{{Justification: vex.ComponentNotPresent}},
			}}},
			want: &inventory.Inventory{PackageVulns: []*inventory.PackageVuln{}},
		},
		{
			desc: "PackageVuln_with_no_VEX",
			inv: &inventory.Inventory{PackageVulns: []*inventory.PackageVuln{{
				Vulnerability: &osvpb.Vulnerability{Id: "CVE-123"},
			}}},
			want: &inventory.Inventory{PackageVulns: []*inventory.PackageVuln{{
				Vulnerability: &osvpb.Vulnerability{Id: "CVE-123"},
			}}},
		},
		{
			desc: "GenericFinding_with_VEX",
			inv: &inventory.Inventory{GenericFindings: []*inventory.GenericFinding{{
				Adv:                   &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{Reference: "CVE-123"}},
				ExploitabilitySignals: []*vex.FindingExploitabilitySignal{{Justification: vex.ComponentNotPresent}},
			}}},
			want: &inventory.Inventory{GenericFindings: []*inventory.GenericFinding{}},
		},
		{
			desc: "GenericFinding_with_no_VEX",
			inv: &inventory.Inventory{GenericFindings: []*inventory.GenericFinding{{
				Adv: &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{Reference: "CVE-123"}},
			}}},
			want: &inventory.Inventory{GenericFindings: []*inventory.GenericFinding{{
				Adv: &inventory.GenericFindingAdvisory{ID: &inventory.AdvisoryID{Reference: "CVE-123"}},
			}}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.desc, func(t *testing.T) {
			inv := cpy.New(cpy.IgnoreAllUnexported()).Copy(tc.inv).(*inventory.Inventory)
			e, err := filter.New(&cpb.PluginConfig{})
			if err != nil {
				t.Fatalf("filter.New(): %v", err)
			}
			if err := e.Enrich(t.Context(), nil, inv); err != nil {
				t.Errorf("Enrich(%v) returned error: %v", tc.inv, err)
			}
			if diff := cmp.Diff(tc.want, inv, protocmp.Transform()); diff != "" {
				t.Errorf("Enrich(%v) returned diff (-want +got):\n%s", tc.inv, diff)
			}
		})
	}
}
