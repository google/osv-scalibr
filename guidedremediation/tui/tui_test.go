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

package tui_test

import (
	"context"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/guidedremediation/internal/vulnenrichertest"
	"github.com/google/osv-scalibr/guidedremediation/options"
	"github.com/google/osv-scalibr/guidedremediation/tui"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
)

//nolint:plugger // For testing only.
type nonVulnMatchEnricher struct{}

func (nonVulnMatchEnricher) Name() string                       { return "other/enricher" }
func (nonVulnMatchEnricher) Version() int                       { return 0 }
func (nonVulnMatchEnricher) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }
func (nonVulnMatchEnricher) RequiredPlugins() []string          { return nil }
func (nonVulnMatchEnricher) Enrich(context.Context, *enricher.ScanInput, *inventory.Inventory) error {
	return nil
}

func TestFixVulnsInteractiveValidation(t *testing.T) {
	mavenClient, err := datasource.NewDefaultMavenRegistryAPIClient(t.Context(), "")
	if err != nil {
		t.Fatalf("failed creating maven client: %v", err)
	}
	validEnricher := vulnenrichertest.MockVulnerabilityEnricher(nil)

	for _, tt := range []struct {
		name    string
		opts    options.FixVulnsOptions
		wantSub string
	}{
		{
			name:    "missing_vuln_enricher",
			opts:    options.FixVulnsOptions{},
			wantSub: "vulnmatch/",
		},
		{
			name: "non_vulnmatch_enricher",
			opts: options.FixVulnsOptions{
				VulnEnricher: nonVulnMatchEnricher{},
			},
			wantSub: "vulnmatch/",
		},
		{
			name: "unsupported_manifest",
			opts: options.FixVulnsOptions{
				VulnEnricher: validEnricher,
				Manifest:     "go.mod",
			},
			wantSub: "unsupported manifest",
		},
		{
			name: "unsupported_manifest_strategy_pom_xml",
			opts: options.FixVulnsOptions{
				VulnEnricher: validEnricher,
				Manifest:     "pom.xml",
				MavenClient:  mavenClient,
			},
			wantSub: "interactive mode only supports relax strategy for manifests",
		},
		{
			name: "unsupported_lockfile",
			opts: options.FixVulnsOptions{
				VulnEnricher: validEnricher,
				Lockfile:     "yarn.lock",
			},
			wantSub: "unsupported lockfile",
		},
		{
			name: "unsupported_lockfile_strategy_requirements_txt",
			opts: options.FixVulnsOptions{
				VulnEnricher: validEnricher,
				Lockfile:     "requirements.txt",
			},
			wantSub: "interactive mode only supports inplace strategy for lockfiles",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := tui.FixVulnsInteractive(tt.opts, nil)
			if err == nil {
				t.Fatalf("FixVulnsInteractive() = nil, want error containing %q", tt.wantSub)
			}
			if !strings.Contains(err.Error(), tt.wantSub) {
				t.Errorf("FixVulnsInteractive() error = %q, want substring %q", err.Error(), tt.wantSub)
			}
		})
	}
}
