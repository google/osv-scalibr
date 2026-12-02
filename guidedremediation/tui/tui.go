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

// Package tui provides an interactive terminal UI for guided remediation.
package tui

import (
	"errors"
	"io"
	golog "log"
	"os"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/google/osv-scalibr/guidedremediation/internal/lockfile"
	"github.com/google/osv-scalibr/guidedremediation/internal/manifest"
	"github.com/google/osv-scalibr/guidedremediation/internal/readwriter"
	"github.com/google/osv-scalibr/guidedremediation/internal/tui/components"
	"github.com/google/osv-scalibr/guidedremediation/internal/tui/model"
	"github.com/google/osv-scalibr/guidedremediation/options"
	"github.com/google/osv-scalibr/guidedremediation/strategy"
	"github.com/google/osv-scalibr/log"
)

// VulnDetailsRenderer provides a Render function for the markdown details of a vulnerability.
type VulnDetailsRenderer components.DetailsRenderer

// FixVulnsInteractive launches the guided remediation interactive TUI.
// detailsRenderer is used to render the markdown details of vulnerabilities, if nil, a fallback renderer is used.
func FixVulnsInteractive(opts options.FixVulnsOptions, detailsRenderer VulnDetailsRenderer) error {
	if opts.VulnEnricher == nil || !strings.HasPrefix(opts.VulnEnricher.Name(), "vulnmatch/") {
		return errors.New("vulnmatch/ enricher is required for guided remediation")
	}
	// Explicitly specifying vulns by cli flag doesn't really make sense in interactive mode.
	opts.ExplicitVulns = []string{}
	var manifestRW manifest.ReadWriter
	var lockfileRW lockfile.ReadWriter
	if opts.Manifest != "" {
		var err error
		manifestRW, err = readwriter.ForManifest(opts.Manifest, opts.MavenClient, opts.ProjectRoot)
		if err != nil {
			return err
		}
		if !slices.Contains(manifestRW.SupportedStrategies(), strategy.StrategyRelax) {
			return errors.New("interactive mode only supports relax strategy for manifests")
		}
	}
	if opts.Lockfile != "" {
		var err error
		lockfileRW, err = readwriter.ForLockfile(opts.Lockfile, opts.HTTPClient)
		if err != nil {
			return err
		}
		if !slices.Contains(lockfileRW.SupportedStrategies(), strategy.StrategyInPlace) {
			return errors.New("interactive mode only supports inplace strategy for lockfiles")
		}
	}

	var m tea.Model
	var err error
	m, err = model.NewModel(manifestRW, lockfileRW, opts, detailsRenderer)
	if err != nil {
		return err
	}
	p := tea.NewProgram(m, tea.WithAltScreen())

	// Disable scalibr logging to avoid polluting the terminal.
	golog.SetOutput(io.Discard)
	m, err = p.Run()
	golog.SetOutput(os.Stderr)
	if err != nil {
		return err
	}

	md, ok := m.(model.Model)
	if !ok {
		log.Warnf("tui exited in unexpected state: %v", m)
		return nil
	}
	return md.Error()
}
