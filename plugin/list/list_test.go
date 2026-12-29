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

package list_test

import (
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/detector"
	"github.com/google/osv-scalibr/extractor"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/packageindex"
	"github.com/google/osv-scalibr/plugin"
	"github.com/google/osv-scalibr/plugin/config/configtest"
	pl "github.com/google/osv-scalibr/plugin/list"
)

func TestExtractorNamesUnique(t *testing.T) {
	all, err := pl.All(configtest.NewFakePluginConfig())
	if err != nil {
		t.Fatalf("pl.All(): %v", err)
	}
	names := make(map[string]plugin.Plugin)
	for _, e := range pl.FilesystemExtractors(all) {
		if prev, ok := names[e.Name()]; ok {
			t.Errorf("%q for Extractor %v already used by Extractor: %v", e.Name(), e, prev)
		} else {
			names[e.Name()] = e
		}
	}
	for _, e := range pl.StandaloneExtractors(all) {
		if prev, ok := names[e.Name()]; ok {
			t.Errorf("%q for Extractor %v already used by Extractor: %v", e.Name(), e, prev)
		} else {
			names[e.Name()] = e
		}
	}
}

func TestDetectorNamesUnique(t *testing.T) {
	all, err := pl.All(configtest.NewFakePluginConfig())
	if err != nil {
		t.Fatalf("pl.All(): %v", err)
	}
	names := make(map[string]plugin.Plugin)
	for _, d := range pl.Detectors(all) {
		if prev, ok := names[d.Name()]; ok {
			t.Errorf("%q for Detector %v already used by Detector: %v", d.Name(), d, prev)
		} else {
			names[d.Name()] = d
		}
	}
}

func TestAnnotatorNamesUnique(t *testing.T) {
	all, err := pl.All(configtest.NewFakePluginConfig())
	if err != nil {
		t.Fatalf("pl.All(): %v", err)
	}
	names := make(map[string]plugin.Plugin)
	for _, a := range pl.Annotators(all) {
		if prev, ok := names[a.Name()]; ok {
			t.Errorf("%q for Annotator %v already used by Annotator: %v", a.Name(), a, prev)
		} else {
			names[a.Name()] = a
		}
	}
}

func TestEnricherNamesUnique(t *testing.T) {
	all, err := pl.All(configtest.NewFakePluginConfig())
	if err != nil {
		t.Fatalf("pl.All(): %v", err)
	}
	names := make(map[string]plugin.Plugin)
	for _, e := range pl.Enrichers(all) {
		if prev, ok := names[e.Name()]; ok {
			t.Errorf("%q for Enricher %v already used by Enricher: %v", e.Name(), e, prev)
		} else {
			names[e.Name()] = e
		}
	}
}

func TestFromCapabilities(t *testing.T) {
	capab := &plugin.Capabilities{OS: plugin.OSLinux}
	want := []string{"os/snap", "weakcredentials/etcshadow"} // Available for Linux
	dontWant := []string{"windows/dismpatch"}                // Not available for Linux
	plugins, err := pl.FromCapabilities(capab, configtest.NewFakePluginConfig())
	if err != nil {
		t.Fatalf("pl.FromCapabilities(%v): %v", capab, err)
	}

	for _, w := range want {
		found := false
		for _, p := range plugins {
			if p.Name() == w {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("pl.FromCapabilities(%v): %q not included in results, should be", capab, w)
		}
	}
	for _, dw := range dontWant {
		for _, p := range plugins {
			if p.Name() == dw {
				t.Errorf("pl.FromCapabilities(%v): %q included in results, shouldn't be", capab, dontWant)
			}
		}
	}
}

func TestFromNames(t *testing.T) {
	testCases := []struct {
		desc      string
		names     []string
		wantNames []string
		wantErr   error
	}{
		{
			desc:  "Find_all_Plugins_of_a_type",
			names: []string{"python", "windows", "cis", "layerdetails"},
			wantNames: []string{
				"python/condaenv",
				"python/condameta",
				"python/ipythoninstall",
				"python/pdmlock",
				"python/pipfilelock",
				"python/poetrylock",
				"python/pylock",
				"python/pyprojecttoml",
				"python/requirements",
				"python/setup",
				"python/setupcfg",
				"python/uvlock",
				"python/wheelegg",
				"windows/dismpatch",
				"cis/generic-linux/etcpasswdpermissions",
				"layerdetails/buildpacks",
				"baseimage",
			},
		},
		{
			desc:  "Remove_duplicates",
			names: []string{"python", "python"},
			wantNames: []string{
				"python/condaenv",
				"python/condameta",
				"python/ipythoninstall",
				"python/pdmlock",
				"python/pipfilelock",
				"python/poetrylock",
				"python/pylock",
				"python/pyprojecttoml",
				"python/requirements",
				"python/setup",
				"python/setupcfg",
				"python/uvlock",
				"python/wheelegg",
			},
		},
		{
			desc:      "Order_preserves_caller_sequence",
			names:     []string{"vex/os-duplicate/dpkg", "vex/cachedir"},
			wantNames: []string{"vex/os-duplicate/dpkg", "vex/cachedir"},
		},
		{
			desc:      "Reverse_order_preserves_caller_sequence",
			names:     []string{"vex/cachedir", "vex/os-duplicate/dpkg"},
			wantNames: []string{"vex/cachedir", "vex/os-duplicate/dpkg"},
		},
		{
			desc:  "Remove_duplicates_preserves_first_seen_order_python",
			names: []string{"python/wheelegg", "windows", "python", "python/wheelegg"},
			wantNames: []string{
				"python/wheelegg",
				"windows/dismpatch",
				"python/condaenv",
				"python/condameta",
				"python/ipythoninstall",
				"python/pdmlock",
				"python/pipfilelock",
				"python/poetrylock",
				"python/pylock",
				"python/pyprojecttoml",
				"python/requirements",
				"python/setup",
				"python/setupcfg",
				"python/uvlock",
			},
		},
		{
			desc:  "Remove_duplicates_preserves_first_seen_order_explicit_vex",
			names: []string{"vex/os-duplicate/dpkg", "vex/cachedir", "vex/filter", "vex/os-duplicate/dpkg"},
			wantNames: []string{
				"vex/os-duplicate/dpkg",
				"vex/cachedir",
				"vex/filter",
			},
		},
		{
			desc:      "Empty_names",
			names:     []string{},
			wantNames: []string{},
		},
		{
			desc:      "Nonexistent_plugin",
			names:     []string{"nonexistent"},
			wantErr:   cmpopts.AnyError,
			wantNames: []string{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := pl.FromNames(tc.names, configtest.NewFakePluginConfig())
			if diff := cmp.Diff(tc.wantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("pl.FromNames(%v) error got diff (-want +got):\n%s", tc.names, diff)
			}
			gotNames := []string{}
			for _, p := range got {
				gotNames = append(gotNames, p.Name())
			}
			if diff := cmp.Diff(tc.wantNames, gotNames); diff != "" {
				t.Errorf("pl.FromNames(%v): got diff (-want +got):\n%s", tc.names, diff)
			}
		})
	}
}

func TestFromNames_VexGroupFirstSeenOrder(t *testing.T) {
	names := []string{"vex/os-duplicate/dpkg", "vex", "vex/os-duplicate/dpkg"}
	cfg := configtest.NewFakePluginConfig()
	got, err := pl.FromNames(names, cfg)
	if err != nil {
		t.Fatalf("pl.FromNames(%v) unexpected error: %v", names, err)
	}
	var gotNames []string
	for _, p := range got {
		gotNames = append(gotNames, p.Name())
	}
	wantNames := []string{
		"vex/os-duplicate/dpkg",
		"vex/cachedir",
		"vex/no-executable/dpkg",
		"vex/os-duplicate/apk",
		"vex/os-duplicate/cos",
		"vex/os-duplicate/rpm",
		"vex/filter",
	}
	if diff := cmp.Diff(wantNames, gotNames); diff != "" {
		t.Errorf("pl.FromNames(%v) diff (-want +got):\n%s", names, diff)
	}
}

func TestFromNames_Deterministic(t *testing.T) {
	names := []string{"vex/os-duplicate/dpkg", "vex", "python"}
	var wantNames []string
	for i := range 20 {
		got, err := pl.FromNames(names, configtest.NewFakePluginConfig())
		if err != nil {
			t.Fatalf("pl.FromNames(%v) iter %d error: %v", names, i, err)
		}
		var gotNames []string
		for _, p := range got {
			gotNames = append(gotNames, p.Name())
		}
		if i == 0 {
			wantNames = gotNames
			continue
		}
		if diff := cmp.Diff(wantNames, gotNames); diff != "" {
			t.Fatalf("pl.FromNames(%v) iter %d order diff (-want +got):\n%s", names, i, diff)
		}
	}
}

func TestAll_Deterministic(t *testing.T) {
	var wantNames []string
	for i := range 20 {
		got, err := pl.All(configtest.NewFakePluginConfig())
		if err != nil {
			t.Fatalf("pl.All() iter %d error: %v", i, err)
		}
		var gotNames []string
		for _, p := range got {
			gotNames = append(gotNames, p.Name())
		}
		if i == 0 {
			wantNames = gotNames
			continue
		}
		if diff := cmp.Diff(wantNames, gotNames); diff != "" {
			t.Fatalf("pl.All() iter %d order diff (-want +got):\n%s", i, diff)
		}
	}
}

func TestFromCapabilities_Deterministic(t *testing.T) {
	capab := &plugin.Capabilities{OS: plugin.OSLinux}
	var wantNames []string
	for i := range 20 {
		got, err := pl.FromCapabilities(capab, configtest.NewFakePluginConfig())
		if err != nil {
			t.Fatalf("pl.FromCapabilities(%v) iter %d error: %v", capab, i, err)
		}
		var gotNames []string
		for _, p := range got {
			gotNames = append(gotNames, p.Name())
		}
		if i == 0 {
			wantNames = gotNames
			continue
		}
		if diff := cmp.Diff(wantNames, gotNames); diff != "" {
			t.Fatalf("pl.FromCapabilities(%v) iter %d order diff (-want +got):\n%s", capab, i, diff)
		}
	}
}

func TestFromName(t *testing.T) {
	testCases := []struct {
		desc     string
		name     string
		wantName string
		wantErr  error
	}{
		{
			desc:     "Exact_name",
			name:     "govulncheck/binary",
			wantName: "govulncheck/binary",
		},
		{
			desc:    "Nonexistent_plugin",
			name:    "nonexistent",
			wantErr: cmpopts.AnyError,
		},
		{
			desc:    "Not_an_exact_name",
			name:    "python",
			wantErr: cmpopts.AnyError,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := pl.FromName(tc.name, configtest.NewFakePluginConfig())
			if diff := cmp.Diff(tc.wantErr, err, cmpopts.EquateErrors()); diff != "" {
				t.Errorf("pl.FromName(%v) error got diff (-want +got):\n%s", tc.name, diff)
			}
			if err != nil {
				return
			}
			if tc.wantName != got.Name() {
				t.Errorf("pl.FromName(%s): want %s, got %s", tc.name, tc.wantName, got.Name())
			}
		})
	}
}

func TestOptionalExtractorsContract(t *testing.T) {
	cfg := configtest.NewFakePluginConfig()
	all, err := pl.All(cfg)
	if err != nil {
		t.Fatalf("pl.All() failed: %v", err)
	}
	emptyPx, err := packageindex.New(nil)
	if err != nil {
		t.Fatalf("packageindex.New(nil) failed: %v", err)
	}

	for _, d := range pl.Detectors(all) {
		optDet, ok := d.(detector.OptionalExtractorsProvider)
		if !ok {
			continue
		}
		t.Run(strings.ReplaceAll(d.Name(), "/", "_"), func(t *testing.T) {
			req := d.RequiredExtractors()
			for _, name := range optDet.OptionalExtractors() {
				if slices.Contains(req, name) {
					t.Errorf("%s.OptionalExtractors() includes %q which is also in RequiredExtractors()", d.Name(), name)
				}
				p, err := pl.FromName(name, cfg)
				if err != nil {
					t.Errorf("pl.FromName(%q) for %s.OptionalExtractors() failed: %v", name, d.Name(), err)
					continue
				}
				if _, isExt := p.(extractor.Extractor); !isExt {
					t.Errorf("pl.FromName(%q) for %s.OptionalExtractors() = %T, want extractor.Extractor", name, d.Name(), p)
				}
			}

			// Optional extractors may be omitted under ExplicitPlugins mode, so Scan
			// must succeed without error when the PackageIndex is empty.
			if _, err := d.Scan(t.Context(), &scalibrfs.ScanRoot{FS: fstest.MapFS{}}, emptyPx); err != nil {
				t.Errorf("%s.Scan(emptyFS, emptyPx) failed: %v", d.Name(), err)
			}
		})
	}
}
