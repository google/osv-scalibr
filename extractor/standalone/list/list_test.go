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
	"regexp"
	"slices"
	"testing"

	el "github.com/google/osv-scalibr/extractor/standalone/list"
	"github.com/google/osv-scalibr/plugin/config/configtest"
)

var (
	reValidName = regexp.MustCompile(`^[a-z0-9/-]+$`)
)

func TestPluginNamesValid(t *testing.T) {
	for _, initers := range el.All {
		for _, initer := range initers {
			p, err := initer(configtest.NewFakePluginConfig())
			if err != nil {
				t.Fatalf("initer(): %v", err)
			}
			if !reValidName.MatchString(p.Name()) {
				t.Errorf("Invalid plugin name %q", p.Name())
			}
		}
	}
}

func TestExtractorsFromName_DeterministicOrder(t *testing.T) {
	got, err := el.ExtractorsFromName("all", configtest.NewFakePluginConfig())
	if err != nil {
		t.Fatalf("el.ExtractorsFromName(%q) unexpected error: %v", "all", err)
	}
	var gotNames []string
	for _, e := range got {
		gotNames = append(gotNames, e.Name())
	}
	wantNames := []string{
		"containers/docker",
		"os/netports",
		"windows/dismpatch",
		"windows/ospackages",
		"windows/regosversion",
		"windows/regpatchlevel",
	}
	if !slices.Equal(gotNames, wantNames) {
		t.Errorf("el.ExtractorsFromName(%q) = %v, want %v", "all", gotNames, wantNames)
	}
}
