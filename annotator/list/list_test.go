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

	al "github.com/google/osv-scalibr/annotator/list"
	"github.com/google/osv-scalibr/plugin/config/configtest"
)

var (
	reValidName = regexp.MustCompile(`^[a-z0-9/-]+$`)
)

func TestPluginNamesValid(t *testing.T) {
	for _, initers := range al.All {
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

func TestAnnotatorsFromName_DeterministicOrder(t *testing.T) {
	got, err := al.AnnotatorsFromName("vex", configtest.NewFakePluginConfig())
	if err != nil {
		t.Fatalf("al.AnnotatorsFromName(%q) unexpected error: %v", "vex", err)
	}
	var gotNames []string
	for _, a := range got {
		gotNames = append(gotNames, a.Name())
	}
	wantNames := []string{
		"vex/cachedir",
		"vex/no-executable/dpkg",
		"vex/os-duplicate/apk",
		"vex/os-duplicate/cos",
		"vex/os-duplicate/dpkg",
		"vex/os-duplicate/rpm",
	}
	if !slices.Equal(gotNames, wantNames) {
		t.Errorf("al.AnnotatorsFromName(%q) = %v, want %v", "vex", gotNames, wantNames)
	}
}
