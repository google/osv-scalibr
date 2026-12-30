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

package standalone_test

import (
	"context"
	"testing"

	"github.com/google/osv-scalibr/extractor/standalone"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"
)

type panicExtractor struct {
	name         string
	panicExtract bool
}

func (e *panicExtractor) Name() string                       { return e.name }
func (e *panicExtractor) Version() int                       { return 1 }
func (e *panicExtractor) Requirements() *plugin.Capabilities { return &plugin.Capabilities{} }
func (e *panicExtractor) Extract(context.Context, *standalone.ScanInput) (inventory.Inventory, error) {
	if e.panicExtract {
		panic("extract boom")
	}
	return inventory.Inventory{}, nil
}

func TestRunExtractorPanicIsolated(t *testing.T) {
	_, s, err := standalone.Run(context.Background(), &standalone.Config{
		Extractors: []standalone.Extractor{&panicExtractor{name: "bad", panicExtract: true}, &panicExtractor{name: "good"}},
		ScanRoot:   &scalibrfs.ScanRoot{Path: t.TempDir()},
	})
	if err != nil || len(s) != 2 || s[0].Status.Status != plugin.ScanStatusFailed || s[1].Status.Status != plugin.ScanStatusSucceeded {
		t.Fatalf("err=%v statuses=%+v", err, s)
	}
}
