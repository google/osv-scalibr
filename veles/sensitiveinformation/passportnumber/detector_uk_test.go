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

package passportnumber

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/sensitiveinformation"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	validUKPassportNumber = "123456789"
)

func TestDetectorUKAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		NewDetector(),
		validUKPassportNumber,
		buildExpectedResult([]byte(validUKPassportNumber), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodUnlikely),
	)
}

func TestDetectorUKVeryLikely(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{NewDetector()})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "uk_passport_left",
			input: `uk passport: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_passport_right",
			input: `passport uk: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "united_kingdom_passport_left",
			input: `united kingdom passport: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "united_kingdom_passport_right",
			input: `passport united kingdom: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "british_passport_left",
			input: `british passport: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "british_passport_right",
			input: `passport british: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_passport_number_left",
			input: `uk passport number: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_passport_number_right",
			input: `passport number uk: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_passport_no_left",
			input: `uk passport no: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_passport_no_right",
			input: `passport no uk: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_passport_hash_left",
			input: `uk passport #: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_passport_hash_right",
			input: `passport uk #: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_travel_document_left",
			input: `uk travel document: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_travel_document_right",
			input: `travel document uk: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_travel_doc_left",
			input: `uk travel doc: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "uk_travel_doc_right",
			input: `travel doc uk: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "united_kingdom_travel_document_left",
			input: `united kingdom travel document: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "united_kingdom_travel_document_right",
			input: `travel document united kingdom: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "case_insensitive_left",
			input: `UK PASSPORT: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "case_insensitive_right",
			input: `PASSPORT UK: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "underscore_separated_specifier",
			input: `uk_passport_number: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "gb_passport_left",
			input: `gb passport: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "gb_passport_right",
			input: `passport gb: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "gbr_passport_left",
			input: `gbr passport: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "gbr_passport_right",
			input: `passport gbr: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "great_britain_passport_left",
			input: `great britain passport: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "great_britain_passport_right",
			input: `passport great britain: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "hmpo_passport_left",
			input: `hmpo passport: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
		{
			name:  "hmpo_passport_right",
			input: `passport hmpo: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte(validUKPassportNumber), "UK_PASSPORT_NUMBER", sensitiveinformation.LikelihoodVeryLikely)},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v, want nil", err)
			}
			if diff := cmp.Diff(tc.want, got, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s", diff)
			}
		})
	}
}
