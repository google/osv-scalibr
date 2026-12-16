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
	validPassportNumber = "123456789"
)

func TestDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		NewDetector(),
		validPassportNumber,
		buildExpectedResult([]byte(validPassportNumber), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodUnlikely),
	)
}

func TestDetector_Likely(t *testing.T) {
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
			name:  "number_with_keyword",
			input: `passport_number: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "number_with_keyword_lowercase",
			input: `passport_number: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name: "log_json_pretty",
			input: `{
		  "level": "INFO",
		  "user_id": "1234",
		  "document_type": "Passport",
		  "document_number": "123450000"
		  "passport_number": "123456789"
		}
		`,
			want: []veles.Secret{
				buildExpectedResult([]byte("123450000"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely),
				buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely),
			},
		},
		{
			name:  "log_json_minified",
			input: `{"level":"INFO","user_id":"1234","passport_number":"123456789"}`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "keyword_after",
			input: `123456789 passport number`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "passport_number_spaced",
			input: `passport number: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "passport_no",
			input: `passport no: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "passport_num",
			input: `passport num: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "passport_hash",
			input: `passport #: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "travel_document_number",
			input: `travel document number: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "travel_doc_no",
			input: `travel doc no: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "passport_book_number",
			input: `passport book number: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "ambiguous_country_specifiers",
			input: `passport_uk_us: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
		},
		{
			name:  "america_is_not_a_us_specifier",
			input: `south america travel document: 123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodLikely)},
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

func TestDetector_Unlikely(t *testing.T) {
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
			name:  "number_alone",
			input: `123456789`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodUnlikely)},
		},
		{
			name:  "number_with_unrelated_text",
			input: `some random text 123456789 more random text`,
			want:  []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodUnlikely)},
		},
		{
			name: "number_in_unrelated_list",
			input: `user_id,value
    123,123456789
    `,
			want: []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodUnlikely)},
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

func TestDetector_NoMatch(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{NewDetector()})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
	}{
		{
			name:  "invalid_number_missing_number",
			input: `12345678`,
		},
		{
			name:  "invalid_number_dash_separator",
			input: `123-456789`,
		},
		{
			name:  "invalid_number_space_separator",
			input: `123 456789`,
		},
		{
			name:  "text_without_number",
			input: `not a passport number`,
		},
		{
			name:  "invalid_number_too_long",
			input: `1234567890`,
		},
		{
			name:  "invalid_first_character_alpha",
			input: `A2345678`,
		},
		{
			name:  "number_within_longer_string",
			input: `asdf123456789asdf`,
		},
		{
			name:  "number_within_underscores",
			input: `asdf_123456789_asdf`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v, want nil", err)
			}
			if len(got) != 0 {
				t.Errorf("Detect() got %v secrets, want 0", len(got))
			}
		})
	}
}

func TestDetector_OutsideSearchWindow(t *testing.T) {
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
			name: "long_log_csv",
			input: `user_id,passport_number
		000,000
		000,000
		000,000
		000,000
		123,123456789
		`,
			want: []veles.Secret{buildExpectedResult([]byte("123456789"), "PASSPORT_NUMBER", sensitiveinformation.LikelihoodUnlikely)},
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

func buildExpectedResult(blob []byte, name string, likelihood sensitiveinformation.Likelihood) sensitiveinformation.SensitiveInformation {
	return sensitiveinformation.SensitiveInformation{
		InfoType: sensitiveinformation.InfoType{
			Name:        name,
			Sensitivity: sensitiveinformation.SensitivityLevelHigh,
		},
		Likelihood: likelihood,
		Raw:        blob,
	}
}
