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

package gitlab_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	// Fake tokens in the format GitLab generates.
	scimTestToken      = "glsoat-osvscalibrtesttoken1"
	otherSCIMTestToken = "glsoat-osv_scalibr-test-tk-"
	scimGroupTestURL   = "https://gitlab.com/api/scim/v2/groups/my-group"
)

func TestSCIMTokenDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewSCIMTokenDetector(),
		scimTestToken,
		gitlab.SCIMToken{Token: scimTestToken},
	)
}

func TestSCIMTokenDetectorAcceptance_withURL(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewSCIMTokenDetector(),
		scimGroupTestURL+" "+scimTestToken,
		gitlab.SCIMToken{Token: scimTestToken, URL: scimGroupTestURL},
	)
}

func TestSCIMTokenDetector_truePositives(t *testing.T) {
	engine, err := veles.NewDetectionEngine(
		[]veles.Detector{gitlab.NewSCIMTokenDetector()},
	)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{{
		name:  "token_only",
		input: scimTestToken,
		want:  []veles.Secret{gitlab.SCIMToken{Token: scimTestToken}},
	}, {
		name:  "token_ending_in_dash",
		input: `token: "` + otherSCIMTestToken + `"`,
		want:  []veles.Secret{gitlab.SCIMToken{Token: otherSCIMTestToken}},
	}, {
		name:  "multiple_tokens",
		input: scimTestToken + "\n" + otherSCIMTestToken,
		want: []veles.Secret{
			gitlab.SCIMToken{Token: scimTestToken},
			gitlab.SCIMToken{Token: otherSCIMTestToken},
		},
	}, {
		name:  "json_response",
		input: `{"scim_api_url":"` + scimGroupTestURL + `","scim_token":"` + scimTestToken + `"}`,
		want: []veles.Secret{
			gitlab.SCIMToken{Token: scimTestToken, URL: scimGroupTestURL},
		},
	}, {
		name:  "url_after_token_with_endpoint",
		input: `curl -H "Authorization: Bearer ` + scimTestToken + `" "` + scimGroupTestURL + `/Users?count=1"`,
		want: []veles.Secret{
			gitlab.SCIMToken{Token: scimTestToken, URL: scimGroupTestURL},
		},
	}, {
		name:  "url_at_end_of_sentence",
		input: scimTestToken + " is for " + scimGroupTestURL + ".",
		want: []veles.Secret{
			gitlab.SCIMToken{Token: scimTestToken, URL: scimGroupTestURL},
		},
	}, {
		name:  "instance_url_on_any_hostname_with_port",
		input: "url=https://code.test.com:8443/api/scim/v2/application/\ntoken=" + scimTestToken,
		want: []veles.Secret{
			gitlab.SCIMToken{
				Token: scimTestToken,
				URL:   "https://code.test.com:8443/api/scim/v2/application",
			},
		},
	}, {
		name:  "instance_under_relative_url",
		input: "url=https://example.com/gitlab/api/scim/v2/application\ntoken=" + scimTestToken,
		want: []veles.Secret{
			gitlab.SCIMToken{
				Token: scimTestToken,
				URL:   "https://example.com/gitlab/api/scim/v2/application",
			},
		},
	}, {
		name:  "unrelated_url_is_not_paired",
		input: "https://gitlab.com/my-group/my-project " + scimTestToken,
		want:  []veles.Secret{gitlab.SCIMToken{Token: scimTestToken}},
	}, {
		name:  "url_with_placeholder_is_not_paired",
		input: "https://gitlab.com/api/scim/v2/groups/<group_path> " + scimTestToken,
		want:  []veles.Secret{gitlab.SCIMToken{Token: scimTestToken}},
	}, {
		name:  "url_too_far_away",
		input: scimGroupTestURL + strings.Repeat(" ", 11*1024) + scimTestToken,
		want:  []veles.Secret{gitlab.SCIMToken{Token: scimTestToken}},
	}}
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

func TestSCIMTokenDetector_trueNegatives(t *testing.T) {
	engine, err := veles.NewDetectionEngine(
		[]veles.Detector{gitlab.NewSCIMTokenDetector()},
	)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
	}{{
		name:  "empty_input",
		input: "",
	}, {
		name:  "prefix_only",
		input: "glsoat-",
	}, {
		name:  "too_short",
		input: scimTestToken[:len(scimTestToken)-1],
	}, {
		name:  "too_long",
		input: scimTestToken + "x",
	}, {
		name:  "too_long_with_dash",
		input: scimTestToken + "-",
	}, {
		name:  "invalid_character",
		input: "glsoat-osvscalibr.esttoken1",
	}, {
		name:  "uppercase_prefix",
		input: "GLSOAT-osvscalibrtesttoken1",
	}, {
		name:  "prefix_inside_word",
		input: "x" + scimTestToken,
	}, {
		name:  "url_only",
		input: scimGroupTestURL,
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v, want nil", err)
			}
			if len(got) != 0 {
				t.Errorf("Detect() = %v, want no secrets", got)
			}
		})
	}
}
