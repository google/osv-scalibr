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

// Fake tokens with a valid CRC32, generated with GitLab's algorithm.
const (
	workspaceTestToken      = "glwt-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKdTphCw.01.120iqaywi"
	otherWorkspaceTestToken = "glwt-c2NhbGlici1mYWtlLXRva2M6MQpvOjEKdToybjljDg.01.160pj63r7"
	// The payload has the minimum length of 27 characters.
	shortestWorkspaceTestToken = "glwt-b3N2LXNjYWxpYnItdGVzdG86MQM.01.0r10rqelh"
	// The CRC32 is padded with a leading zero.
	zeroPaddedWorkspaceTestToken = "glwt-c2NhbGlici0wMDAwMDAwMmM6MQpvOjEKdTp6Cw.01.120sdsmoy"
)

func TestWorkspaceTokenDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewWorkspaceTokenDetector(),
		workspaceTestToken,
		gitlab.WorkspaceToken{Token: workspaceTestToken},
		velestest.WithBackToBack(),
		velestest.WithPad('a'),
	)
}

func TestWorkspaceTokenDetector_truePositives(t *testing.T) {
	engine, err := veles.NewDetectionEngine(
		[]veles.Detector{gitlab.NewWorkspaceTokenDetector()},
	)
	if err != nil {
		t.Fatal(err)
	}
	// The longest payload that GitLab can generate: 16 random bytes, 159 bytes
	// of routing information and its size.
	longestToken := "glwt-b3N2LXNjYWxpYnItdGVzdG86" + strings.Repeat("YWFh", 52) +
		"YZ8.01.6j1qgs4a6"
	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{{
		name:  "simple_matching_string",
		input: workspaceTestToken,
		want:  []veles.Secret{gitlab.WorkspaceToken{Token: workspaceTestToken}},
	}, {
		name:  "shortest_token",
		input: shortestWorkspaceTestToken,
		want:  []veles.Secret{gitlab.WorkspaceToken{Token: shortestWorkspaceTestToken}},
	}, {
		name:  "longest_token",
		input: longestToken,
		want:  []veles.Secret{gitlab.WorkspaceToken{Token: longestToken}},
	}, {
		name:  "zero_padded_crc",
		input: zeroPaddedWorkspaceTestToken,
		want:  []veles.Secret{gitlab.WorkspaceToken{Token: zeroPaddedWorkspaceTestToken}},
	}, {
		name:  "env_variable",
		input: "GL_AGENTW_TOKEN=" + workspaceTestToken + "\n",
		want:  []veles.Secret{gitlab.WorkspaceToken{Token: workspaceTestToken}},
	}, {
		name:  "json",
		input: `{"gl_agentw_token": "` + workspaceTestToken + `"}`,
		want:  []veles.Secret{gitlab.WorkspaceToken{Token: workspaceTestToken}},
	}, {
		name:  "end_of_sentence",
		input: "The token is " + workspaceTestToken + ".",
		want:  []veles.Secret{gitlab.WorkspaceToken{Token: workspaceTestToken}},
	}, {
		name:  "multiple_distinct_matches",
		input: workspaceTestToken + "\n" + otherWorkspaceTestToken,
		want: []veles.Secret{
			gitlab.WorkspaceToken{Token: workspaceTestToken},
			gitlab.WorkspaceToken{Token: otherWorkspaceTestToken},
		},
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

func TestWorkspaceTokenDetector_trueNegatives(t *testing.T) {
	engine, err := veles.NewDetectionEngine(
		[]veles.Detector{gitlab.NewWorkspaceTokenDetector()},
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
		input: "glwt-",
	}, {
		name:  "invalid_crc",
		input: workspaceTestToken[:len(workspaceTestToken)-1] + "j",
	}, {
		name:  "modified_payload",
		input: strings.Replace(workspaceTestToken, "b3N2", "b3N3", 1),
	}, {
		name:  "truncated",
		input: workspaceTestToken[:len(workspaceTestToken)-1],
	}, {
		name:  "uppercase_crc",
		input: strings.Replace(workspaceTestToken, "iqaywi", "IQAYWI", 1),
	}, {
		name:  "payload_too_short",
		input: "glwt-b3N2LXNjYWxpYnItdGVzdG86MQ.01.0r10rqelh",
	}, {
		name:  "payload_too_long",
		input: "glwt-" + strings.Repeat("a", 301) + ".01.8d1234567",
	}, {
		name:  "non_routable_format",
		input: "glwt-Zx9kQ2mPvR7tLw3NbYcD",
	}, {
		name:  "wrong_prefix",
		input: strings.Replace(workspaceTestToken, "glwt-", "glxt-", 1),
	}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(), strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v, want nil", err)
			}
			if len(got) > 0 {
				t.Errorf("Detect() = %v, want no secrets", got)
			}
		})
	}
}
