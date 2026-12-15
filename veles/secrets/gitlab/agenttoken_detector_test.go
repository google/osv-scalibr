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
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	// Legacy format: "glagent-" + 50 chars.
	agentTokenLegacy = "glagent-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKl"
	// Routable format with a valid CRC32, generated with GitLab's algorithm.
	agentTokenRoutable      = "glagent-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCw.01.1212i6zu1"
	agentTokenRoutableOther = "glagent-c2NhbGlici1hZ2VudGtleWM6MQpvOjMKcDoxZgw.01.131epowpj"
)

func TestAgentTokenDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewAgentTokenDetector(),
		agentTokenRoutable+"\nwss://kas.gitlab.com",
		gitlab.AgentToken{Token: agentTokenRoutable, KasURL: "wss://kas.gitlab.com"},
	)
}

func TestAgentTokenDetectorAcceptance_Legacy(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewAgentTokenDetector(),
		agentTokenLegacy,
		gitlab.AgentToken{Token: agentTokenLegacy},
	)
}

func TestAgentTokenDetector_truePositives(t *testing.T) {
	tests := []struct {
		name    string
		content string
		want    []veles.Secret
	}{
		{
			name:    "routable_token_only",
			content: agentTokenRoutable,
			want:    []veles.Secret{gitlab.AgentToken{Token: agentTokenRoutable}},
		},
		{
			name:    "legacy_token_only",
			content: "token: " + agentTokenLegacy,
			want:    []veles.Secret{gitlab.AgentToken{Token: agentTokenLegacy}},
		},
		{
			name:    "token_with_KAS_URL",
			content: "token: " + agentTokenRoutable + "\nkas_url: wss://kas.gitlab.com",
			want: []veles.Secret{
				gitlab.AgentToken{Token: agentTokenRoutable, KasURL: "wss://kas.gitlab.com"},
			},
		},
		{
			name:    "token_with_custom_KAS_URL",
			content: agentTokenRoutable + "\nwss://kas.gitlab.example.com:8080",
			want: []veles.Secret{
				gitlab.AgentToken{Token: agentTokenRoutable, KasURL: "wss://kas.gitlab.example.com:8080"},
			},
		},
		{
			name:    "quoted_KAS_URL_with_path",
			content: "config:\n  kasAddress: \"wss://kas.gitlab.example.com/k8s-proxy\"\n  token: \"" + agentTokenRoutable + "\"",
			want: []veles.Secret{
				gitlab.AgentToken{Token: agentTokenRoutable, KasURL: "wss://kas.gitlab.example.com/k8s-proxy"},
			},
		},
		{
			name:    "multiple_agent_tokens",
			content: "token1: " + agentTokenRoutable + "\ntoken2: " + agentTokenRoutableOther,
			want: []veles.Secret{
				gitlab.AgentToken{Token: agentTokenRoutable},
				gitlab.AgentToken{Token: agentTokenRoutableOther},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detector := gitlab.NewAgentTokenDetector()
			secrets, _ := detector.Detect([]byte(tt.content))
			if diff := cmp.Diff(tt.want, secrets, cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s", diff)
			}
		})
	}
}

func TestAgentTokenDetector_trueNegatives(t *testing.T) {
	tests := []struct {
		name    string
		content string
	}{
		{
			name:    "too_short_token",
			content: "glagent-short",
		},
		{
			name:    "legacy_token_too_short",
			content: "glagent-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjK",
		},
		{
			name:    "legacy_token_too_long",
			content: "glagent-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdEfGhIjKlM",
		},
		{
			name:    "routable_token_with_invalid_crc",
			content: "glagent-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCw.01.1212i6zu2",
		},
		{
			name:    "token_preceded_by_word_character",
			content: "x" + agentTokenRoutable,
		},
		{
			name:    "wrong_prefix",
			content: "glpat-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCw.01.1212i6zu1",
		},
		{
			name:    "invalid_characters",
			content: "glagent-b3N2LXNjYWxpYnItdGVzdGM6MQpvOjEKcDoyCw@01#1212i6zu1",
		},
		{
			name:    "no_token",
			content: "just some random text without any tokens",
		},
		{
			name:    "KAS_URL_only",
			content: "wss://kas.gitlab.com",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			detector := gitlab.NewAgentTokenDetector()
			secrets, _ := detector.Detect([]byte(tt.content))
			if len(secrets) > 0 {
				t.Errorf("Detect() = %v, want no secrets", secrets)
			}
		})
	}
}
