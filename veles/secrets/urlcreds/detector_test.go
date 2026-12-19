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

package urlcreds_test

import (
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/urlcreds"
	"github.com/google/osv-scalibr/veles/velestest"
)

func TestAcceptDetectorAMQP(t *testing.T) {
	for _, example := range []string{
		"amqp://user:pass@host/",
		"amqps://user:pass@[::1]",
	} {
		t.Run(example, func(t *testing.T) {
			velestest.AcceptDetector(t, urlcreds.NewDetector(), example, urlcreds.Credentials{FullURL: example})
		})
	}
}

func TestDetectorAMQP(t *testing.T) {
	positive := []string{
		"amqp://user:pass@host:10000/vhost",
		"amqp://user:passw%23rd@host:10000/vhost",
		"amqp://user%61:%61pass@ho%61st:10000/v%2fhost",
		"amqps://user:pass@host/%2F",
		"amqp://user:pass@[::1]:5672/vhost",
	}
	negative := []string{
		"amqp://", "amqp://:@/", "amqp://user@", "amqp://user:pass@",
		"amqp://host", "amqp://:10000", "amqp:///vhost", "amqp://host/",
		"amqp://host/%2f", "amqp://[::1]", "amqp://host/?heartbeat=0",
		"amqps://host/?connection_timeout=1000&cacertfile=ca.pem",
		"amqp://user:pass@host/vhost/extra",
	}
	d := urlcreds.NewDetector()
	for _, input := range positive {
		t.Run(input, func(t *testing.T) {
			got, _ := d.Detect([]byte(input))
			if diff := cmp.Diff([]veles.Secret{urlcreds.Credentials{FullURL: input}}, got); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s", diff)
			}
		})
	}
	for _, input := range negative {
		t.Run(input, func(t *testing.T) {
			got, _ := d.Detect([]byte(input))
			if len(got) != 0 {
				t.Errorf("Detect() = %v, want no secrets", got)
			}
		})
	}
}

func TestDetector_truePositives(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{urlcreds.NewDetector()})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "simple_matching_string",
			input: "http://user:password@example.com",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "http://user:password@example.com"},
			},
		},
		{
			name:  "user_no_password",
			input: "http://user:@example.com",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "http://user:@example.com"},
			},
		},
		{
			name:  "password_no_user",
			input: "http://:password@example.com",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "http://:password@example.com"},
			},
		},
		{
			name:  "encoded_user_and_password",
			input: "http://user%40name:pass%3Aword@example.com",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "http://user%40name:pass%3Aword@example.com"},
			},
		},
		{
			name:  "encoded_user_no_password",
			input: "http://user%40name:@example.com",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "http://user%40name:@example.com"},
			},
		},
		{
			name:  "encoded_password_no_user",
			input: "http://:pass%3Aword@example.com",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "http://:pass%3Aword@example.com"},
			},
		},
		{
			name:  "wrapped_in_parentheses",
			input: "(https://user:pass@example.com)",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "https://user:pass@example.com"},
			},
		},
		{
			name:  "trailing_comma",
			input: "http://user:pass@example.com,",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "http://user:pass@example.com"},
			},
		},
		{
			name:  "trailing_period_amqp_vhost",
			input: "amqp://user:pass@host/vhost.",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "amqp://user:pass@host/vhost"},
			},
		},
		{
			name:  "trailing_semicolon",
			input: "see http://user:pass@example.com; done",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "http://user:pass@example.com"},
			},
		},
		{
			name:  "wrapped_in_braces",
			input: "{url: https://user:pass@example.com}",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "https://user:pass@example.com"},
			},
		},
		{
			name:  "wrapped_in_brackets",
			input: "[https://user:pass@example.com]",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "https://user:pass@example.com"},
			},
		},
		{
			name:  "ipv6_wrapped_in_brackets",
			input: "[amqps://user:pass@[::1]]",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "amqps://user:pass@[::1]"},
			},
		},
		{
			name:  "trailing_slash_with_punctuation",
			input: "(amqp://user:pass@host/),",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "amqp://user:pass@host/"},
			},
		},
		{
			name:  "wrapped_in_backticks",
			input: "`https://user:pass@example.com`",
			want: []veles.Secret{
				urlcreds.Credentials{FullURL: "https://user:pass@example.com"},
			},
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

func TestDetector_trueNegatives(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{urlcreds.NewDetector()})
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{
		{
			name:  "empty_input",
			input: "",
		},
		{
			name:  "no_userinfo",
			input: "http://example.com",
		},
		{
			name:  "no_userinfo_strange",
			input: "https://example.com?email=user@gmail.com",
		},
		{
			name:  "empty_host_after_punctuation_trim",
			input: "http://user:pass@.",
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
