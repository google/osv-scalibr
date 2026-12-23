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

package github_test

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/github"
	"github.com/google/osv-scalibr/veles/velestest"
)

const (
	s2sTestKey        = `ghs_oJrI3NxJonXega4cd3v1XHDjjMk3jh2ENWzb`
	s2sTestKeyBase64  = `Z2hzX29KckkzTnhKb25YZWdhNGNkM3YxWEhEampNazNqaDJFTld6Yg==`
	s2sAnotherTestKey = `ghs_DCASJRv332FYglZzXPw7n0onKEqqt50ugSfn`
)

var (
	// Made-up stateless tokens in the ghs_APPID_JWT format, sized like the ones
	// Github documents (about 520 characters). The signatures are not real.
	s2sStatelessTestKey        = fakeStatelessS2SToken("123456", `{"iss":"example","data":"`+strings.Repeat("x", 240)+`"}`)
	s2sStatelessAnotherTestKey = fakeStatelessS2SToken("7890123", `{"iss":"example","data":"`+strings.Repeat("y", 300)+`"}`)
)

func fakeStatelessS2SToken(appID, claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return "ghs_" + appID + "_" + enc([]byte(`{"alg":"ES256","typ":"JWT"}`)) + "." +
		enc([]byte(claims)) + "." + strings.Repeat("fake-Sig_0", 9)[:86]
}

func TestAppS2SDetectorAcceptance_stateless(t *testing.T) {
	// No WithBackToBack: every character that can start a second token is also
	// valid in the signature of the first.
	velestest.AcceptDetector(
		t,
		github.NewAppS2STokenDetector(),
		s2sStatelessTestKey,
		github.AppServerToServerToken{Token: s2sStatelessTestKey},
		velestest.WithPad(' '),
	)
}

func TestAppS2SDetectorAcceptance(t *testing.T) {
	d := github.NewAppS2STokenDetector()
	cases := []struct {
		name   string
		input  string
		secret veles.Secret
	}{
		{
			name:   "raw",
			input:  s2sTestKey,
			secret: github.AppServerToServerToken{Token: s2sTestKey},
		},
		{
			name:   "base64",
			input:  s2sTestKeyBase64,
			secret: github.AppServerToServerToken{Token: s2sTestKey},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			velestest.AcceptDetector(
				t,
				d,
				tc.input,
				tc.secret,
				velestest.WithBackToBack(),
				velestest.WithPad('a'),
			)
		})
	}
}

// TestAppS2SDetector_truePositives tests for cases where we know the Detector
// will find a Github app server to server tokens.
func TestAppS2SDetector_truePositives(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{github.NewAppS2STokenDetector()})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{{
		name:  "simple matching string",
		input: s2sTestKey,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sTestKey},
		},
	}, {
		name:  "simple matching string another key",
		input: s2sAnotherTestKey,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sAnotherTestKey},
		},
	}, {
		name:  "match at end of string",
		input: `API_TOKEN=` + s2sTestKey,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sTestKey},
		},
	}, {
		name:  "match in middle of string",
		input: `API_TOKEN="` + s2sTestKey + `"`,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sTestKey},
		},
	}, {
		name:  "multiple matches",
		input: s2sTestKey + s2sTestKey + s2sTestKey,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sTestKey},
			github.AppServerToServerToken{Token: s2sTestKey},
			github.AppServerToServerToken{Token: s2sTestKey},
		},
	}, {
		name:  "bad checksum",
		input: s2sTestKey[:len(s2sTestKey)-1] + "a",
		want:  []veles.Secret{},
	}, {
		name:  "multiple distinct matches",
		input: s2sTestKey + "\n" + s2sAnotherTestKey,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sTestKey},
			github.AppServerToServerToken{Token: s2sAnotherTestKey},
		},
	}, {
		name: "larger_input_containing_key",
		input: fmt.Sprintf(`
:test_api_key: do-test
:API_TOKEN: %s
		`, s2sTestKey),
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sTestKey},
		},
	}, {
		name:  "potential match longer than max key length",
		input: s2sTestKey + `extra`,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sTestKey},
		},
	}, {
		name:  "stateless token",
		input: `GITHUB_TOKEN="` + s2sStatelessTestKey + `"`,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sStatelessTestKey},
		},
	}, {
		name:  "stateless token in git remote URL",
		input: "https://x-access-token:" + s2sStatelessTestKey + "@github.com/example/repo.git",
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sStatelessTestKey},
		},
	}, {
		name:  "stateless and stateful tokens",
		input: s2sStatelessTestKey + "\n" + s2sTestKey + "\n" + s2sStatelessAnotherTestKey,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sStatelessTestKey},
			github.AppServerToServerToken{Token: s2sTestKey},
			github.AppServerToServerToken{Token: s2sStatelessAnotherTestKey},
		},
	}, {
		name:  "base64 encoded key",
		input: s2sTestKeyBase64,
		want: []veles.Secret{
			github.AppServerToServerToken{Token: s2sTestKey},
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

// TestAppS2SDetector_trueNegatives tests for cases where we know the Detector
// will not find a Github app server to server tokens.
func TestAppS2SDetector_trueNegatives(t *testing.T) {
	engine, err := veles.NewDetectionEngine([]veles.Detector{github.NewAppS2STokenDetector()})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{{
		name:  "empty input",
		input: "",
	}, {
		name:  "short key should not match",
		input: s2sTestKey[:len(s2sTestKey)-1],
	}, {
		name:  "invalid character in key should not match",
		input: `ghs_oJrI3NxJonXeg-4cd3v1XHDjjMk3jh2ENWzb`,
	}, {
		name:  "incorrect prefix should not match",
		input: `Eop_v1_OWOCPzqKuy3J4w53QpkLfffjBUJSh5yLnFHj7wiyR0NDadVOcykNkoqhoYYXM1yy2sOpAu0lG8fw`,
	}, {
		name:  "bad checksum should not match",
		input: `ghs_oJrI3NxJonXega4cd2v1XHDjjMk3jh2ENWzb`,
	}, {
		name:  "stateless token without signature should not match",
		input: s2sStatelessTestKey[:strings.LastIndex(s2sStatelessTestKey, ".")],
	}, {
		name:  "stateless token with malformed JWT should not match",
		input: "ghs_123456_eyJhbGciOi.eyJpc3MiOi.c2lnbmF0dXJl",
	}, {
		name:  "JWT without prefix should not match",
		input: strings.TrimPrefix(s2sStatelessTestKey, "ghs_123456_"),
	}, {
		name:  "prefix missing dash should not match",
		input: `ghsoJrI3NxJonXega4cd2v1XHDjjMk3jh2ENWzb`,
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
