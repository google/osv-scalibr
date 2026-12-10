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
	"fmt"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cmp/cmp/cmpopts"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/velestest"
)

var (
	// Example GitLab CI/CD Job Token in the default partitioned format
	// (glcbt-<partition ID in hex>_<20 chars>) - dummy data for testing.
	partitionedDetectorToken = "glcbt-64_Zx9-kQ2mPvR7tLw3NbYc"
	// Partitioned token whose random part ends in a non-word character.
	partitionedDashToken = "glcbt-1f4_aB3dE5gH7jK9mN1pQ3s-"
	// Example valid GitLab CI/CD Job Token (JWT format) - dummy data for testing
	jwtDetectorToken = "glcbt-eyJraWQiOiJBYkNkRWZHaElqS2xNbk9wUXJTdFV2V3h5WjEyMzQ1Njc4OTBhYmNkZWZnaGlqa2xtbm9wcXJzdHV2d3h5eiIsInR5cCI6IkpXVCIsImFsZyI6IlJTMjU2In0.eyJ2ZXJzaW9uIjoiMS4wLjAiLCJvIjoiMTIzIiwidSI6ImFiY2RlIiwicCI6InByb2plY3QxMjMiLCJnIjoiZ3JvdXA0NTYiLCJqdGkiOiIxMjM0NTY3OC05YWJjLTEyMzQtNTY3OC05YWJjZGVmMTIzNDUiLCJhdWQiOiJnaXRsYWItYXV0aHotdG9rZW4iLCJzdWIiOiJnaWQ6Ly9naXRsYWIvQ2k6OkJ1aWxkLzEyMzQ1Njc4OTAiLCJpc3MiOiJnaXRsYWIuY29tIiwiaWF0IjoxNjAwMDAwMDAwLCJuYmYiOjE2MDAwMDAwMDAsImV4cCI6MTYwMDAwMzYwMH0.dGhpc0lzQUR1bW15U2lnbmF0dXJlRm9yVGVzdGluZ1B1cnBvc2VzT25seUFuZFNob3VsZE5vdEJlVXNlZEluUHJvZHVjdGlvbkVudmlyb25tZW50c1RoaXNJc0p1c3RBblRleGFtcGxlVG9rZW5Gb3JUZXN0aW5nVGhlRGV0ZWN0b3JGdW5jdGlvbmFsaXR5QW5kU2hvdWxkTm90QmVDb25zaWRlcmVkQVJlYWxWYWxpZFRva2Vu"
)

func TestCIJobTokenDetectorAcceptance(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewCIJobTokenDetector(),
		jwtDetectorToken,
		gitlab.CIJobToken{Token: jwtDetectorToken},
		// Use space as padding instead of 'a' since 'a' is a valid base64url character
		// Note: WithBackToBack is not used because back-to-back tokens without delimiters
		// are extremely unlikely in practice and difficult to detect reliably with regex
	)
}

func TestCIJobTokenDetectorAcceptance_partitioned(t *testing.T) {
	velestest.AcceptDetector(
		t,
		gitlab.NewCIJobTokenDetector(),
		partitionedDetectorToken,
		gitlab.CIJobToken{Token: partitionedDetectorToken},
	)
}

// TestCIJobTokenDetector_truePositives tests token detection.
func TestCIJobTokenDetector_truePositives(t *testing.T) {
	engine, err := veles.NewDetectionEngine(
		[]veles.Detector{gitlab.NewCIJobTokenDetector()},
	)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{{
		name:  "simple_matching_string",
		input: jwtDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken},
		},
	}, {
		name:  "match_at_end_of_string",
		input: `JOB-TOKEN: ` + jwtDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken},
		},
	}, {
		name:  "match_in_quotes",
		input: `token="` + jwtDetectorToken + `"`,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken},
		},
	}, {
		name:  "match_with_gitlab_com_hostname",
		input: `curl --header "JOB-TOKEN: ` + jwtDetectorToken + `" https://gitlab.com/api/v4/job`,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken, Hostname: "gitlab.com"},
		},
	}, {
		name:  "match_with_self_hosted_hostname",
		input: `https://gitlab.example.com/api/v4/job TOKEN=` + jwtDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken, Hostname: "gitlab.example.com"},
		},
	}, {
		name:  "multiple_matches",
		input: jwtDetectorToken + "\n" + jwtDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken},
			gitlab.CIJobToken{Token: jwtDetectorToken},
		},
	}, {
		name: "larger_input_containing_token",
		input: fmt.Sprintf("config:\n  job_token: %s\n",
			jwtDetectorToken),
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken},
		},
	}, {
		name:  "hostname_before_token",
		input: `https://gitlab.internal.company.com/api/v4/projects TOKEN: ` + jwtDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken, Hostname: "gitlab.internal.company.com"},
		},
	}, {
		name:  "hostname_after_token",
		input: jwtDetectorToken + ` for https://my-gitlab.io/api/v4/job`,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken, Hostname: "my-gitlab.io"},
		},
	}, {
		name:  "self_hosted_hostname_without_gitlab_in_name",
		input: `https://code.test.com/api/v4/job TOKEN: ` + jwtDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken, Hostname: "code.test.com"},
		},
	}, {
		name:  "self_hosted_hostname_with_port",
		input: `https://gitlab.example.com:8443/api/v4/job TOKEN: ` + jwtDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: jwtDetectorToken, Hostname: "gitlab.example.com:8443"},
		},
	}, {
		name:  "partitioned_token",
		input: partitionedDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: partitionedDetectorToken},
		},
	}, {
		name:  "partitioned_token_ending_in_dash",
		input: `CI_JOB_TOKEN="` + partitionedDashToken + `"`,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: partitionedDashToken},
		},
	}, {
		name:  "partitioned_token_with_hostname",
		input: "CI_SERVER_URL=https://gitlab.example.com\nCI_JOB_TOKEN=" + partitionedDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: partitionedDetectorToken, Hostname: "gitlab.example.com"},
		},
	}, {
		name:  "partitioned_token_with_self_hosted_hostname",
		input: "CI_SERVER_URL=https://code.test.com\nCI_JOB_TOKEN=" + partitionedDetectorToken,
		want: []veles.Secret{
			gitlab.CIJobToken{Token: partitionedDetectorToken, Hostname: "code.test.com"},
		},
	}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(),
				strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v, want nil", err)
			}
			if diff := cmp.Diff(tc.want, got,
				cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s",
					diff)
			}
		})
	}
}

// TestCIJobTokenDetector_trueNegatives tests false negatives.
func TestCIJobTokenDetector_trueNegatives(t *testing.T) {
	engine, err := veles.NewDetectionEngine(
		[]veles.Detector{gitlab.NewCIJobTokenDetector()},
	)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name  string
		input string
		want  []veles.Secret
	}{{
		name:  "empty_input",
		input: "",
	}, {
		name:  "incorrect_prefix_should_not_match",
		input: "glpat-" + jwtDetectorToken[6:],
	}, {
		name:  "missing_JWT_structure_should_not_match",
		input: "glcbt-invalidtoken",
	}, {
		name:  "incomplete_JWT_should_not_match",
		input: "glcbt-eyJraWQiOiIxVHRMOTJuWlJnVHNqSVVvWDJPWVZMVU9KMWJXbUdFYmwtZkFuS3NZVWhRIiwidHlwIjoiSldUIiwiYWxnIjoiUlMyNTYifQ.eyJ2ZXJzaW9uIjoiMC4xLjAifQ",
	}, {
		name:  "prefix_only_should_not_match",
		input: "glcbt-",
	}, {
		name:  "JWT_without_JSON_header_should_not_match",
		input: "glcbt-abc.def.ghi",
	}, {
		name:  "partitioned_token_too_short_should_not_match",
		input: partitionedDetectorToken[:len(partitionedDetectorToken)-1],
	}, {
		name:  "partitioned_token_too_long_should_not_match",
		input: partitionedDetectorToken + "x",
	}, {
		name:  "partitioned_token_non_hex_partition_should_not_match",
		input: "glcbt-zz_Zx9-kQ2mPvR7tLw3NbYc",
	}, {
		name:  "partitioned_token_missing_partition_should_not_match",
		input: "glcbt-_Zx9-kQ2mPvR7tLw3NbYc",
	}, {
		name:  "prefix_inside_word_should_not_match",
		input: "x" + partitionedDetectorToken,
	}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := engine.Detect(t.Context(),
				strings.NewReader(tc.input))
			if err != nil {
				t.Errorf("Detect() error: %v, want nil", err)
			}
			if diff := cmp.Diff(tc.want, got,
				cmpopts.EquateEmpty()); diff != "" {
				t.Errorf("Detect() diff (-want +got):\n%s",
					diff)
			}
		})
	}
}
