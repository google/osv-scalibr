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

package proto_test

import (
	"errors"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/go-cpy/cpy"
	"github.com/google/osv-scalibr/binary/proto"
	"github.com/google/osv-scalibr/extractor/filesystem/secrets/nugetconfig"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/location"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/gcpapikey"
	"github.com/google/osv-scalibr/veles/secrets/gcpoauth2client"
	"github.com/google/osv-scalibr/veles/secrets/gcpsak"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	veleshttp "github.com/google/osv-scalibr/veles/secrets/http"
	"github.com/google/osv-scalibr/veles/secrets/paypal"
	"github.com/google/osv-scalibr/veles/secrets/sap"
	"google.golang.org/protobuf/testing/protocmp"

	spb "github.com/google/osv-scalibr/binary/proto/scan_result_go_proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	secretOpts = []cmp.Option{
		protocmp.Transform(),
		// Ignore the legacy location field.
		// TODO(b/400910349): Remove once the field is no longer set.
		protocmp.IgnoreFields(&spb.Secret{}, "locations"),
	}

	secretAt1 = time.Now()

	secretGCPSAKStruct1 = &inventory.Secret{
		Secret: gcpsak.GCPSAK{
			PrivateKeyID:   "some-private-key-id",
			ServiceAccount: "some-service-account@gserviceaccount.iam.google.com",
			Signature:      make([]byte, 256),
		},
		Location: location.FromPath("/foo/bar/baz.json"),
		Validation: inventory.SecretValidationResult{
			At:     secretAt1,
			Status: veles.ValidationInvalid,
		},
	}
	secretGCPSAKProto1 = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_Gcpsak{
				Gcpsak: &spb.SecretData_GCPSAK{
					PrivateKeyId: "some-private-key-id",
					ClientEmail:  "some-service-account@gserviceaccount.iam.google.com",
					Signature:    make([]byte, 256),
				},
			},
		},
		Status: &spb.SecretStatus{
			Status:      spb.SecretStatus_INVALID,
			LastUpdated: timestamppb.New(secretAt1),
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretGCPAPIKeyStruct = &inventory.Secret{
		Secret: gcpapikey.GCPAPIKey{
			Key: "AIzatestestestestestestestestestesttest",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretGCPAPIKeyProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_GcpApiKey{
				GcpApiKey: &spb.SecretData_GCPAPIKey{
					Key: "AIzatestestestestestestestestestesttest",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}

	secretPayPalCredentialsStruct = &inventory.Secret{
		Secret: paypal.Credentials{
			ID:     "AYSq3RDGsmBLJE-otTkBtMjBRd1TCQwFf9RGfwddNXWz0uFU9ztymylOhRS",
			Secret: "EGnHDxD_qRPdaLdZz8iKr8N7MzF-YHPTkjs6NKYQvQSBngp4PTTVWkPZRbL",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretPayPalCredentialsProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_PaypalCredentials{
				PaypalCredentials: &spb.SecretData_PayPalCredentials{
					Id:     "AYSq3RDGsmBLJE-otTkBtMjBRd1TCQwFf9RGfwddNXWz0uFU9ztymylOhRS",
					Secret: "EGnHDxD_qRPdaLdZz8iKr8N7MzF-YHPTkjs6NKYQvQSBngp4PTTVWkPZRbL",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretGitlabCIJobTokenStruct = &inventory.Secret{
		Secret: gitlab.CIJobToken{
			Token:     "glcbt-eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
			Hostname:  "gitlab.example.com",
			JobID:     1234,
			Status:    "running",
			Username:  "example-user",
			ProjectID: 5678,
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretGitlabCIJobTokenProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_GitlabCiJobToken{
				GitlabCiJobToken: &spb.SecretData_GitlabCIJobToken{
					Token:    "glcbt-eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
					Hostname: "gitlab.example.com",
					GitlabCiJobTokenMetadata: &spb.SecretData_GitlabCIJobTokenMetadata{
						JobId:     1234,
						Status:    "running",
						Username:  "example-user",
						ProjectId: 5678,
					},
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretGitlabCIJobTokenNoMetadataStruct = &inventory.Secret{
		Secret: gitlab.CIJobToken{
			Token: "glcbt-eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretGitlabCIJobTokenNoMetadataProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_GitlabCiJobToken{
				GitlabCiJobToken: &spb.SecretData_GitlabCIJobToken{
					Token: "glcbt-eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretGCPOAuth2ClientCredentialsStruct = &inventory.Secret{
		Secret: gcpoauth2client.Credentials{
			ID:     "12345678901-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com",
			Secret: "GOCSPX-1mVwFTjGIXgs2BC2uHzksQi0HAK",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretGCPOAuth2ClientCredentialsProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_GcpOauth2ClientCredentials{
				GcpOauth2ClientCredentials: &spb.SecretData_GCPOAuth2ClientCredentials{
					Id:     "12345678901-abcdefghijklmnopqrstuvwxyz.apps.googleusercontent.com",
					Secret: "GOCSPX-1mVwFTjGIXgs2BC2uHzksQi0HAK",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretHTTPCSRFStruct = &inventory.Secret{
		Secret: veleshttp.CSRFToken{
			Value: "csrf-token-value",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretHTTPCSRFProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_HttpCsrfToken{
				HttpCsrfToken: &spb.SecretData_HTTPCSRFToken{
					Value: "csrf-token-value",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretNuGetProxyCredentialStruct = &inventory.Secret{
		Secret: nugetconfig.ProxyCredential{
			ProxyURL: "http://proxy.example.com:8080",
			Username: "proxyuser",
			Password: "proxypass123",
		},
		Location: location.FromPath("/foo/bar/NuGet.config"),
	}
	secretNuGetProxyCredentialProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_NugetProxyCredential{
				NugetProxyCredential: &spb.SecretData_NuGetProxyCredential{
					ProxyUrl: "http://proxy.example.com:8080",
					Username: "proxyuser",
					Password: "proxypass123",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/NuGet.config",
			},
		},
	}
	secretSAPAccessTokenStruct = &inventory.Secret{
		Secret: sap.AccessToken{
			Token: "sap-access-token",
			URL:   "https://example.sap.com",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretSAPAccessTokenProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_SapAccessToken{
				SapAccessToken: &spb.SecretData_SAPAccessToken{
					Token: "sap-access-token",
					Url:   "https://example.sap.com",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretSAPSuccessFactorsAccessTokenStruct = &inventory.Secret{
		Secret: sap.SuccessFactorsAccessToken{
			Token: "sap-sf-access-token",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretSAPSuccessFactorsAccessTokenProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_SapSuccessFactorsAccessToken{
				SapSuccessFactorsAccessToken: &spb.SecretData_SAPSuccessFactorsAccessToken{
					Token: "sap-sf-access-token",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretSAPAribaOAuth2ClientCredentialsStruct = &inventory.Secret{
		Secret: sap.AribaOAuth2ClientCredentials{
			ID:     "sap-ariba-client-id",
			Secret: "sap-ariba-client-secret",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretSAPAribaOAuth2ClientCredentialsProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_SapAribaOauth2ClientCredentials{
				SapAribaOauth2ClientCredentials: &spb.SecretData_SAPAribaOAuth2ClientCredentials{
					Id:     "sap-ariba-client-id",
					Secret: "sap-ariba-client-secret",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretSAPBTPOAuth2ClientCredentialsStruct = &inventory.Secret{
		Secret: sap.BTPOAuth2ClientCredentials{
			ID:       "sap-btp-client-id",
			Secret:   "sap-btp-client-secret",
			TokenURL: "https://auth.example.sap.com/oauth/token",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretSAPBTPOAuth2ClientCredentialsProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_SapBtpOauth2ClientCredentials{
				SapBtpOauth2ClientCredentials: &spb.SecretData_SAPBTPOAuth2ClientCredentials{
					Id:       "sap-btp-client-id",
					Secret:   "sap-btp-client-secret",
					TokenUrl: "https://auth.example.sap.com/oauth/token",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretSAPConcurAccessTokenStruct = &inventory.Secret{
		Secret: sap.ConcurAccessToken{
			Token: "sap-concur-access-token",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretSAPConcurAccessTokenProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_SapConcurAccessToken{
				SapConcurAccessToken: &spb.SecretData_SAPConcurAccessToken{
					Token: "sap-concur-access-token",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
	secretSAPConcurRefreshTokenStruct = &inventory.Secret{
		Secret: sap.ConcurRefreshToken{
			ID:     "sap-concur-client-id",
			Secret: "sap-concur-client-secret",
			Token:  "sap-concur-refresh-token",
		},
		Location: location.FromPath("/foo/bar/baz.json"),
	}
	secretSAPConcurRefreshTokenProto = &spb.Secret{
		Secret: &spb.SecretData{
			Secret: &spb.SecretData_SapConcurRefreshToken{
				SapConcurRefreshToken: &spb.SecretData_SAPConcurRefreshToken{
					Id:     "sap-concur-client-id",
					Secret: "sap-concur-client-secret",
					Token:  "sap-concur-refresh-token",
				},
			},
		},
		Location: &spb.Location{
			File: &spb.File{
				Path: "/foo/bar/baz.json",
			},
		},
	}
)

// --- Struct to Proto

func TestSecretToProto(t *testing.T) {
	copier := cpy.New(
		cpy.IgnoreAllUnexported(),
	)

	testCases := []struct {
		desc    string
		s       *inventory.Secret
		want    *spb.Secret
		wantErr error
	}{
		{
			desc: "nil",
			s:    nil,
			want: nil,
		},
		{
			desc: "success",
			s:    secretGCPSAKStruct1,
			want: secretGCPSAKProto1,
		},
		{
			desc: "empty_validation",
			s: func(s *inventory.Secret) *inventory.Secret {
				s = copier.Copy(s).(*inventory.Secret)
				s.Validation = inventory.SecretValidationResult{}
				return s
			}(secretGCPSAKStruct1),
			want: func(s *spb.Secret) *spb.Secret {
				s = copier.Copy(s).(*spb.Secret)
				s.Status = nil
				return s
			}(secretGCPSAKProto1),
		},
		{
			desc: "success_GCP_API_key",
			s:    secretGCPAPIKeyStruct,
			want: secretGCPAPIKeyProto,
		},
		{
			desc: "GCP_OAuth2_client_credentials",
			s:    secretGCPOAuth2ClientCredentialsStruct,
			want: secretGCPOAuth2ClientCredentialsProto,
		},
		{
			desc: "PayPal_credentials",
			s:    secretPayPalCredentialsStruct,
			want: secretPayPalCredentialsProto,
		},
		{
			desc: "GitLab_CI_job_token",
			s:    secretGitlabCIJobTokenStruct,
			want: secretGitlabCIJobTokenProto,
		},
		{
			desc: "GitLab_CI_job_token_without_metadata",
			s:    secretGitlabCIJobTokenNoMetadataStruct,
			want: secretGitlabCIJobTokenNoMetadataProto,
		},
		{
			desc: "HTTP_CSRF",
			s:    secretHTTPCSRFStruct,
			want: secretHTTPCSRFProto,
		},
		{
			desc: "NuGet_proxy_credential",
			s:    secretNuGetProxyCredentialStruct,
			want: secretNuGetProxyCredentialProto,
		},
		{
			desc: "SAP_access_token",
			s:    secretSAPAccessTokenStruct,
			want: secretSAPAccessTokenProto,
		},
		{
			desc: "SAP_SuccessFactors_access_token",
			s:    secretSAPSuccessFactorsAccessTokenStruct,
			want: secretSAPSuccessFactorsAccessTokenProto,
		},
		{
			desc: "SAP_Ariba_OAuth2_client_credentials",
			s:    secretSAPAribaOAuth2ClientCredentialsStruct,
			want: secretSAPAribaOAuth2ClientCredentialsProto,
		},
		{
			desc: "SAP_BTP_OAuth2_client_credentials",
			s:    secretSAPBTPOAuth2ClientCredentialsStruct,
			want: secretSAPBTPOAuth2ClientCredentialsProto,
		},
		{
			desc: "SAP_Concur_access_token",
			s:    secretSAPConcurAccessTokenStruct,
			want: secretSAPConcurAccessTokenProto,
		},
		{
			desc: "SAP_Concur_refresh_token",
			s:    secretSAPConcurRefreshTokenStruct,
			want: secretSAPConcurRefreshTokenProto,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := proto.SecretToProto(tc.s)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("SecretToProto(%v) returned error %v, want error %v", tc.s, err, tc.wantErr)
			}
			if diff := cmp.Diff(tc.want, got, secretOpts...); diff != "" {
				t.Fatalf("SecretToProto(%v) returned diff (-want +got):\n%s", tc.s, diff)
			}

			// No need to test the reverse conversion if the result is nil.
			if got == nil && tc.s != nil {
				return
			}

			// Test the reverse conversion for completeness.
			gotPB, err := proto.SecretToStruct(got)
			if err != nil {
				t.Fatalf("SecretToStruct(%v) returned error %v, want nil", got, err)
			}
			if diff := cmp.Diff(tc.s, gotPB, secretOpts...); diff != "" {
				t.Fatalf("SecretToStruct(%v) returned diff (-want +got):\n%s", got, diff)
			}
		})
	}
}

// --- Proto to Struct

func TestSecretToStruct(t *testing.T) {
	copier := cpy.New(
		cpy.IgnoreAllUnexported(),
	)

	testCases := []struct {
		desc    string
		s       *spb.Secret
		want    *inventory.Secret
		wantErr error
	}{
		{
			desc: "nil",
			s:    nil,
			want: nil,
		},
		{
			desc: "success",
			s:    secretGCPSAKProto1,
			want: secretGCPSAKStruct1,
		},
		{
			desc: "empty_validation",
			s: func(s *spb.Secret) *spb.Secret {
				s = copier.Copy(s).(*spb.Secret)
				s.Status = nil
				return s
			}(secretGCPSAKProto1),
			want: func(s *inventory.Secret) *inventory.Secret {
				s = copier.Copy(s).(*inventory.Secret)
				s.Validation = inventory.SecretValidationResult{}
				return s
			}(secretGCPSAKStruct1),
		},
		{
			desc: "success_GCP_API_key",
			s:    secretGCPAPIKeyProto,
			want: secretGCPAPIKeyStruct,
		},
		{
			desc: "GCP_OAuth2_client_credentials",
			s:    secretGCPOAuth2ClientCredentialsProto,
			want: secretGCPOAuth2ClientCredentialsStruct,
		},
		{
			desc: "PayPal_credentials",
			s:    secretPayPalCredentialsProto,
			want: secretPayPalCredentialsStruct,
		},
		{
			desc: "GitLab_CI_job_token",
			s:    secretGitlabCIJobTokenProto,
			want: secretGitlabCIJobTokenStruct,
		},
		{
			desc: "GitLab_CI_job_token_without_metadata",
			s:    secretGitlabCIJobTokenNoMetadataProto,
			want: secretGitlabCIJobTokenNoMetadataStruct,
		},
		{
			desc: "HTTP_CSRF",
			s:    secretHTTPCSRFProto,
			want: secretHTTPCSRFStruct,
		},
		{
			desc: "NuGet_proxy_credential",
			s:    secretNuGetProxyCredentialProto,
			want: secretNuGetProxyCredentialStruct,
		},
		{
			desc: "SAP_access_token",
			s:    secretSAPAccessTokenProto,
			want: secretSAPAccessTokenStruct,
		},
		{
			desc: "SAP_SuccessFactors_access_token",
			s:    secretSAPSuccessFactorsAccessTokenProto,
			want: secretSAPSuccessFactorsAccessTokenStruct,
		},
		{
			desc: "SAP_Ariba_OAuth2_client_credentials",
			s:    secretSAPAribaOAuth2ClientCredentialsProto,
			want: secretSAPAribaOAuth2ClientCredentialsStruct,
		},
		{
			desc: "SAP_BTP_OAuth2_client_credentials",
			s:    secretSAPBTPOAuth2ClientCredentialsProto,
			want: secretSAPBTPOAuth2ClientCredentialsStruct,
		},
		{
			desc: "SAP_Concur_access_token",
			s:    secretSAPConcurAccessTokenProto,
			want: secretSAPConcurAccessTokenStruct,
		},
		{
			desc: "SAP_Concur_refresh_token",
			s:    secretSAPConcurRefreshTokenProto,
			want: secretSAPConcurRefreshTokenStruct,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := proto.SecretToStruct(tc.s)
			if !errors.Is(err, tc.wantErr) {
				t.Errorf("SecretToStruct(%v) returned error %v, want error %v", tc.s, err, tc.wantErr)
			}
			if diff := cmp.Diff(tc.want, got, secretOpts...); diff != "" {
				t.Fatalf("SecretToStruct(%v) returned diff (-want +got):\n%s", tc.s, diff)
			}

			// No need to test the reverse conversion if the result is nil.
			if got == nil && tc.s != nil {
				return
			}

			// Test the reverse conversion for completeness.
			gotPB, err := proto.SecretToProto(got)
			if err != nil {
				t.Fatalf("SecretToProto(%v) returned error %v, want nil", got, err)
			}
			if diff := cmp.Diff(tc.s, gotPB, secretOpts...); diff != "" {
				t.Fatalf("SecretToProto(%v) returned diff (-want +got):\n%s", got, diff)
			}
		})
	}
}
