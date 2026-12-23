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

package proto

import (
	"errors"
	"fmt"
	"time"

	"github.com/google/osv-scalibr/extractor/filesystem/secrets/composerpackagist"
	"github.com/google/osv-scalibr/extractor/filesystem/secrets/mariadb"
	velesmysqlmylogin "github.com/google/osv-scalibr/extractor/filesystem/secrets/mysqlmylogin"
	velesnugetconfig "github.com/google/osv-scalibr/extractor/filesystem/secrets/nugetconfig"
	velesonepasswordconnecttoken "github.com/google/osv-scalibr/extractor/filesystem/secrets/onepasswordconnecttoken"
	velespgpass "github.com/google/osv-scalibr/extractor/filesystem/secrets/pgpass"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/location"
	"github.com/google/osv-scalibr/veles"
	velesanthropicapikey "github.com/google/osv-scalibr/veles/secrets/anthropicapikey"
	"github.com/google/osv-scalibr/veles/secrets/awsaccesskey"
	velesazurestorageaccountaccesskey "github.com/google/osv-scalibr/veles/secrets/azurestorageaccountaccesskey"
	velesazuretoken "github.com/google/osv-scalibr/veles/secrets/azuretoken"
	"github.com/google/osv-scalibr/veles/secrets/bitwardenoauth2access"
	velescircleci "github.com/google/osv-scalibr/veles/secrets/circleci"
	clojarsdeploytoken "github.com/google/osv-scalibr/veles/secrets/clojarsdeploytoken"
	"github.com/google/osv-scalibr/veles/secrets/cloudflareapitoken"
	"github.com/google/osv-scalibr/veles/secrets/cratesioapitoken"
	velescursorapikey "github.com/google/osv-scalibr/veles/secrets/cursorapikey"
	"github.com/google/osv-scalibr/veles/secrets/deepseekapikey"
	"github.com/google/osv-scalibr/veles/secrets/denopat"
	velesdigitalocean "github.com/google/osv-scalibr/veles/secrets/digitaloceanapikey"
	velesdiscordbottoken "github.com/google/osv-scalibr/veles/secrets/discordbottoken"
	"github.com/google/osv-scalibr/veles/secrets/dockerhubpat"
	"github.com/google/osv-scalibr/veles/secrets/elasticcloudapikey"
	velesgcpapikey "github.com/google/osv-scalibr/veles/secrets/gcpapikey"
	"github.com/google/osv-scalibr/veles/secrets/gcpoauth2access"
	"github.com/google/osv-scalibr/veles/secrets/gcpoauth2client"
	velesgcpsak "github.com/google/osv-scalibr/veles/secrets/gcpsak"
	"github.com/google/osv-scalibr/veles/secrets/gcshmackey"
	"github.com/google/osv-scalibr/veles/secrets/gitbasicauth/bitbucket"
	"github.com/google/osv-scalibr/veles/secrets/gitbasicauth/codecatalyst"
	"github.com/google/osv-scalibr/veles/secrets/gitbasicauth/codecommit"
	velesgithub "github.com/google/osv-scalibr/veles/secrets/github"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/secrets/gitlabpat"
	velesgrokxaiapikey "github.com/google/osv-scalibr/veles/secrets/grokxaiapikey"
	veleshashicorpvault "github.com/google/osv-scalibr/veles/secrets/hashicorpvault"
	veleshashicorpcloudplatform "github.com/google/osv-scalibr/veles/secrets/hcp"
	velesherokuplatformkey "github.com/google/osv-scalibr/veles/secrets/herokuplatformkey"
	veleshttp "github.com/google/osv-scalibr/veles/secrets/http"
	"github.com/google/osv-scalibr/veles/secrets/huggingfaceapikey"
	velesibmclouduserkey "github.com/google/osv-scalibr/veles/secrets/ibmclouduserkey"
	"github.com/google/osv-scalibr/veles/secrets/jdbcurlcreds"
	"github.com/google/osv-scalibr/veles/secrets/jwt"
	veleskubernetesserviceaccount "github.com/google/osv-scalibr/veles/secrets/kubernetesserviceaccount"
	velesmistralapikey "github.com/google/osv-scalibr/veles/secrets/mistralapikey"
	"github.com/google/osv-scalibr/veles/secrets/npmjsaccesstoken"
	velesnugetapikey "github.com/google/osv-scalibr/veles/secrets/nugetapikey"
	velesonepasswordkeys "github.com/google/osv-scalibr/veles/secrets/onepasswordkeys"
	velesopenai "github.com/google/osv-scalibr/veles/secrets/openai"
	velesopenrouter "github.com/google/osv-scalibr/veles/secrets/openrouter"
	velespackagist "github.com/google/osv-scalibr/veles/secrets/packagist"
	"github.com/google/osv-scalibr/veles/secrets/paypal"
	velespaystacksecretkey "github.com/google/osv-scalibr/veles/secrets/paystacksecretkey"
	velesperplexity "github.com/google/osv-scalibr/veles/secrets/perplexityapikey"
	velespostmanapikey "github.com/google/osv-scalibr/veles/secrets/postmanapikey"
	velesprivatekey "github.com/google/osv-scalibr/veles/secrets/privatekey"
	pypiapitoken "github.com/google/osv-scalibr/veles/secrets/pypiapitoken"
	pyxkeyv1 "github.com/google/osv-scalibr/veles/secrets/pyxkeyv1"
	pyxkeyv2 "github.com/google/osv-scalibr/veles/secrets/pyxkeyv2"
	"github.com/google/osv-scalibr/veles/secrets/qwenpat"
	"github.com/google/osv-scalibr/veles/secrets/recaptchakey"
	"github.com/google/osv-scalibr/veles/secrets/salesforceoauth2access"
	"github.com/google/osv-scalibr/veles/secrets/salesforceoauth2client"
	"github.com/google/osv-scalibr/veles/secrets/salesforceoauth2jwt"
	"github.com/google/osv-scalibr/veles/secrets/salesforceoauth2refresh"
	"github.com/google/osv-scalibr/veles/secrets/sap"
	"github.com/google/osv-scalibr/veles/secrets/sendgrid"
	velesslacktoken "github.com/google/osv-scalibr/veles/secrets/slacktoken"
	velessquareapikey "github.com/google/osv-scalibr/veles/secrets/squareapikey"
	velesstripeapikeys "github.com/google/osv-scalibr/veles/secrets/stripeapikeys"
	velessupabase "github.com/google/osv-scalibr/veles/secrets/supabase"
	velestelegrambotapitoken "github.com/google/osv-scalibr/veles/secrets/telegrambotapitoken"
	"github.com/google/osv-scalibr/veles/secrets/tinkkeyset"
	"github.com/google/osv-scalibr/veles/secrets/urlcreds"
	"github.com/google/osv-scalibr/veles/secrets/vapid"

	spb "github.com/google/osv-scalibr/binary/proto/scan_result_go_proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

var (
	// --- Errors

	// ErrMultipleSecretLocations will be returned if multiple secret locations are set.
	ErrMultipleSecretLocations = errors.New("multiple secret locations are not supported")

	// ErrUnsupportedValidationType will be returned if the validation type is not supported.
	ErrUnsupportedValidationType = errors.New("validation type is not supported")

	// ErrUnsupportedSecretType will be returned if the secret type is not supported.
	ErrUnsupportedSecretType = errors.New("unsupported secret type")

	structToProtoValidation = map[veles.ValidationStatus]spb.SecretStatus_SecretStatusEnum{
		veles.ValidationUnspecified: spb.SecretStatus_UNSPECIFIED,
		veles.ValidationUnsupported: spb.SecretStatus_UNSUPPORTED,
		veles.ValidationFailed:      spb.SecretStatus_FAILED,
		veles.ValidationInvalid:     spb.SecretStatus_INVALID,
		veles.ValidationValid:       spb.SecretStatus_VALID,
	}

	protoToStructValidation = func() map[spb.SecretStatus_SecretStatusEnum]veles.ValidationStatus {
		m := make(map[spb.SecretStatus_SecretStatusEnum]veles.ValidationStatus)
		for k, v := range structToProtoValidation {
			m[v] = k
		}
		if len(m) != len(structToProtoValidation) {
			panic("protoToStructValidation does not contain all values from structToProtoValidation")
		}
		return m
	}()
)

// --- Struct to Proto

// SecretToProto converts a struct Secret to its proto representation.
func SecretToProto(s *inventory.Secret) (*spb.Secret, error) {
	if s == nil {
		return nil, nil
	}

	sec, err := velesSecretToProto(s.Secret)
	if err != nil {
		return nil, err
	}
	res, err := validationResultToProto(s.Validation)
	if err != nil {
		return nil, err
	}
	return &spb.Secret{
		Secret: sec,
		Status: res,
		// TODO(b/400910349) Remove once integrators no longer read this field.
		//nolint:staticcheck // nolint:SA1019
		Locations: []*spb.LocationLegacy{locationToLegacyProto(&s.Location)},
		Location:  LocationToProto(&s.Location),
	}, nil
}

func velesSecretToProto(s veles.Secret) (*spb.SecretData, error) {
	switch t := s.(type) {
	case velesprivatekey.PrivateKey:
		return privatekeyToProto(t), nil
	case velesgcpsak.GCPSAK:
		return gcpsakToProto(t), nil
	case velesmysqlmylogin.Section:
		return mysqlMyloginSectionToProto(t), nil
	case dockerhubpat.DockerHubPAT:
		return dockerHubPATToProto(t), nil
	case cloudflareapitoken.CloudflareAPIToken:
		return cloudflareAPITokenToProto(t), nil
	case denopat.DenoUserPAT:
		return denoUserPATToProto(t), nil
	case denopat.DenoOrgPAT:
		return denoOrgPATToProto(t), nil
	case velesdigitalocean.DigitaloceanAPIToken:
		return digitaloceanAPIKeyToProto(t), nil
	case pypiapitoken.PyPIAPIToken:
		return pypiAPITokenToProto(t), nil
	case cratesioapitoken.CratesIOAPItoken:
		return cratesioAPITokenToProto(t), nil
	case clojarsdeploytoken.ClojarsDeployToken:
		return clojarsDeployTokenToProto(t), nil
	case npmjsaccesstoken.NpmJsAccessToken:
		return npmJSAccessTokenToProto(t), nil
	case deepseekapikey.APIKey:
		return deepseekAPIKeyToProto(t), nil
	case velesslacktoken.SlackAppConfigAccessToken:
		return slackAppConfigAccessTokenToProto(t), nil
	case velesslacktoken.SlackAppConfigRefreshToken:
		return slackAppConfigRefreshTokenToProto(t), nil
	case velesslacktoken.SlackAppLevelToken:
		return slackAppLevelTokenToProto(t), nil
	case velesanthropicapikey.WorkspaceAPIKey:
		return anthropicWorkspaceAPIKeyToProto(t.Key), nil
	case velesanthropicapikey.ModelAPIKey:
		return anthropicModelAPIKeyToProto(t.Key), nil
	case velesperplexity.PerplexityAPIKey:
		return perplexityAPIKeyToProto(t), nil
	case velesgrokxaiapikey.GrokXAIAPIKey:
		return grokXAIAPIKeyToProto(t), nil
	case velesgrokxaiapikey.GrokXAIManagementKey:
		return grokXAIManagementKeyToProto(t), nil
	case velesgithub.AppRefreshToken:
		return githubAppRefreshTokenToProto(t.Token), nil
	case velesgithub.AppServerToServerToken:
		return githubAppServerToServerTokenToProto(t.Token), nil
	case velesgithub.FineGrainedPersonalAccessToken:
		return githubFineGrainedPersonalAccessTokenToProto(t.Token), nil
	case velesgithub.ClassicPersonalAccessToken:
		return githubClassicPersonalAccessTokenToProto(t.Token), nil
	case velesgithub.AppUserToServerToken:
		return githubAppUserToServerTokenToProto(t.Token), nil
	case velesgithub.OAuthToken:
		return githubOAuthTokenToProto(t.Token), nil
	case gitlab.FeedToken:
		return gitlabFeedTokenToProto(t), nil
	case gitlab.OAuthCredentials:
		return gitlabOAuthCredentialsToProto(t), nil
	case gitlabpat.GitlabPAT:
		return gitalbPatKeyToProto(t), nil
	case velesazuretoken.AzureAccessToken:
		return azureAccessTokenToProto(t), nil
	case velesazuretoken.AzureIdentityToken:
		return azureIdentityTokenToProto(t), nil
	case tinkkeyset.TinkKeySet:
		return tinkKeysetToProto(t), nil
	case velescursorapikey.APIKey:
		return cursorAPIKeyToProto(t.Key), nil
	case velesopenai.APIKey:
		return openaiAPIKeyToProto(t.Key), nil
	case velesopenrouter.APIKey:
		return openrouterAPIKeyToProto(t.Key), nil
	case velespackagist.APIKey:
		return packagistAPIKeyToProto(t), nil
	case velespackagist.APISecret:
		return packagistAPISecretToProto(t), nil
	case velespackagist.OrgReadToken:
		return packagistOrgReadTokenToProto(t), nil
	case velespackagist.OrgUpdateToken:
		return packagistOrgUpdateTokenToProto(t), nil
	case velespackagist.UserUpdateToken:
		return packagistUserUpdateTokenToProto(t), nil
	case velespackagist.ConductorUpdateToken:
		return packagistConductorUpdateTokenToProto(t), nil
	case velespostmanapikey.PostmanAPIKey:
		return postmanAPIKeyToProto(t), nil
	case velespostmanapikey.PostmanCollectionToken:
		return postmanCollectionTokenToProto(t), nil
	case velesazurestorageaccountaccesskey.AzureStorageAccountAccessKey:
		return azureStorageAccountAccessKeyToProto(t), nil
	case veleshashicorpvault.Token:
		return hashicorpVaultTokenToProto(t), nil
	case veleshashicorpvault.AppRoleCredentials:
		return hashicorpVaultAppRoleCredentialsToProto(t), nil
	case velesgcpapikey.GCPAPIKey:
		return gcpAPIKeyToProto(t.Key), nil
	case velespgpass.Pgpass:
		return pgpassToProto(t), nil
	case velesnugetconfig.ProxyCredential:
		return nugetProxyCredentialToProto(t), nil
	case velesnugetconfig.PackageSourceCredential:
		return nugetPackageSourceCredentialToProto(t), nil
	case huggingfaceapikey.HuggingfaceAPIKey:
		return huggingfaceAPIKeyToProto(t), nil
	case velesmistralapikey.MistralAPIKey:
		return mistralAPIKeyToProto(t), nil
	case velesnugetapikey.NuGetAPIKey:
		return nugetAPIKeyToProto(t), nil
	case velesstripeapikeys.StripeSecretKey:
		return stripeSecretKeyToProto(t), nil
	case velesstripeapikeys.StripeRestrictedKey:
		return stripeRestrictedKeyToProto(t), nil
	case velesstripeapikeys.StripeWebhookSecret:
		return stripeWebhookSecretToProto(t), nil
	case gcpoauth2client.Credentials:
		return gcpOAuth2ClientCredentialsToProto(t), nil
	case paypal.Credentials:
		return payPalCredentialsToProto(t), nil
	case gcpoauth2access.Token:
		return gcpOAuth2AccessTokenToProto(t), nil
	case gcshmackey.HMACKey:
		return gcsHmacKeyToProto(t), nil
	case velesonepasswordconnecttoken.OnePasswordConnectToken:
		return onePasswordConnectTokenToProto(t), nil
	case velesonepasswordkeys.OnePasswordSecretKey:
		return onepasswordSecretKeyToProto(t), nil
	case velesonepasswordkeys.OnePasswordServiceToken:
		return onepasswordServiceTokenToProto(t), nil
	case velesonepasswordkeys.OnePasswordRecoveryCode:
		return onepasswordRecoveryCodeToProto(t), nil
	case veleshashicorpcloudplatform.ClientCredentials:
		return hashicorpCloudPlatformCredentialsToProto(t), nil
	case veleshashicorpcloudplatform.AccessToken:
		return hashicorpCloudPlatformTokenToProto(t), nil
	case mariadb.Credentials:
		return mariadbCredentialsToProto(t), nil
	case awsaccesskey.Credentials:
		return awsAccessKeyCredentialToProto(t), nil
	case bitwardenoauth2access.Token:
		return bitwardenTokenToProto(t), nil
	case vapid.Key:
		return vapidKeyToProto(t), nil
	case recaptchakey.Key:
		return reCaptchaKeyToProto(t), nil
	case jwt.Token:
		return jwtTokenToProto(t), nil
	case veleskubernetesserviceaccount.Token:
		return jwtTokenToProto(jwt.Token{Value: t.Value}), nil
	case pyxkeyv1.PyxKeyV1:
		return pyxKeyV1ToProto(t), nil
	case pyxkeyv2.PyxKeyV2:
		return pyxKeyV2ToProto(t), nil
	case codecatalyst.Credentials:
		return codeCatalystCredentialsToProto(t), nil
	case codecommit.Credentials:
		return codeCommitCredentialsToProto(t), nil
	case bitbucket.Credentials:
		return bitbucketCredentialsToProto(t), nil
	case composerpackagist.Credential:
		return composerPackagistCredentialToProto(t), nil
	case elasticcloudapikey.ElasticCloudAPIKey:
		return elasticCloudAPIKeyToProto(t), nil
	case urlcreds.Credentials:
		return urlCredentialsToProto(t), nil
	case jdbcurlcreds.Credentials:
		return jdbcURLCredsToProto(t), nil
	case velespaystacksecretkey.PaystackSecret:
		return paystackSecretKeyToProto(t), nil
	case velesherokuplatformkey.HerokuSecret:
		return herokuKeyToProto(t), nil
	case velesibmclouduserkey.IBMCloudUserSecret:
		return ibmcloudKeyToProto(t), nil
	case velestelegrambotapitoken.TelegramBotAPIToken:
		return telegramBotAPITokenToProto(t), nil
	case velessupabase.PAT:
		return supabasePATToProto(t), nil
	case velessupabase.ProjectSecretKey:
		return supabaseProjectSecretKeyToProto(t), nil
	case velessupabase.ServiceRoleJWT:
		return supabaseServiceRoleJWTToProto(t), nil
	case sendgrid.APIKey:
		return sendgridAPIKeyToProto(t), nil
	case velescircleci.PersonalAccessToken:
		return circleCIPersonalAccessTokenToProto(t), nil
	case velescircleci.ProjectToken:
		return circleCIProjectTokenToProto(t), nil
	case salesforceoauth2jwt.Credentials:
		return salesforceOAuth2JWTCredentialsToProto(t), nil
	case salesforceoauth2refresh.Credentials:
		return salesforceOAuth2RefreshCredentialsToProto(t), nil
	case salesforceoauth2access.Token:
		return salesforceOAuth2AccessTokenToProto(t), nil
	case salesforceoauth2client.Credentials:
		return salesforceOAuth2ClientCredentialsToProto(t), nil
	case velessquareapikey.SquarePersonalAccessToken:
		return squarePersonalAccessTokenToProto(t), nil
	case velessquareapikey.SquareOAuthApplicationSecret:
		return squareOAuthApplicationSecretToProto(t), nil
	case velesdiscordbottoken.DiscordBotToken:
		return discordBotTokenToProto(t), nil
	case veleshttp.BasicAuthCredentials:
		return httpBasicAuthToProto(t), nil
	case veleshttp.BearerToken:
		return httpBearerToProto(t), nil
	case veleshttp.CSRFToken:
		return httpCSRFToProto(t), nil
	case veleshttp.Cookie:
		return httpCookieToProto(t), nil
	case qwenpat.QwenPAT:
		return qwenPATToProto(t), nil
	case sap.AccessToken:
		return sapAccessTokenToProto(t), nil
	case sap.SuccessFactorsAccessToken:
		return sapSuccessFactorsAccessTokenToProto(t), nil
	case sap.AribaOAuth2ClientCredentials:
		return sapAribaOAuth2ClientCredentialsToProto(t), nil
	case sap.BTPOAuth2ClientCredentials:
		return sapBTPOAuth2ClientCredentialsToProto(t), nil
	case sap.ConcurAccessToken:
		return sapConcurAccessTokenToProto(t), nil
	case sap.ConcurRefreshToken:
		return sapConcurRefreshTokenToProto(t), nil
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedSecretType, s)
	}
}

func httpBasicAuthToProto(s veleshttp.BasicAuthCredentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_HttpBasicAuth{
			HttpBasicAuth: &spb.SecretData_HTTPBasicAuth{
				Username: s.Username,
				Password: s.Password,
			},
		},
	}
}

func httpBearerToProto(s veleshttp.BearerToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_HttpBearer{
			HttpBearer: &spb.SecretData_HTTPBearer{
				Value: s.Value,
			},
		},
	}
}

func httpCSRFToProto(s veleshttp.CSRFToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_HttpCsrfToken{
			HttpCsrfToken: &spb.SecretData_HTTPCSRFToken{
				Value: s.Value,
			},
		},
	}
}

func httpCookieToProto(s veleshttp.Cookie) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_HttpCookie{
			HttpCookie: &spb.SecretData_HTTPCookie{
				Values: s.Values,
			},
		},
	}
}

func urlCredentialsToProto(s urlcreds.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_UrlCredentials{
			UrlCredentials: &spb.SecretData_URLCredentials{
				Url: s.FullURL,
			},
		},
	}
}
func jdbcURLCredsToProto(s jdbcurlcreds.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_JdbcUrlCredentials{
			JdbcUrlCredentials: &spb.SecretData_JDBCURLCredentials{
				Url:             s.FullURL,
				IsLocalDatabase: s.IsLocalDB,
			},
		},
	}
}

func codeCommitCredentialsToProto(s codecommit.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_CodeCommitCredentials_{
			CodeCommitCredentials: &spb.SecretData_CodeCommitCredentials{
				Url: s.FullURL,
			},
		},
	}
}

func bitbucketCredentialsToProto(s bitbucket.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_BitbucketCredentials{
			BitbucketCredentials: &spb.SecretData_BitBucketCredentials{
				Url: s.FullURL,
			},
		},
	}
}

func composerPackagistCredentialToProto(s composerpackagist.Credential) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_ComposerHttpBasicCredentials{
			ComposerHttpBasicCredentials: &spb.SecretData_ComposerPackagistCredentials{
				Host:     s.Host,
				Username: s.Username,
				Password: s.Password,
			},
		},
	}
}

func squarePersonalAccessTokenToProto(s velessquareapikey.SquarePersonalAccessToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SquarePersonalAccessToken_{
			SquarePersonalAccessToken: &spb.SecretData_SquarePersonalAccessToken{
				Key: s.Key,
			},
		},
	}
}

func squareOAuthApplicationSecretToProto(s velessquareapikey.SquareOAuthApplicationSecret) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SquareOauthApplicationSecret{
			SquareOauthApplicationSecret: &spb.SecretData_SquareOAuthApplicationSecret{
				Id:  s.ID,
				Key: s.Key,
			},
		},
	}
}

func nugetAPIKeyToProto(s velesnugetapikey.NuGetAPIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_NugetApiKey{
			NugetApiKey: &spb.SecretData_NuGetAPIKey{
				Key: s.Key,
			},
		},
	}
}

func nugetProxyCredentialToProto(s velesnugetconfig.ProxyCredential) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_NugetProxyCredential{
			NugetProxyCredential: &spb.SecretData_NuGetProxyCredential{
				ProxyUrl: s.ProxyURL,
				Username: s.Username,
				Password: s.Password,
			},
		},
	}
}

func nugetPackageSourceCredentialToProto(s velesnugetconfig.PackageSourceCredential) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_NugetPackageSourceCredential{
			NugetPackageSourceCredential: &spb.SecretData_NuGetPackageSourceCredential{
				SourceName:        s.SourceName,
				Username:          s.Username,
				ClearTextPassword: s.ClearTextPassword,
				EncryptedPassword: s.EncryptedPassword,
			},
		},
	}
}

func elasticCloudAPIKeyToProto(s elasticcloudapikey.ElasticCloudAPIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_ElasticCloudApiKey{
			ElasticCloudApiKey: &spb.SecretData_ElasticCloudAPIKey{
				Key: s.Key,
			},
		},
	}
}

func codeCatalystCredentialsToProto(s codecatalyst.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_CodeCatalystCredentials_{
			CodeCatalystCredentials: &spb.SecretData_CodeCatalystCredentials{
				Url: s.FullURL,
			},
		},
	}
}

func awsAccessKeyCredentialToProto(s awsaccesskey.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_AwsAccessKeyCredentials_{
			AwsAccessKeyCredentials: &spb.SecretData_AwsAccessKeyCredentials{
				AccessId: s.AccessID,
				Secret:   s.Secret,
			},
		},
	}
}
func bitwardenTokenToProto(s bitwardenoauth2access.Token) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_BitwardenOauth2AccessToken{
			BitwardenOauth2AccessToken: &spb.SecretData_BitwardenOAuth2AccessToken{
				ClientSecret: s.ClientSecret,
				ClientId:     s.ClientID,
			},
		},
	}
}

func jwtTokenToProto(s jwt.Token) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_JwtToken{
			JwtToken: &spb.SecretData_JWTToken{
				Token: s.Value,
			},
		},
	}
}

func reCaptchaKeyToProto(s recaptchakey.Key) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_ReCaptchaKey_{
			ReCaptchaKey: &spb.SecretData_ReCaptchaKey{
				Secret: s.Secret,
			},
		},
	}
}

func dockerHubPATToProto(s dockerhubpat.DockerHubPAT) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_DockerHubPat_{
			DockerHubPat: &spb.SecretData_DockerHubPat{
				Pat:      s.Pat,
				Username: s.Username,
			},
		},
	}
}
func denoUserPATToProto(s denopat.DenoUserPAT) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_DenoPat_{
			DenoPat: &spb.SecretData_DenoPat{
				Pat: s.Pat,
			},
		},
	}
}

func denoOrgPATToProto(s denopat.DenoOrgPAT) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_DenoPat_{
			DenoPat: &spb.SecretData_DenoPat{
				Pat: s.Pat,
			},
		},
	}
}

func cloudflareAPITokenToProto(s cloudflareapitoken.CloudflareAPIToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_CloudflareApiToken{
			CloudflareApiToken: &spb.SecretData_CloudflareAPIToken{
				Token: s.Token,
			},
		},
	}
}

func digitaloceanAPIKeyToProto(s velesdigitalocean.DigitaloceanAPIToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_Digitalocean{
			Digitalocean: &spb.SecretData_DigitalOceanAPIToken{
				Key: s.Key,
			},
		},
	}
}

func pypiAPITokenToProto(s pypiapitoken.PyPIAPIToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_Pypi{
			Pypi: &spb.SecretData_PyPIAPIToken{
				Token: s.Token,
			},
		},
	}
}

func npmJSAccessTokenToProto(s npmjsaccesstoken.NpmJsAccessToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_NpmjsAccessToken{
			NpmjsAccessToken: &spb.SecretData_NpmJsAccessToken{
				Token: s.Token,
			},
		},
	}
}

func clojarsDeployTokenToProto(s clojarsdeploytoken.ClojarsDeployToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_ClojarsDeployToken_{
			ClojarsDeployToken: &spb.SecretData_ClojarsDeployToken{
				Token:    s.Token,
				Username: s.Username,
			},
		},
	}
}

func slackAppLevelTokenToProto(s velesslacktoken.SlackAppLevelToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SlackAppLevelToken_{
			SlackAppLevelToken: &spb.SecretData_SlackAppLevelToken{
				Token: s.Token,
			},
		},
	}
}

func slackAppConfigAccessTokenToProto(s velesslacktoken.SlackAppConfigAccessToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SlackAppConfigAccessToken_{
			SlackAppConfigAccessToken: &spb.SecretData_SlackAppConfigAccessToken{
				Token: s.Token,
			},
		},
	}
}

func slackAppConfigRefreshTokenToProto(s velesslacktoken.SlackAppConfigRefreshToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SlackAppConfigRefreshToken_{
			SlackAppConfigRefreshToken: &spb.SecretData_SlackAppConfigRefreshToken{
				Token: s.Token,
			},
		},
	}
}

func cratesioAPITokenToProto(s cratesioapitoken.CratesIOAPItoken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_CratesIoApiToken{
			CratesIoApiToken: &spb.SecretData_CratesIOAPIToken{
				Token: s.Token,
			},
		},
	}
}

func deepseekAPIKeyToProto(s deepseekapikey.APIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_DeepseekApiKey{
			DeepseekApiKey: &spb.SecretData_DeepSeekAPIKey{
				Key: s.Key,
			},
		},
	}
}

func gcpsakToProto(sak velesgcpsak.GCPSAK) *spb.SecretData {
	sakPB := &spb.SecretData_GCPSAK{
		PrivateKeyId: sak.PrivateKeyID,
		ClientEmail:  sak.ServiceAccount,
		Signature:    sak.Signature,
	}
	if sak.Extra != nil {
		sakPB.Type = sak.Extra.Type
		sakPB.ProjectId = sak.Extra.ProjectID
		sakPB.ClientId = sak.Extra.ClientID
		sakPB.AuthUri = sak.Extra.AuthURI
		sakPB.TokenUri = sak.Extra.TokenURI
		sakPB.AuthProviderX509CertUrl = sak.Extra.AuthProviderX509CertURL
		sakPB.ClientX509CertUrl = sak.Extra.ClientX509CertURL
		sakPB.UniverseDomain = sak.Extra.UniverseDomain
		sakPB.PrivateKey = sak.Extra.PrivateKey
	}
	return &spb.SecretData{
		Secret: &spb.SecretData_Gcpsak{
			Gcpsak: sakPB,
		},
	}
}

func gcsHmacKeyToProto(t gcshmackey.HMACKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GcsHmacKey{
			GcsHmacKey: &spb.SecretData_GCSHmacKey{
				AccessId: t.AccessID,
				Secret:   t.Secret,
			},
		},
	}
}

func mysqlMyloginSectionToProto(e velesmysqlmylogin.Section) *spb.SecretData {
	ePB := &spb.SecretData_MysqlMyloginSection{
		SectionName: e.SectionName,
		User:        e.User,
		Password:    e.Password,
		Host:        e.Host,
		Port:        e.Port,
		Socket:      e.Socket,
	}

	return &spb.SecretData{
		Secret: &spb.SecretData_MysqlMyloginSection_{
			MysqlMyloginSection: ePB,
		},
	}
}

func gcpAPIKeyToProto(key string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GcpApiKey{
			GcpApiKey: &spb.SecretData_GCPAPIKey{
				Key: key,
			},
		},
	}
}

func anthropicWorkspaceAPIKeyToProto(key string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_AnthropicWorkspaceApiKey{
			AnthropicWorkspaceApiKey: &spb.SecretData_AnthropicWorkspaceAPIKey{
				Key: key,
			},
		},
	}
}

func anthropicModelAPIKeyToProto(key string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_AnthropicModelApiKey{
			AnthropicModelApiKey: &spb.SecretData_AnthropicModelAPIKey{
				Key: key,
			},
		},
	}
}

func onePasswordConnectTokenToProto(s velesonepasswordconnecttoken.OnePasswordConnectToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_OnepasswordConnectToken{
			OnepasswordConnectToken: &spb.SecretData_OnePasswordConnectToken{
				DeviceUuid:        s.DeviceUUID,
				Version:           s.Version,
				EncryptedData:     s.EncryptedData,
				EncryptionKeyId:   s.EncryptionKeyID,
				Iv:                s.IV,
				UniqueKeyId:       s.UniqueKeyID,
				VerifierSalt:      s.VerifierSalt,
				VerifierLocalHash: s.VerifierLocalHash,
			},
		},
	}
}

func perplexityAPIKeyToProto(s velesperplexity.PerplexityAPIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_Perplexity{
			Perplexity: &spb.SecretData_PerplexityAPIKey{
				Key: s.Key,
			},
		},
	}
}

func mistralAPIKeyToProto(s velesmistralapikey.MistralAPIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_MistralApiKey{
			MistralApiKey: &spb.SecretData_MistralAPIKey{
				Key: s.Key,
			},
		},
	}
}

func grokXAIAPIKeyToProto(s velesgrokxaiapikey.GrokXAIAPIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GrokXaiApiKey{
			GrokXaiApiKey: &spb.SecretData_GrokXAIAPIKey{
				Key: s.Key,
			},
		},
	}
}

func azureStorageAccountAccessKeyToProto(s velesazurestorageaccountaccesskey.AzureStorageAccountAccessKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_AzureStorageAccountAccessKey_{
			AzureStorageAccountAccessKey: &spb.SecretData_AzureStorageAccountAccessKey{
				Key: s.Key,
			},
		},
	}
}

func grokXAIManagementKeyToProto(s velesgrokxaiapikey.GrokXAIManagementKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GrokXaiManagementApiKey{
			GrokXaiManagementApiKey: &spb.SecretData_GrokXAIManagementAPIKey{
				Key: s.Key,
			},
		},
	}
}

func gitlabOAuthCredentialsToProto(s gitlab.OAuthCredentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GitlabOauth{
			GitlabOauth: &spb.SecretData_GitlabOAuthCredentials{
				ClientId:     s.ClientID,
				ClientSecret: s.ClientSecret,
				Hostname:     s.Hostname,
			},
		},
	}
}

func gitalbPatKeyToProto(s gitlabpat.GitlabPAT) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GitlabPat_{
			GitlabPat: &spb.SecretData_GitlabPat{
				Pat: s.Pat,
			},
		},
	}
}

func gitlabFeedTokenToProto(s gitlab.FeedToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GitlabFeedToken_{
			GitlabFeedToken: &spb.SecretData_GitlabFeedToken{
				Token:    s.Token,
				Hostname: s.Hostname,
			},
		},
	}
}

func postmanAPIKeyToProto(s velespostmanapikey.PostmanAPIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PostmanApiKey{
			PostmanApiKey: &spb.SecretData_PostmanAPIKey{
				Key: s.Key,
			},
		},
	}
}

func postmanCollectionTokenToProto(s velespostmanapikey.PostmanCollectionToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PostmanCollectionAccessToken_{ // wrapper type has trailing underscore
			PostmanCollectionAccessToken: &spb.SecretData_PostmanCollectionAccessToken{
				Key: s.Key,
			},
		},
	}
}

func privatekeyToProto(pk velesprivatekey.PrivateKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PrivateKey_{
			PrivateKey: &spb.SecretData_PrivateKey{
				Block: pk.Block,
				Der:   pk.Der,
			},
		},
	}
}

func pgpassToProto(e velespgpass.Pgpass) *spb.SecretData {
	ePB := &spb.SecretData_Pgpass{
		Hostname: e.Hostname,
		Port:     e.Port,
		Database: e.Database,
		Username: e.Username,
		Password: e.Password,
	}

	return &spb.SecretData{
		Secret: &spb.SecretData_Pgpass_{
			Pgpass: ePB,
		},
	}
}

func githubAppRefreshTokenToProto(token string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GithubAppRefreshToken_{
			GithubAppRefreshToken: &spb.SecretData_GithubAppRefreshToken{
				Token: token,
			},
		},
	}
}

func githubAppServerToServerTokenToProto(token string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GithubAppServerToServerToken_{
			GithubAppServerToServerToken: &spb.SecretData_GithubAppServerToServerToken{
				Token: token,
			},
		},
	}
}

func githubAppUserToServerTokenToProto(token string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GithubAppUserToServerToken_{
			GithubAppUserToServerToken: &spb.SecretData_GithubAppUserToServerToken{
				Token: token,
			},
		},
	}
}

func githubFineGrainedPersonalAccessTokenToProto(token string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GithubFineGrainedPersonalAccessToken_{
			GithubFineGrainedPersonalAccessToken: &spb.SecretData_GithubFineGrainedPersonalAccessToken{
				Token: token,
			},
		},
	}
}

func githubClassicPersonalAccessTokenToProto(token string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GithubClassicPersonalAccessToken_{
			GithubClassicPersonalAccessToken: &spb.SecretData_GithubClassicPersonalAccessToken{
				Token: token,
			},
		},
	}
}

func githubOAuthTokenToProto(token string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GithubOauthToken{
			GithubOauthToken: &spb.SecretData_GithubOAuthToken{
				Token: token,
			},
		},
	}
}

func azureAccessTokenToProto(pk velesazuretoken.AzureAccessToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_AzureAccessToken_{
			AzureAccessToken: &spb.SecretData_AzureAccessToken{
				Token: pk.Token,
			},
		},
	}
}

func azureIdentityTokenToProto(pk velesazuretoken.AzureIdentityToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_AzureIdentityToken_{
			AzureIdentityToken: &spb.SecretData_AzureIdentityToken{
				Token: pk.Token,
			},
		},
	}
}

func tinkKeysetToProto(t tinkkeyset.TinkKeySet) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_TinkKeyset_{
			TinkKeyset: &spb.SecretData_TinkKeyset{
				Content: t.Content,
			},
		},
	}
}

func cursorAPIKeyToProto(key string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_CursorApiKey{
			CursorApiKey: &spb.SecretData_CursorAPIKey{
				Key: key,
			},
		},
	}
}

func openaiAPIKeyToProto(key string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_OpenaiApiKey{
			OpenaiApiKey: &spb.SecretData_OpenAIAPIKey{
				Key: key,
			},
		},
	}
}

func circleCIPersonalAccessTokenToProto(s velescircleci.PersonalAccessToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_CircleciPersonalAccessToken{
			CircleciPersonalAccessToken: &spb.SecretData_CircleCIPersonalAccessToken{
				Token: s.Token,
			},
		},
	}
}

func circleCIProjectTokenToProto(s velescircleci.ProjectToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_CircleciProjectToken{
			CircleciProjectToken: &spb.SecretData_CircleCIProjectToken{
				Token: s.Token,
			},
		},
	}
}

func hashicorpVaultTokenToProto(s veleshashicorpvault.Token) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_HashicorpVaultToken{
			HashicorpVaultToken: &spb.SecretData_HashiCorpVaultToken{
				Token: s.Token,
			},
		},
	}
}

func hashicorpVaultAppRoleCredentialsToProto(s veleshashicorpvault.AppRoleCredentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_HashicorpVaultAppRoleCredentials{
			HashicorpVaultAppRoleCredentials: &spb.SecretData_HashiCorpVaultAppRoleCredentials{
				RoleId:   s.RoleID,
				SecretId: s.SecretID,
			},
		},
	}
}

func huggingfaceAPIKeyToProto(s huggingfaceapikey.HuggingfaceAPIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_Hugginface{
			Hugginface: &spb.SecretData_HuggingfaceAPIKey{
				Key:              s.Key,
				Role:             s.Role,
				FineGrainedScope: s.FineGrainedScope,
			},
		},
	}
}

func stripeSecretKeyToProto(s velesstripeapikeys.StripeSecretKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_StripeSecretKey_{
			StripeSecretKey: &spb.SecretData_StripeSecretKey{
				Key: s.Key,
			},
		},
	}
}

func stripeRestrictedKeyToProto(s velesstripeapikeys.StripeRestrictedKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_StripeRestrictedKey_{
			StripeRestrictedKey: &spb.SecretData_StripeRestrictedKey{
				Key: s.Key,
			},
		},
	}
}

func stripeWebhookSecretToProto(s velesstripeapikeys.StripeWebhookSecret) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_StripeWebhookSecret_{
			StripeWebhookSecret: &spb.SecretData_StripeWebhookSecret{
				Key: s.Key,
			},
		},
	}
}

func gcpOAuth2ClientCredentialsToProto(s gcpoauth2client.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GcpOauth2ClientCredentials{
			GcpOauth2ClientCredentials: &spb.SecretData_GCPOAuth2ClientCredentials{
				Id:     s.ID,
				Secret: s.Secret,
			},
		},
	}
}

func payPalCredentialsToProto(s paypal.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PaypalCredentials{
			PaypalCredentials: &spb.SecretData_PayPalCredentials{
				Id:     s.ID,
				Secret: s.Secret,
			},
		},
	}
}

func gcpOAuth2AccessTokenToProto(s gcpoauth2access.Token) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_GcpOauth2AccessToken{
			GcpOauth2AccessToken: &spb.SecretData_GCPOAuth2AccessToken{
				Token: s.Token,
			},
		},
	}
}

func onepasswordSecretKeyToProto(s velesonepasswordkeys.OnePasswordSecretKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_OnepasswordSecretKey{
			OnepasswordSecretKey: &spb.SecretData_OnePasswordSecretKey{
				Key: s.Key,
			},
		},
	}
}

func onepasswordServiceTokenToProto(s velesonepasswordkeys.OnePasswordServiceToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_OnepasswordServiceToken{
			OnepasswordServiceToken: &spb.SecretData_OnePasswordServiceToken{
				Key: s.Key,
			},
		},
	}
}

func onepasswordRecoveryCodeToProto(s velesonepasswordkeys.OnePasswordRecoveryCode) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_OnepasswordRecoveryCode{
			OnepasswordRecoveryCode: &spb.SecretData_OnePasswordRecoveryCode{
				Key: s.Key,
			},
		},
	}
}

func pyxKeyV1ToProto(s pyxkeyv1.PyxKeyV1) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PyxKeyV1_{
			PyxKeyV1: &spb.SecretData_PyxKeyV1{
				Key: s.Key,
			},
		},
	}
}

func pyxKeyV2ToProto(s pyxkeyv2.PyxKeyV2) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PyxKeyV2_{
			PyxKeyV2: &spb.SecretData_PyxKeyV2{
				Key: s.Key,
			},
		},
	}
}

func paystackSecretKeyToProto(s velespaystacksecretkey.PaystackSecret) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PaystackSecretKey_{
			PaystackSecretKey: &spb.SecretData_PaystackSecretKey{
				Key: s.Key,
			},
		},
	}
}

func discordBotTokenToProto(s velesdiscordbottoken.DiscordBotToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_DiscordBotToken_{
			DiscordBotToken: &spb.SecretData_DiscordBotToken{
				Token: s.Token,
			},
		},
	}
}

func herokuKeyToProto(s velesherokuplatformkey.HerokuSecret) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_HerokuSecretKey_{
			HerokuSecretKey: &spb.SecretData_HerokuSecretKey{
				Key:                     s.Key,
				HerokuSecretKeyMetadata: herokuMetadataToProto(s.Metadata),
			},
		},
	}
}

func herokuMetadataToProto(m *velesherokuplatformkey.Metadata) *spb.SecretData_HerokuSecretKeyMetadata {
	if m == nil {
		return nil
	}

	meta := &spb.SecretData_HerokuSecretKeyMetadata{ExpireTime: nil, NeverExpires: false}
	meta.NeverExpires = m.NeverExpires
	if m.ExpireTime != nil {
		meta.ExpireTime = durationpb.New(*m.ExpireTime)
	}

	return meta
}

func ibmcloudKeyToProto(s velesibmclouduserkey.IBMCloudUserSecret) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_IbmCloudSecretKey{
			IbmCloudSecretKey: &spb.SecretData_IBMCloudUserSecretKey{
				Key:                       s.Key,
				IbmCloudSecretKeyMetadata: ibmcloudMetadataToProto(s.Metadata),
			},
		},
	}
}

func ibmcloudMetadataToProto(m *velesibmclouduserkey.Metadata) *spb.SecretData_IBMCloudUserSecretKeyMetadata {
	if m == nil {
		return nil
	}

	meta := &spb.SecretData_IBMCloudUserSecretKeyMetadata{NeverExpires: false}
	meta.NeverExpires = m.NeverExpires
	if m.ExpireTime != nil {
		meta.ExpireTime = timestamppb.New(*m.ExpireTime)
	}

	return meta
}

func telegramBotAPITokenToProto(s velestelegrambotapitoken.TelegramBotAPIToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_TelegramBotApiToken{
			TelegramBotApiToken: &spb.SecretData_TelegramBotToken{
				Token: s.Token,
			},
		},
	}
}

func sendgridAPIKeyToProto(s sendgrid.APIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SendgridApiKey{
			SendgridApiKey: &spb.SecretData_SendGridAPIKey{
				Key: s.Key,
			},
		},
	}
}
func salesforceOAuth2JWTCredentialsToProto(creds salesforceoauth2jwt.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SalesforceOauth2JwtCredentials{
			SalesforceOauth2JwtCredentials: &spb.SecretData_SalesforceOAuth2JWTCredentials{
				Id:         creds.ID,
				Username:   creds.Username,
				PrivateKey: creds.PrivateKey,
			},
		},
	}
}

func salesforceOAuth2RefreshCredentialsToProto(creds salesforceoauth2refresh.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SalesforceOauth2RefreshCredentials{
			SalesforceOauth2RefreshCredentials: &spb.SecretData_SalesforceOAuth2RefreshCredentials{
				Id:      creds.ID,
				Secret:  creds.Secret,
				Refresh: creds.Refresh,
			},
		},
	}
}

func salesforceOAuth2AccessTokenToProto(s salesforceoauth2access.Token) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SalesforceOauth2AccessToken{
			SalesforceOauth2AccessToken: &spb.SecretData_SalesforceOAuth2AccessToken{
				Token: s.Token,
			},
		},
	}
}

func salesforceOAuth2ClientCredentialsToProto(s salesforceoauth2client.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SalesforceOauth2ClientCredentials{
			SalesforceOauth2ClientCredentials: &spb.SecretData_SalesforceOAuth2ClientCredentials{
				Id:     s.ID,
				Secret: s.Secret,
				Url:    s.URL,
			},
		},
	}
}

func qwenPATToProto(s qwenpat.QwenPAT) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_QwenPat_{
			QwenPat: &spb.SecretData_QwenPat{
				Pat: s.Pat,
			},
		},
	}
}

func sapAccessTokenToProto(s sap.AccessToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SapAccessToken{
			SapAccessToken: &spb.SecretData_SAPAccessToken{
				Token: s.Token,
				Url:   s.URL,
			},
		},
	}
}

func sapSuccessFactorsAccessTokenToProto(s sap.SuccessFactorsAccessToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SapSuccessFactorsAccessToken{
			SapSuccessFactorsAccessToken: &spb.SecretData_SAPSuccessFactorsAccessToken{
				Token: s.Token,
			},
		},
	}
}

func sapAribaOAuth2ClientCredentialsToProto(s sap.AribaOAuth2ClientCredentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SapAribaOauth2ClientCredentials{
			SapAribaOauth2ClientCredentials: &spb.SecretData_SAPAribaOAuth2ClientCredentials{
				Id:     s.ID,
				Secret: s.Secret,
			},
		},
	}
}

func sapBTPOAuth2ClientCredentialsToProto(s sap.BTPOAuth2ClientCredentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SapBtpOauth2ClientCredentials{
			SapBtpOauth2ClientCredentials: &spb.SecretData_SAPBTPOAuth2ClientCredentials{
				Id:       s.ID,
				Secret:   s.Secret,
				TokenUrl: s.TokenURL,
			},
		},
	}
}

func sapConcurAccessTokenToProto(s sap.ConcurAccessToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SapConcurAccessToken{
			SapConcurAccessToken: &spb.SecretData_SAPConcurAccessToken{
				Token: s.Token,
			},
		},
	}
}

func sapConcurRefreshTokenToProto(s sap.ConcurRefreshToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SapConcurRefreshToken{
			SapConcurRefreshToken: &spb.SecretData_SAPConcurRefreshToken{
				Id:     s.ID,
				Secret: s.Secret,
				Token:  s.Token,
			},
		},
	}
}

func validationResultToProto(r inventory.SecretValidationResult) (*spb.SecretStatus, error) {
	status, err := validationStatusToProto(r.Status)
	if err != nil {
		return nil, err
	}

	var lastUpdate *timestamppb.Timestamp
	if !r.At.IsZero() {
		lastUpdate = timestamppb.New(r.At)
	}

	// Prefer nil over empty proto.
	if lastUpdate == nil && status == spb.SecretStatus_UNSPECIFIED {
		return nil, nil
	}

	return &spb.SecretStatus{
		Status:      status,
		LastUpdated: lastUpdate,
	}, nil
}

func validationStatusToProto(s veles.ValidationStatus) (spb.SecretStatus_SecretStatusEnum, error) {
	v, ok := structToProtoValidation[s]
	if !ok {
		return spb.SecretStatus_UNSPECIFIED, fmt.Errorf("%w: %q", ErrUnsupportedValidationType, s)
	}
	return v, nil
}

// --- Proto to Struct

// SecretToStruct converts a proto Secret to its struct representation.
func SecretToStruct(s *spb.Secret) (*inventory.Secret, error) {
	if s == nil {
		return nil, nil
	}

	sec, err := velesSecretToStruct(s.GetSecret())
	if err != nil {
		return nil, err
	}
	res, err := validationResultToStruct(s.GetStatus())
	if err != nil {
		return nil, err
	}

	loc := location.Location{}
	if l := LocationToStruct(s.GetLocation()); l != nil {
		loc = *l
	}

	return &inventory.Secret{
		Secret:     sec,
		Location:   loc,
		Validation: res,
	}, nil
}

func velesSecretToStruct(s *spb.SecretData) (veles.Secret, error) {
	switch s.Secret.(type) {
	case *spb.SecretData_JwtToken:
		return jwt.Token{Value: s.GetJwtToken().GetToken()}, nil
	case *spb.SecretData_PrivateKey_:
		return privatekeyToStruct(s.GetPrivateKey()), nil
	case *spb.SecretData_Pgpass_:
		return pgpassToStruct(s.GetPgpass()), nil
	case *spb.SecretData_Gcpsak:
		return gcpsakToStruct(s.GetGcpsak()), nil
	case *spb.SecretData_MysqlMyloginSection_:
		return mysqlMyloginSectionToStruct(s.GetMysqlMyloginSection()), nil
	case *spb.SecretData_DockerHubPat_:
		return dockerHubPATToStruct(s.GetDockerHubPat()), nil
	case *spb.SecretData_CloudflareApiToken:
		return cloudflareAPITokenToStruct(s.GetCloudflareApiToken()), nil
	case *spb.SecretData_DenoPat_:
		return denoPATToStruct(s.GetDenoPat()), nil
	case *spb.SecretData_GitlabOauth:
		return gitlabOAuthCredentialsToStruct(s.GetGitlabOauth()), nil
	case *spb.SecretData_GitlabPat_:
		return gitlabPATToStruct(s.GetGitlabPat()), nil
	case *spb.SecretData_GitlabFeedToken_:
		return gitlabFeedTokenToStruct(s.GetGitlabFeedToken()), nil
	case *spb.SecretData_Digitalocean:
		return digitalOceanAPITokenToStruct(s.GetDigitalocean()), nil
	case *spb.SecretData_Pypi:
		return pypiAPITokenToStruct(s.GetPypi()), nil
	case *spb.SecretData_CratesIoApiToken:
		return cratesioAPITokenToStruct(s.GetCratesIoApiToken()), nil
	case *spb.SecretData_ClojarsDeployToken_:
		return clojarsDeployTokenToStruct(s.GetClojarsDeployToken()), nil
	case *spb.SecretData_NpmjsAccessToken:
		return npmJSAccessTokenToStruct(s.GetNpmjsAccessToken()), nil
	case *spb.SecretData_DeepseekApiKey:
		return deepseekAPIKeyToStruct(s.GetDeepseekApiKey()), nil
	case *spb.SecretData_SlackAppConfigRefreshToken_:
		return slackAppConfigRefreshTokenToStruct(s.GetSlackAppConfigRefreshToken()), nil
	case *spb.SecretData_SlackAppConfigAccessToken_:
		return slackAppConfigAccessTokenToStruct(s.GetSlackAppConfigAccessToken()), nil
	case *spb.SecretData_SlackAppLevelToken_:
		return slackAppLevelTokenToStruct(s.GetSlackAppLevelToken()), nil
	case *spb.SecretData_AnthropicWorkspaceApiKey:
		return velesanthropicapikey.WorkspaceAPIKey{Key: s.GetAnthropicWorkspaceApiKey().GetKey()}, nil
	case *spb.SecretData_AnthropicModelApiKey:
		return velesanthropicapikey.ModelAPIKey{Key: s.GetAnthropicModelApiKey().GetKey()}, nil
	case *spb.SecretData_Perplexity:
		return perplexityAPIKeyToStruct(s.GetPerplexity()), nil
	case *spb.SecretData_GrokXaiApiKey:
		return velesgrokxaiapikey.GrokXAIAPIKey{Key: s.GetGrokXaiApiKey().GetKey()}, nil
	case *spb.SecretData_AzureStorageAccountAccessKey_:
		return velesazurestorageaccountaccesskeyToStruct(s.GetAzureStorageAccountAccessKey()), nil
	case *spb.SecretData_GrokXaiManagementApiKey:
		return velesgrokxaiapikey.GrokXAIManagementKey{Key: s.GetGrokXaiManagementApiKey().GetKey()}, nil
	case *spb.SecretData_GithubAppRefreshToken_:
		return velesgithub.AppRefreshToken{Token: s.GetGithubAppRefreshToken().GetToken()}, nil
	case *spb.SecretData_GithubAppServerToServerToken_:
		return velesgithub.AppServerToServerToken{Token: s.GetGithubAppServerToServerToken().GetToken()}, nil
	case *spb.SecretData_GithubFineGrainedPersonalAccessToken_:
		return velesgithub.FineGrainedPersonalAccessToken{
			Token: s.GetGithubFineGrainedPersonalAccessToken().GetToken(),
		}, nil
	case *spb.SecretData_GithubClassicPersonalAccessToken_:
		return velesgithub.ClassicPersonalAccessToken{
			Token: s.GetGithubClassicPersonalAccessToken().GetToken(),
		}, nil
	case *spb.SecretData_GithubAppUserToServerToken_:
		return velesgithub.AppUserToServerToken{
			Token: s.GetGithubAppUserToServerToken().GetToken(),
		}, nil
	case *spb.SecretData_GithubOauthToken:
		return velesgithub.OAuthToken{Token: s.GetGithubOauthToken().GetToken()}, nil
	case *spb.SecretData_AzureAccessToken_:
		return velesazuretoken.AzureAccessToken{Token: s.GetAzureAccessToken().GetToken()}, nil
	case *spb.SecretData_AzureIdentityToken_:
		return velesazuretoken.AzureIdentityToken{Token: s.GetAzureIdentityToken().GetToken()}, nil
	case *spb.SecretData_TinkKeyset_:
		return tinkkeyset.TinkKeySet{Content: s.GetTinkKeyset().GetContent()}, nil
	case *spb.SecretData_CursorApiKey:
		return velescursorapikey.APIKey{Key: s.GetCursorApiKey().GetKey()}, nil
	case *spb.SecretData_PackagistApiKey:
		return velespackagist.APIKey{Key: s.GetPackagistApiKey().GetKey()}, nil
	case *spb.SecretData_PackagistApiSecret:
		return velespackagist.APISecret{
			Secret: s.GetPackagistApiSecret().GetSecret(),
			Key:    s.GetPackagistApiSecret().GetKey(),
		}, nil
	case *spb.SecretData_PackagistOrgReadToken_:
		return velespackagist.OrgReadToken{
			Token:   s.GetPackagistOrgReadToken().GetToken(),
			RepoURL: s.GetPackagistOrgReadToken().GetRepoUrl(),
		}, nil
	case *spb.SecretData_PackagistOrgUpdateToken_:
		return velespackagist.OrgUpdateToken{
			Token:   s.GetPackagistOrgUpdateToken().GetToken(),
			RepoURL: s.GetPackagistOrgUpdateToken().GetRepoUrl(),
		}, nil
	case *spb.SecretData_PackagistUserUpdateToken_:
		return velespackagist.UserUpdateToken{
			Token:    s.GetPackagistUserUpdateToken().GetToken(),
			Username: s.GetPackagistUserUpdateToken().GetUsername(),
			RepoURL:  s.GetPackagistUserUpdateToken().GetRepoUrl(),
		}, nil
	case *spb.SecretData_PackagistConductorUpdateToken_:
		return velespackagist.ConductorUpdateToken{
			Token: s.GetPackagistConductorUpdateToken().GetToken(),
		}, nil
	case *spb.SecretData_PostmanApiKey:
		return velespostmanapikey.PostmanAPIKey{
			Key: s.GetPostmanApiKey().GetKey(),
		}, nil
	case *spb.SecretData_PostmanCollectionAccessToken_:
		return velespostmanapikey.PostmanCollectionToken{
			Key: s.GetPostmanCollectionAccessToken().GetKey(),
		}, nil
	case *spb.SecretData_HashicorpVaultToken:
		return hashicorpVaultTokenToStruct(s.GetHashicorpVaultToken()), nil
	case *spb.SecretData_HashicorpVaultAppRoleCredentials:
		return hashicorpVaultAppRoleCredentialsToStruct(s.GetHashicorpVaultAppRoleCredentials()), nil
	case *spb.SecretData_GcpApiKey:
		return velesgcpapikey.GCPAPIKey{Key: s.GetGcpApiKey().GetKey()}, nil
	case *spb.SecretData_Hugginface:
		return huggingfaceAPIKeyToStruct(s.GetHugginface()), nil
	case *spb.SecretData_NugetApiKey:
		return velesnugetapikey.NuGetAPIKey{
			Key: s.GetNugetApiKey().GetKey(),
		}, nil
	case *spb.SecretData_NugetProxyCredential:
		return velesnugetconfig.ProxyCredential{
			ProxyURL: s.GetNugetProxyCredential().GetProxyUrl(),
			Username: s.GetNugetProxyCredential().GetUsername(),
			Password: s.GetNugetProxyCredential().GetPassword(),
		}, nil
	case *spb.SecretData_NugetPackageSourceCredential:
		return velesnugetconfig.PackageSourceCredential{
			SourceName:        s.GetNugetPackageSourceCredential().GetSourceName(),
			Username:          s.GetNugetPackageSourceCredential().GetUsername(),
			ClearTextPassword: s.GetNugetPackageSourceCredential().GetClearTextPassword(),
			EncryptedPassword: s.GetNugetPackageSourceCredential().GetEncryptedPassword(),
		}, nil
	case *spb.SecretData_StripeSecretKey_:
		return velesstripeapikeys.StripeSecretKey{
			Key: s.GetStripeSecretKey().GetKey(),
		}, nil
	case *spb.SecretData_StripeRestrictedKey_:
		return velesstripeapikeys.StripeRestrictedKey{
			Key: s.GetStripeRestrictedKey().GetKey(),
		}, nil
	case *spb.SecretData_StripeWebhookSecret_:
		return velesstripeapikeys.StripeWebhookSecret{
			Key: s.GetStripeWebhookSecret().GetKey(),
		}, nil
	case *spb.SecretData_GcpOauth2ClientCredentials:
		return gcpOAuth2ClientCredentialsToStruct(s.GetGcpOauth2ClientCredentials()), nil
	case *spb.SecretData_PaypalCredentials:
		return payPalCredentialsToStruct(s.GetPaypalCredentials()), nil
	case *spb.SecretData_GcpOauth2AccessToken:
		return gcpOAuth2AccessTokenToStruct(s.GetGcpOauth2AccessToken()), nil
	case *spb.SecretData_OnepasswordSecretKey:
		return velesonepasswordkeys.OnePasswordSecretKey{
			Key: s.GetOnepasswordSecretKey().GetKey(),
		}, nil
	case *spb.SecretData_OnepasswordServiceToken:
		return velesonepasswordkeys.OnePasswordServiceToken{
			Key: s.GetOnepasswordServiceToken().GetKey(),
		}, nil
	case *spb.SecretData_OnepasswordRecoveryCode:
		return velesonepasswordkeys.OnePasswordRecoveryCode{
			Key: s.GetOnepasswordRecoveryCode().GetKey(),
		}, nil
	case *spb.SecretData_OnepasswordConnectToken:
		return onePasswordConnectTokenToStruct(s.GetOnepasswordConnectToken()), nil
	case *spb.SecretData_HashicorpCloudPlatformCredentials:
		return veleshashicorpcloudplatform.ClientCredentials{
			ClientID:     s.GetHashicorpCloudPlatformCredentials().GetClientId(),
			ClientSecret: s.GetHashicorpCloudPlatformCredentials().GetClientSecret(),
		}, nil
	case *spb.SecretData_HashicorpCloudPlatformToken:
		t := s.GetHashicorpCloudPlatformToken()
		return veleshashicorpcloudplatform.AccessToken{
			Token:          t.GetToken(),
			OrganizationID: t.GetOrganizationId(),
			ProjectID:      t.GetProjectId(),
			PrincipalID:    t.GetPrincipalId(),
			PrincipalType:  t.GetPrincipalType(),
			ServiceName:    t.GetServiceName(),
			GroupIDs:       t.GetGroupIds(),
			UserID:         t.GetUserId(),
			UserEmail:      t.GetUserEmail(),
		}, nil
	case *spb.SecretData_GcsHmacKey:
		t := s.GetGcsHmacKey()
		return gcshmackey.HMACKey{AccessID: t.GetAccessId(), Secret: t.GetSecret()}, nil
	case *spb.SecretData_MariaDbCredentials:
		creds := s.GetMariaDbCredentials()
		return mariadb.Credentials{
			Section:  creds.Section,
			Host:     creds.Host,
			Port:     creds.Port,
			User:     creds.User,
			Password: creds.Password,
		}, nil
	case *spb.SecretData_AwsAccessKeyCredentials_:
		creds := s.GetAwsAccessKeyCredentials()
		return &awsaccesskey.Credentials{
			AccessID: creds.AccessId,
			Secret:   creds.Secret,
		}, nil
	case *spb.SecretData_BitwardenOauth2AccessToken:
		creds := s.GetBitwardenOauth2AccessToken()
		return &bitwardenoauth2access.Token{
			ClientID:     creds.ClientId,
			ClientSecret: creds.ClientSecret,
		}, nil
	case *spb.SecretData_VapidKey_:
		t := s.GetVapidKey()
		return vapid.Key{PrivateB64: t.PrivateB64, PublicB64: t.PublicB64}, nil
	case *spb.SecretData_ReCaptchaKey_:
		return recaptchakey.Key{
			Secret: s.GetReCaptchaKey().GetSecret(),
		}, nil
	case *spb.SecretData_PyxKeyV1_:
		return pyxkeyv1.PyxKeyV1{
			Key: s.GetPyxKeyV1().GetKey(),
		}, nil
	case *spb.SecretData_PyxKeyV2_:
		return pyxkeyv2.PyxKeyV2{
			Key: s.GetPyxKeyV2().GetKey(),
		}, nil
	case *spb.SecretData_CodeCatalystCredentials_:
		return codecatalyst.Credentials{
			FullURL: s.GetCodeCatalystCredentials().GetUrl(),
		}, nil
	case *spb.SecretData_CodeCommitCredentials_:
		return codecommit.Credentials{
			FullURL: s.GetCodeCommitCredentials().GetUrl(),
		}, nil
	case *spb.SecretData_BitbucketCredentials:
		return bitbucket.Credentials{
			FullURL: s.GetBitbucketCredentials().GetUrl(),
		}, nil
	case *spb.SecretData_ComposerHttpBasicCredentials:
		creds := s.GetComposerHttpBasicCredentials()
		return composerpackagist.Credential{
			Host:     creds.GetHost(),
			Username: creds.GetUsername(),
			Password: creds.GetPassword(),
		}, nil
	case *spb.SecretData_ElasticCloudApiKey:
		return elasticcloudapikey.ElasticCloudAPIKey{
			Key: s.GetElasticCloudApiKey().GetKey(),
		}, nil
	case *spb.SecretData_UrlCredentials:
		return urlcreds.Credentials{
			FullURL: s.GetUrlCredentials().GetUrl(),
		}, nil
	case *spb.SecretData_JdbcUrlCredentials:
		return jdbcurlcreds.Credentials{
			FullURL:   s.GetJdbcUrlCredentials().GetUrl(),
			IsLocalDB: s.GetJdbcUrlCredentials().GetIsLocalDatabase(),
		}, nil
	case *spb.SecretData_PaystackSecretKey_:
		return velespaystacksecretkey.PaystackSecret{
			Key: s.GetPaystackSecretKey().GetKey(),
		}, nil
	case *spb.SecretData_HerokuSecretKey_:
		return herokuSecretToStruct(s.GetHerokuSecretKey()), nil
	case *spb.SecretData_IbmCloudSecretKey:
		return ibmCloudSecretToStruct(s.GetIbmCloudSecretKey()), nil
	case *spb.SecretData_TelegramBotApiToken:
		return velestelegrambotapitoken.TelegramBotAPIToken{
			Token: s.GetTelegramBotApiToken().GetToken(),
		}, nil
	case *spb.SecretData_DiscordBotToken_:
		return velesdiscordbottoken.DiscordBotToken{
			Token: s.GetDiscordBotToken().GetToken(),
		}, nil
	case *spb.SecretData_SendgridApiKey:
		return sendgrid.APIKey{
			Key: s.GetSendgridApiKey().GetKey(),
		}, nil
	case *spb.SecretData_CircleciPersonalAccessToken:
		return velescircleci.PersonalAccessToken{
			Token: s.GetCircleciPersonalAccessToken().GetToken(),
		}, nil
	case *spb.SecretData_CircleciProjectToken:
		return velescircleci.ProjectToken{
			Token: s.GetCircleciProjectToken().GetToken(),
		}, nil
	case *spb.SecretData_SalesforceOauth2JwtCredentials:
		return salesforceOAuth2JWTCredentialsToStruct(s.GetSalesforceOauth2JwtCredentials()), nil
	case *spb.SecretData_SalesforceOauth2RefreshCredentials:
		return salesforceOAuth2RefreshCredentialsToStruct(s.GetSalesforceOauth2RefreshCredentials()), nil
	case *spb.SecretData_SalesforceOauth2AccessToken:
		return salesforceOAuth2AccessTokenToStruct(s.GetSalesforceOauth2AccessToken()), nil
	case *spb.SecretData_SalesforceOauth2ClientCredentials:
		return salesforceOAuth2ClientCredentialsToStruct(s.GetSalesforceOauth2ClientCredentials()), nil
	case *spb.SecretData_SupabasePat:
		return velessupabase.PAT{
			Token: s.GetSupabasePat().GetToken(),
		}, nil
	case *spb.SecretData_SupabaseProjectSecretKey_:
		return velessupabase.ProjectSecretKey{
			Key:        s.GetSupabaseProjectSecretKey().GetKey(),
			ProjectRef: s.GetSupabaseProjectSecretKey().GetProjectRef(),
		}, nil
	case *spb.SecretData_SupabaseServiceRoleJwt:
		return velessupabase.ServiceRoleJWT{
			Token: s.GetSupabaseServiceRoleJwt().GetToken(),
		}, nil
	case *spb.SecretData_SquarePersonalAccessToken_:
		return velessquareapikey.SquarePersonalAccessToken{
			Key: s.GetSquarePersonalAccessToken().GetKey(),
		}, nil
	case *spb.SecretData_SquareOauthApplicationSecret:
		return velessquareapikey.SquareOAuthApplicationSecret{
			Key: s.GetSquareOauthApplicationSecret().GetKey(),
		}, nil
	case *spb.SecretData_HttpBasicAuth:
		creds := s.GetHttpBasicAuth()
		return veleshttp.BasicAuthCredentials{
			Username: creds.GetUsername(),
			Password: creds.GetPassword(),
		}, nil
	case *spb.SecretData_HttpBearer:
		return veleshttp.BearerToken{
			Value: s.GetHttpBearer().GetValue(),
		}, nil
	case *spb.SecretData_HttpCsrfToken:
		return veleshttp.CSRFToken{
			Value: s.GetHttpCsrfToken().GetValue(),
		}, nil
	case *spb.SecretData_HttpCookie:
		return veleshttp.Cookie{
			Values: s.GetHttpCookie().GetValues(),
		}, nil
	case *spb.SecretData_QwenPat_:
		return qwenPATToStruct(s.GetQwenPat()), nil
	case *spb.SecretData_SapAccessToken:
		return sapAccessTokenToStruct(s.GetSapAccessToken()), nil
	case *spb.SecretData_SapSuccessFactorsAccessToken:
		return sapSuccessFactorsAccessTokenToStruct(s.GetSapSuccessFactorsAccessToken()), nil
	case *spb.SecretData_SapAribaOauth2ClientCredentials:
		return sapAribaOAuth2ClientCredentialsToStruct(s.GetSapAribaOauth2ClientCredentials()), nil
	case *spb.SecretData_SapBtpOauth2ClientCredentials:
		return sapBTPOAuth2ClientCredentialsToStruct(s.GetSapBtpOauth2ClientCredentials()), nil
	case *spb.SecretData_SapConcurAccessToken:
		return sapConcurAccessTokenToStruct(s.GetSapConcurAccessToken()), nil
	case *spb.SecretData_SapConcurRefreshToken:
		return sapConcurRefreshTokenToStruct(s.GetSapConcurRefreshToken()), nil
	default:
		return nil, fmt.Errorf("%w: %T", ErrUnsupportedSecretType, s.GetSecret())
	}
}

func digitalOceanAPITokenToStruct(kPB *spb.SecretData_DigitalOceanAPIToken) velesdigitalocean.DigitaloceanAPIToken {
	return velesdigitalocean.DigitaloceanAPIToken{
		Key: kPB.GetKey(),
	}
}

func pypiAPITokenToStruct(kPB *spb.SecretData_PyPIAPIToken) pypiapitoken.PyPIAPIToken {
	return pypiapitoken.PyPIAPIToken{
		Token: kPB.GetToken(),
	}
}

func cratesioAPITokenToStruct(kPB *spb.SecretData_CratesIOAPIToken) cratesioapitoken.CratesIOAPItoken {
	return cratesioapitoken.CratesIOAPItoken{
		Token: kPB.GetToken(),
	}
}

func npmJSAccessTokenToStruct(kPB *spb.SecretData_NpmJsAccessToken) npmjsaccesstoken.NpmJsAccessToken {
	return npmjsaccesstoken.NpmJsAccessToken{
		Token: kPB.GetToken(),
	}
}

func deepseekAPIKeyToStruct(kPB *spb.SecretData_DeepSeekAPIKey) deepseekapikey.APIKey {
	return deepseekapikey.APIKey{
		Key: kPB.GetKey(),
	}
}

func slackAppLevelTokenToStruct(kPB *spb.SecretData_SlackAppLevelToken) velesslacktoken.SlackAppLevelToken {
	return velesslacktoken.SlackAppLevelToken{
		Token: kPB.GetToken(),
	}
}

func slackAppConfigAccessTokenToStruct(kPB *spb.SecretData_SlackAppConfigAccessToken) velesslacktoken.SlackAppConfigAccessToken {
	return velesslacktoken.SlackAppConfigAccessToken{
		Token: kPB.GetToken(),
	}
}

func slackAppConfigRefreshTokenToStruct(kPB *spb.SecretData_SlackAppConfigRefreshToken) velesslacktoken.SlackAppConfigRefreshToken {
	return velesslacktoken.SlackAppConfigRefreshToken{
		Token: kPB.GetToken(),
	}
}

func dockerHubPATToStruct(kPB *spb.SecretData_DockerHubPat) dockerhubpat.DockerHubPAT {
	return dockerhubpat.DockerHubPAT{
		Pat:      kPB.GetPat(),
		Username: kPB.GetUsername(),
	}
}

func cloudflareAPITokenToStruct(kPB *spb.SecretData_CloudflareAPIToken) cloudflareapitoken.CloudflareAPIToken {
	return cloudflareapitoken.CloudflareAPIToken{
		Token: kPB.GetToken(),
	}
}

func denoPATToStruct(kPB *spb.SecretData_DenoPat) veles.Secret {
	pat := kPB.GetPat()
	if len(pat) >= 4 && pat[:4] == "ddp_" {
		return denopat.DenoUserPAT{Pat: pat}
	}
	return denopat.DenoOrgPAT{Pat: pat}
}

func gitlabOAuthCredentialsToStruct(kPB *spb.SecretData_GitlabOAuthCredentials) gitlab.OAuthCredentials {
	return gitlab.OAuthCredentials{
		ClientID:     kPB.GetClientId(),
		ClientSecret: kPB.GetClientSecret(),
		Hostname:     kPB.GetHostname(),
	}
}

func gitlabPATToStruct(kPB *spb.SecretData_GitlabPat) gitlabpat.GitlabPAT {
	return gitlabpat.GitlabPAT{
		Pat: kPB.GetPat(),
	}
}

func gitlabFeedTokenToStruct(kPB *spb.SecretData_GitlabFeedToken) gitlab.FeedToken {
	return gitlab.FeedToken{
		Token:    kPB.GetToken(),
		Hostname: kPB.GetHostname(),
	}
}

func onePasswordConnectTokenToStruct(kPB *spb.SecretData_OnePasswordConnectToken) velesonepasswordconnecttoken.OnePasswordConnectToken {
	if kPB == nil {
		return velesonepasswordconnecttoken.OnePasswordConnectToken{}
	}
	return velesonepasswordconnecttoken.OnePasswordConnectToken{
		DeviceUUID:        kPB.GetDeviceUuid(),
		Version:           kPB.GetVersion(),
		EncryptedData:     kPB.GetEncryptedData(),
		EncryptionKeyID:   kPB.GetEncryptionKeyId(),
		IV:                kPB.GetIv(),
		UniqueKeyID:       kPB.GetUniqueKeyId(),
		VerifierSalt:      kPB.GetVerifierSalt(),
		VerifierLocalHash: kPB.GetVerifierLocalHash(),
	}
}

func huggingfaceAPIKeyToStruct(kPB *spb.SecretData_HuggingfaceAPIKey) huggingfaceapikey.HuggingfaceAPIKey {
	return huggingfaceapikey.HuggingfaceAPIKey{
		Key:              kPB.GetKey(),
		Role:             kPB.GetRole(),
		FineGrainedScope: kPB.GetFineGrainedScope(),
	}
}

func gcpOAuth2ClientCredentialsToStruct(kPB *spb.SecretData_GCPOAuth2ClientCredentials) gcpoauth2client.Credentials {
	return gcpoauth2client.Credentials{
		ID:     kPB.GetId(),
		Secret: kPB.GetSecret(),
	}
}

func payPalCredentialsToStruct(kPB *spb.SecretData_PayPalCredentials) paypal.Credentials {
	return paypal.Credentials{
		ID:     kPB.GetId(),
		Secret: kPB.GetSecret(),
	}
}

func gcpOAuth2AccessTokenToStruct(kPB *spb.SecretData_GCPOAuth2AccessToken) gcpoauth2access.Token {
	return gcpoauth2access.Token{
		Token: kPB.GetToken(),
	}
}

func gcpsakToStruct(sakPB *spb.SecretData_GCPSAK) velesgcpsak.GCPSAK {
	sak := velesgcpsak.GCPSAK{
		PrivateKeyID:   sakPB.GetPrivateKeyId(),
		ServiceAccount: sakPB.GetClientEmail(),
		Signature:      sakPB.GetSignature(),
	}
	if sakPB.GetType() != "" {
		sak.Extra = &velesgcpsak.ExtraFields{
			Type:                    sakPB.GetType(),
			ProjectID:               sakPB.GetProjectId(),
			ClientID:                sakPB.GetClientId(),
			AuthURI:                 sakPB.GetAuthUri(),
			TokenURI:                sakPB.GetTokenUri(),
			AuthProviderX509CertURL: sakPB.GetAuthProviderX509CertUrl(),
			ClientX509CertURL:       sakPB.GetClientX509CertUrl(),
			UniverseDomain:          sakPB.GetUniverseDomain(),
			PrivateKey:              sakPB.GetPrivateKey(),
		}
	}
	return sak
}

func mysqlMyloginSectionToStruct(ePB *spb.SecretData_MysqlMyloginSection) velesmysqlmylogin.Section {
	mysqlmylogin := velesmysqlmylogin.Section{
		SectionName: ePB.GetSectionName(),
		User:        ePB.GetUser(),
		Password:    ePB.GetPassword(),
		Host:        ePB.GetHost(),
		Port:        ePB.GetPort(),
		Socket:      ePB.GetSocket(),
	}
	return mysqlmylogin
}

func pgpassToStruct(ePB *spb.SecretData_Pgpass) velespgpass.Pgpass {
	pgpass := velespgpass.Pgpass{
		Hostname: ePB.GetHostname(),
		Port:     ePB.GetPort(),
		Database: ePB.GetDatabase(),
		Username: ePB.GetUsername(),
		Password: ePB.GetPassword(),
	}
	return pgpass
}

func perplexityAPIKeyToStruct(kPB *spb.SecretData_PerplexityAPIKey) velesperplexity.PerplexityAPIKey {
	return velesperplexity.PerplexityAPIKey{
		Key: kPB.GetKey(),
	}
}

func velesazurestorageaccountaccesskeyToStruct(kPB *spb.SecretData_AzureStorageAccountAccessKey) velesazurestorageaccountaccesskey.AzureStorageAccountAccessKey {
	return velesazurestorageaccountaccesskey.AzureStorageAccountAccessKey{
		Key: kPB.GetKey(),
	}
}

func privatekeyToStruct(pkPB *spb.SecretData_PrivateKey) velesprivatekey.PrivateKey {
	return velesprivatekey.PrivateKey{
		Block: pkPB.GetBlock(),
		Der:   pkPB.GetDer(),
	}
}

func validationResultToStruct(r *spb.SecretStatus) (inventory.SecretValidationResult, error) {
	status, err := validationStatusToStruct(r.GetStatus())
	if err != nil {
		return inventory.SecretValidationResult{}, err
	}
	var at time.Time
	if r.GetLastUpdated() != nil {
		at = r.GetLastUpdated().AsTime()
	}
	return inventory.SecretValidationResult{
		Status: status,
		At:     at,
	}, nil
}

func validationStatusToStruct(s spb.SecretStatus_SecretStatusEnum) (veles.ValidationStatus, error) {
	v, ok := protoToStructValidation[s]
	if !ok {
		return veles.ValidationUnspecified, fmt.Errorf("%w: %q", ErrUnsupportedValidationType, s)
	}
	return v, nil
}

func hashicorpVaultTokenToStruct(tokenPB *spb.SecretData_HashiCorpVaultToken) veleshashicorpvault.Token {
	return veleshashicorpvault.Token{
		Token: tokenPB.GetToken(),
	}
}

func hashicorpVaultAppRoleCredentialsToStruct(credsPB *spb.SecretData_HashiCorpVaultAppRoleCredentials) veleshashicorpvault.AppRoleCredentials {
	return veleshashicorpvault.AppRoleCredentials{
		RoleID:   credsPB.GetRoleId(),
		SecretID: credsPB.GetSecretId(),
	}
}

func salesforceOAuth2JWTCredentialsToStruct(credsPB *spb.SecretData_SalesforceOAuth2JWTCredentials) salesforceoauth2jwt.Credentials {
	return salesforceoauth2jwt.Credentials{
		ID:         credsPB.GetId(),
		Username:   credsPB.GetUsername(),
		PrivateKey: credsPB.GetPrivateKey(),
	}
}

func salesforceOAuth2RefreshCredentialsToStruct(credsPB *spb.SecretData_SalesforceOAuth2RefreshCredentials) salesforceoauth2refresh.Credentials {
	return salesforceoauth2refresh.Credentials{
		ID:      credsPB.GetId(),
		Secret:  credsPB.GetSecret(),
		Refresh: credsPB.GetRefresh(),
	}
}

func salesforceOAuth2AccessTokenToStruct(tPB *spb.SecretData_SalesforceOAuth2AccessToken) salesforceoauth2access.Token {
	return salesforceoauth2access.Token{
		Token: tPB.GetToken(),
	}
}

func supabasePATToProto(s velessupabase.PAT) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SupabasePat{
			SupabasePat: &spb.SecretData_SupabasePAT{
				Token: s.Token,
			},
		},
	}
}

func supabaseProjectSecretKeyToProto(s velessupabase.ProjectSecretKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SupabaseProjectSecretKey_{
			SupabaseProjectSecretKey: &spb.SecretData_SupabaseProjectSecretKey{
				Key:        s.Key,
				ProjectRef: s.ProjectRef,
			},
		},
	}
}

func supabaseServiceRoleJWTToProto(s velessupabase.ServiceRoleJWT) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_SupabaseServiceRoleJwt{
			SupabaseServiceRoleJwt: &spb.SecretData_SupabaseServiceRoleJWT{
				Token: s.Token,
			},
		},
	}
}

func salesforceOAuth2ClientCredentialsToStruct(credsPB *spb.SecretData_SalesforceOAuth2ClientCredentials) salesforceoauth2client.Credentials {
	return salesforceoauth2client.Credentials{
		ID:     credsPB.GetId(),
		Secret: credsPB.GetSecret(),
		URL:    credsPB.GetUrl(),
	}
}

func sapAccessTokenToStruct(credsPB *spb.SecretData_SAPAccessToken) sap.AccessToken {
	return sap.AccessToken{
		Token: credsPB.GetToken(),
		URL:   credsPB.GetUrl(),
	}
}

func sapSuccessFactorsAccessTokenToStruct(credsPB *spb.SecretData_SAPSuccessFactorsAccessToken) sap.SuccessFactorsAccessToken {
	return sap.SuccessFactorsAccessToken{
		Token: credsPB.GetToken(),
	}
}

func sapAribaOAuth2ClientCredentialsToStruct(credsPB *spb.SecretData_SAPAribaOAuth2ClientCredentials) sap.AribaOAuth2ClientCredentials {
	return sap.AribaOAuth2ClientCredentials{
		ID:     credsPB.GetId(),
		Secret: credsPB.GetSecret(),
	}
}

func sapBTPOAuth2ClientCredentialsToStruct(credsPB *spb.SecretData_SAPBTPOAuth2ClientCredentials) sap.BTPOAuth2ClientCredentials {
	return sap.BTPOAuth2ClientCredentials{
		ID:       credsPB.GetId(),
		Secret:   credsPB.GetSecret(),
		TokenURL: credsPB.GetTokenUrl(),
	}
}

func sapConcurAccessTokenToStruct(credsPB *spb.SecretData_SAPConcurAccessToken) sap.ConcurAccessToken {
	return sap.ConcurAccessToken{
		Token: credsPB.GetToken(),
	}
}

func sapConcurRefreshTokenToStruct(credsPB *spb.SecretData_SAPConcurRefreshToken) sap.ConcurRefreshToken {
	return sap.ConcurRefreshToken{
		ID:     credsPB.GetId(),
		Secret: credsPB.GetSecret(),
		Token:  credsPB.GetToken(),
	}
}

func herokuSecretToStruct(k *spb.SecretData_HerokuSecretKey) velesherokuplatformkey.HerokuSecret {
	metadata := k.GetHerokuSecretKeyMetadata()
	if metadata == nil {
		return velesherokuplatformkey.HerokuSecret{
			Key: k.GetKey(),
		}
	}

	var dur *time.Duration
	if metadata.GetExpireTime() != nil {
		tmp := metadata.GetExpireTime().AsDuration()
		dur = &tmp
	}

	return velesherokuplatformkey.HerokuSecret{
		Key:      k.GetKey(),
		Metadata: &velesherokuplatformkey.Metadata{ExpireTime: dur, NeverExpires: metadata.GetNeverExpires()},
	}
}

func ibmCloudSecretToStruct(k *spb.SecretData_IBMCloudUserSecretKey) velesibmclouduserkey.IBMCloudUserSecret {
	metadata := k.GetIbmCloudSecretKeyMetadata()
	if metadata == nil {
		return velesibmclouduserkey.IBMCloudUserSecret{
			Key: k.GetKey(),
		}
	}

	var expireTime *time.Time
	if metadata.GetExpireTime() != nil {
		t := metadata.GetExpireTime().AsTime()
		expireTime = &t
	}
	return velesibmclouduserkey.IBMCloudUserSecret{
		Key:      k.GetKey(),
		Metadata: &velesibmclouduserkey.Metadata{ExpireTime: expireTime, NeverExpires: metadata.GetNeverExpires()},
	}
}

func packagistAPIKeyToProto(s velespackagist.APIKey) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PackagistApiKey{
			PackagistApiKey: &spb.SecretData_PackagistAPIKey{
				Key: s.Key,
			},
		},
	}
}

func packagistAPISecretToProto(s velespackagist.APISecret) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PackagistApiSecret{
			PackagistApiSecret: &spb.SecretData_PackagistAPISecret{
				Secret: s.Secret,
				Key:    s.Key,
			},
		},
	}
}

func packagistOrgReadTokenToProto(s velespackagist.OrgReadToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PackagistOrgReadToken_{
			PackagistOrgReadToken: &spb.SecretData_PackagistOrgReadToken{
				Token:   s.Token,
				RepoUrl: s.RepoURL,
			},
		},
	}
}

func packagistOrgUpdateTokenToProto(s velespackagist.OrgUpdateToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PackagistOrgUpdateToken_{
			PackagistOrgUpdateToken: &spb.SecretData_PackagistOrgUpdateToken{
				Token:   s.Token,
				RepoUrl: s.RepoURL,
			},
		},
	}
}

func packagistUserUpdateTokenToProto(s velespackagist.UserUpdateToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PackagistUserUpdateToken_{
			PackagistUserUpdateToken: &spb.SecretData_PackagistUserUpdateToken{
				Token:    s.Token,
				Username: s.Username,
				RepoUrl:  s.RepoURL,
			},
		},
	}
}

func packagistConductorUpdateTokenToProto(s velespackagist.ConductorUpdateToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_PackagistConductorUpdateToken_{
			PackagistConductorUpdateToken: &spb.SecretData_PackagistConductorUpdateToken{
				Token: s.Token,
			},
		},
	}
}

func clojarsDeployTokenToStruct(kPB *spb.SecretData_ClojarsDeployToken) clojarsdeploytoken.ClojarsDeployToken {
	return clojarsdeploytoken.ClojarsDeployToken{
		Token:    kPB.GetToken(),
		Username: kPB.GetUsername(),
	}
}

func openrouterAPIKeyToProto(key string) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_OpenrouterApiKey{
			OpenrouterApiKey: &spb.SecretData_OpenRouterAPIKey{
				Key: key,
			},
		},
	}
}

func hashicorpCloudPlatformCredentialsToProto(creds veleshashicorpcloudplatform.ClientCredentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_HashicorpCloudPlatformCredentials{
			HashicorpCloudPlatformCredentials: &spb.SecretData_HashiCorpCloudPlatformCredentials{
				ClientId:     creds.ClientID,
				ClientSecret: creds.ClientSecret,
			},
		},
	}
}

func hashicorpCloudPlatformTokenToProto(token veleshashicorpcloudplatform.AccessToken) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_HashicorpCloudPlatformToken{
			HashicorpCloudPlatformToken: &spb.SecretData_HashiCorpCloudPlatformToken{
				Token:          token.Token,
				OrganizationId: token.OrganizationID,
				ProjectId:      token.ProjectID,
				PrincipalId:    token.PrincipalID,
				PrincipalType:  token.PrincipalType,
				ServiceName:    token.ServiceName,
				GroupIds:       token.GroupIDs,
				UserId:         token.UserID,
				UserEmail:      token.UserEmail,
			},
		},
	}
}

func mariadbCredentialsToProto(t mariadb.Credentials) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_MariaDbCredentials{
			MariaDbCredentials: &spb.SecretData_MariaDBCredentials{
				Host:     t.Host,
				Port:     t.Port,
				User:     t.User,
				Password: t.Password,
				Section:  t.Section,
			},
		},
	}
}

func vapidKeyToProto(t vapid.Key) *spb.SecretData {
	return &spb.SecretData{
		Secret: &spb.SecretData_VapidKey_{
			VapidKey: &spb.SecretData_VapidKey{
				PrivateB64: t.PrivateB64,
				PublicB64:  t.PublicB64,
			},
		},
	}
}

func qwenPATToStruct(kPB *spb.SecretData_QwenPat) qwenpat.QwenPAT {
	return qwenpat.QwenPAT{
		Pat: kPB.GetPat(),
	}
}
