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

// Package enricherlist provides methods to initialize enrichers from attributes like names or capabilities.
package enricherlist

import (
	"fmt"
	"maps"
	"slices"

	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/enricher/baseimage"
	"github.com/google/osv-scalibr/enricher/ffa/baseimageattr"
	"github.com/google/osv-scalibr/enricher/hcpidentity"
	"github.com/google/osv-scalibr/enricher/herokuexpiration"
	"github.com/google/osv-scalibr/enricher/huggingfacemeta"
	"github.com/google/osv-scalibr/enricher/ibmcloudexpiration"
	"github.com/google/osv-scalibr/enricher/license"
	"github.com/google/osv-scalibr/enricher/os/ubuntu/binarytosource"
	"github.com/google/osv-scalibr/enricher/packagedeprecation"
	govcsource "github.com/google/osv-scalibr/enricher/reachability/go/source"
	"github.com/google/osv-scalibr/enricher/reachability/java"
	"github.com/google/osv-scalibr/enricher/reachability/javascript"
	"github.com/google/osv-scalibr/enricher/reachability/rust"
	"github.com/google/osv-scalibr/enricher/secrets/convert"
	"github.com/google/osv-scalibr/enricher/secrets/hashicorp"
	"github.com/google/osv-scalibr/enricher/transitivedependency/pomxml"
	"github.com/google/osv-scalibr/enricher/transitivedependency/requirements"
	"github.com/google/osv-scalibr/enricher/vex/filter"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvdev"
	"github.com/google/osv-scalibr/enricher/vulnmatch/osvlocal"
	"github.com/google/osv-scalibr/veles"
	"github.com/google/osv-scalibr/veles/secrets/anthropicapikey"
	"github.com/google/osv-scalibr/veles/secrets/awsaccesskey"
	"github.com/google/osv-scalibr/veles/secrets/bitwardenoauth2access"
	"github.com/google/osv-scalibr/veles/secrets/circleci"
	"github.com/google/osv-scalibr/veles/secrets/clojarsdeploytoken"
	"github.com/google/osv-scalibr/veles/secrets/cloudflareapitoken"
	"github.com/google/osv-scalibr/veles/secrets/cratesioapitoken"
	"github.com/google/osv-scalibr/veles/secrets/cursorapikey"
	"github.com/google/osv-scalibr/veles/secrets/deepseekapikey"
	"github.com/google/osv-scalibr/veles/secrets/denopat"
	"github.com/google/osv-scalibr/veles/secrets/digitaloceanapikey"
	"github.com/google/osv-scalibr/veles/secrets/discordbottoken"
	"github.com/google/osv-scalibr/veles/secrets/dockerhubpat"
	"github.com/google/osv-scalibr/veles/secrets/elasticcloudapikey"
	"github.com/google/osv-scalibr/veles/secrets/gcpoauth2access"
	"github.com/google/osv-scalibr/veles/secrets/gcpsak"
	"github.com/google/osv-scalibr/veles/secrets/gcshmackey"
	"github.com/google/osv-scalibr/veles/secrets/gitbasicauth/bitbucket"
	"github.com/google/osv-scalibr/veles/secrets/gitbasicauth/codecatalyst"
	"github.com/google/osv-scalibr/veles/secrets/gitbasicauth/codecommit"
	"github.com/google/osv-scalibr/veles/secrets/github"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
	"github.com/google/osv-scalibr/veles/secrets/gitlabpat"
	"github.com/google/osv-scalibr/veles/secrets/grokxaiapikey"
	"github.com/google/osv-scalibr/veles/secrets/hcp"
	"github.com/google/osv-scalibr/veles/secrets/herokuplatformkey"
	"github.com/google/osv-scalibr/veles/secrets/huggingfaceapikey"
	"github.com/google/osv-scalibr/veles/secrets/ibmclouduserkey"
	"github.com/google/osv-scalibr/veles/secrets/jdbcurlcreds"
	"github.com/google/osv-scalibr/veles/secrets/mistralapikey"
	"github.com/google/osv-scalibr/veles/secrets/npmjsaccesstoken"
	"github.com/google/osv-scalibr/veles/secrets/nugetapikey"
	"github.com/google/osv-scalibr/veles/secrets/openai"
	"github.com/google/osv-scalibr/veles/secrets/openrouter"
	"github.com/google/osv-scalibr/veles/secrets/packagist"
	"github.com/google/osv-scalibr/veles/secrets/paypal"
	"github.com/google/osv-scalibr/veles/secrets/paystacksecretkey"
	"github.com/google/osv-scalibr/veles/secrets/perplexityapikey"
	"github.com/google/osv-scalibr/veles/secrets/postmanapikey"
	"github.com/google/osv-scalibr/veles/secrets/pypiapitoken"
	"github.com/google/osv-scalibr/veles/secrets/qwenpat"
	"github.com/google/osv-scalibr/veles/secrets/salesforceoauth2access"
	"github.com/google/osv-scalibr/veles/secrets/salesforceoauth2client"
	"github.com/google/osv-scalibr/veles/secrets/salesforceoauth2jwt"
	"github.com/google/osv-scalibr/veles/secrets/salesforceoauth2refresh"
	"github.com/google/osv-scalibr/veles/secrets/sap"
	"github.com/google/osv-scalibr/veles/secrets/sendgrid"
	"github.com/google/osv-scalibr/veles/secrets/slacktoken"
	"github.com/google/osv-scalibr/veles/secrets/squareapikey"
	"github.com/google/osv-scalibr/veles/secrets/stripeapikeys"
	"github.com/google/osv-scalibr/veles/secrets/supabase"
	"github.com/google/osv-scalibr/veles/secrets/telegrambotapitoken"
	"github.com/google/osv-scalibr/veles/secrets/urlcreds"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
	"github.com/google/osv-scalibr/plugin/config"
)

// InitFn is the enricher initializer function.
type InitFn func(cfg *config.PluginConfig) (enricher.Enricher, error)

func protoCfg(f func(cfg *cpb.PluginConfig) (enricher.Enricher, error)) InitFn {
	return func(cfg *config.PluginConfig) (enricher.Enricher, error) {
		if cfg == nil || cfg.ProtoConfig == nil {
			return f(&cpb.PluginConfig{})
		}
		return f(cfg.ProtoConfig)
	}
}

// InitMap is a map of names to enricher initializer functions.
type InitMap map[string][]InitFn

var (

	// LayerDetails enrichers.
	LayerDetails = InitMap{
		baseimage.Name: {baseimage.New},
	}

	// License enrichers.
	License = InitMap{
		license.Name: {license.New},
	}

	// OSPackageMetadata enrichers fill in missing OS package metadata.
	OSPackageMetadata = InitMap{
		binarytosource.Name: {binarytosource.New},
	}

	// VulnMatching enrichers.
	// Includes the OSPackageMetadata enrichers since they fill in the package
	// fields (e.g. source package names) used for matching.
	VulnMatching = concat(OSPackageMetadata, InitMap{
		osvdev.Name:   {osvdev.New},
		osvlocal.Name: {osvlocal.New},
	})

	// VEX related enrichers.
	VEX = InitMap{
		filter.Name: {protoCfg(filter.New)},
	}

	// SecretsValidate lists secret validators.
	SecretsValidate = initMapFromVelesPlugins([]velesPlugin{
		fromVeles(anthropicapikey.NewWorkspaceValidator(), "secrets/anthropicapikeyworkspacevalidate", 0),
		fromVeles(anthropicapikey.NewModelValidator(), "secrets/anthropicapikeymodelvalidate", 0),
		fromVeles(bitwardenoauth2access.NewValidator(), "secrets/bitwardenoauth2accessvalidate", 0),
		fromVeles(deepseekapikey.NewAPIValidator(), "secrets/deepseekapikeyvalidate", 0),
		fromVeles(digitaloceanapikey.NewValidator(), "secrets/digitaloceanapikeyvalidate", 0),
		fromVeles(elasticcloudapikey.NewValidator(), "secrets/elasticcloudapikeyvalidate", 0),
		fromVeles(pypiapitoken.NewValidator(), "secrets/pypiapitokenvalidate", 0),
		fromVeles(sendgrid.NewValidator(), "secrets/sendgridvalidate", 0),
		fromVeles(cratesioapitoken.NewValidator(), "secrets/cratesioapitokenvalidate", 0),
		fromVeles(npmjsaccesstoken.NewValidator(), "secrets/npmjsaccesstokenvalidate", 0),
		fromVeles(slacktoken.NewAppLevelTokenValidator(), "secrets/slackappleveltokenvalidate", 0),
		fromVeles(slacktoken.NewAppConfigRefreshTokenValidator(), "secrets/slackconfigrefreshtokenvalidate", 0),
		fromVeles(slacktoken.NewAppConfigAccessTokenValidator(), "secrets/slackconfigaccesstokenvalidate", 0),
		fromVeles(dockerhubpat.NewValidator(), "secrets/dockerhubpatvalidate", 0),
		fromVeles(clojarsdeploytoken.NewValidator(), "secrets/clojarsdeploytokenvalidate", 0),
		fromVeles(cloudflareapitoken.NewValidator(), "secrets/cloudflareapitokenvalidate", 0),
		fromVeles(denopat.NewUserTokenValidator(), "secrets/denopatuservalidate", 0),
		fromVeles(denopat.NewOrgTokenValidator(), "secrets/denopatorgvalidate", 0),
		fromVeles(gcpsak.NewValidator(), "secrets/gcpsakvalidate", 0),
		fromVeles(gitlab.NewFeedTokenValidator(), "secrets/gitlab/feedtokenvalidate", 0),
		fromVeles(gitlab.NewOAuthCredentialsValidator(), "secrets/gitlaboauthvalidate", 0),
		fromVeles(gitlabpat.NewValidator(), "secrets/gitlabpatvalidate", 0),
		fromVeles(grokxaiapikey.NewAPIValidator(), "secrets/grokxaiapikeyvalidate", 0),
		fromVeles(grokxaiapikey.NewManagementAPIValidator(), "secrets/grokxaimanagementkeyvalidate", 0),
		fromVelesWithCfg(hashicorp.NewTokenValidatorEnricher, "secrets/hashicorpvaulttokenvalidate"),
		fromVelesWithCfg(hashicorp.NewAppRoleValidatorEnricher, "secrets/hashicorpvaultapprolevalidate"),
		fromVeles(hcp.NewClientCredentialsValidator(), "secrets/hcpclientcredentialsvalidate", 0),
		fromVeles(hcp.NewAccessTokenValidator(), "secrets/hcpaccesstokenvalidate", 0),
		fromVeles(huggingfaceapikey.NewValidator(), "secrets/huggingfaceapikeyvalidate", 0),
		fromVeles(mistralapikey.NewValidator(), "secrets/mistralapikeyvalidate", 0),
		fromVeles(nugetapikey.NewValidator(), "secrets/nugetapikeyvalidate", 0),
		fromVeles(openai.NewProjectValidator(), "secrets/openaivalidate", 0),
		fromVeles(openrouter.NewValidator(), "secrets/openroutervalidate", 0),
		fromVeles(packagist.NewAPIKeyValidator(), "secrets/packagistapikeyvalidate", 0),
		fromVeles(packagist.NewAPISecretValidator(), "secrets/packagistsecretvalidate", 0),
		fromVeles(packagist.NewOrgReadTokenValidator(), "secrets/packagistorgreadtokenvalidate", 0),
		fromVeles(packagist.NewOrgUpdateTokenValidator(), "secrets/packagistorgupdatetokenvalidate", 0),
		fromVeles(packagist.NewUserUpdateTokenValidator(), "secrets/packagistuserupdatetokenvalidate", 0),
		fromVeles(circleci.NewPersonalAccessTokenValidator(), "secrets/circlecipatvalidate", 0),
		fromVeles(circleci.NewProjectTokenValidator(), "secrets/circleciprojectvalidate", 0),
		fromVeles(perplexityapikey.NewValidator(), "secrets/perplexityapikeyvalidate", 0),
		fromVeles(postmanapikey.NewAPIValidator(), "secrets/postmanapikeyvalidate", 0),
		fromVeles(postmanapikey.NewCollectionValidator(), "secrets/postmancollectiontokenvalidate", 0),
		fromVeles(github.NewAppS2STokenValidator(), "secrets/githubapps2stokenvalidate", 0),
		fromVeles(github.NewAppU2STokenValidator(), "secrets/githubappu2stokenvalidate", 0),
		fromVeles(github.NewOAuthTokenValidator(), "secrets/githuboauthtokenvalidate", 0),
		fromVeles(github.NewClassicPATValidator(), "secrets/githubclassicpatvalidate", 0),
		fromVeles(github.NewFineGrainedPATValidator(), "secrets/githubfinegrainedpatvalidate", 0),
		fromVeles(stripeapikeys.NewSecretKeyValidator(), "secrets/stripesecretkeyvalidate", 0),
		fromVeles(stripeapikeys.NewRestrictedKeyValidator(), "secrets/striperestrictedkeyvalidate", 0),
		fromVeles(supabase.NewPATValidator(), "secrets/supabasepatvalidate", 0),
		fromVeles(supabase.NewProjectSecretKeyValidator(), "secrets/supabaseprojectsecretkeyvalidate", 0),
		fromVeles(supabase.NewServiceRoleJWTValidator(), "secrets/supabaseservicerolejwtvalidate", 0),
		fromVeles(squareapikey.NewPersonalAccessTokenValidator(), "secrets/squarepersonalaccesstokenvalidate", 0),
		fromVeles(squareapikey.NewOAuthApplicationSecretValidator(), "secrets/squareoauthapplicationsecretvalidate", 0),
		fromVeles(gcpoauth2access.NewValidator(), "secrets/gcpoauth2accesstokenvalidate", 0),
		fromVeles(paypal.NewValidator(), "secrets/paypalvalidate", 0),
		fromVeles(paystacksecretkey.NewValidator(), "secrets/paystacksecretkeyvalidate", 0),
		fromVeles(herokuplatformkey.NewValidator(), "secrets/herokuplatformkeykeyvalidate", 0),
		fromVeles(gcshmackey.NewValidator(), "secrets/gcshmackeyvalidate", 0),
		fromVeles(awsaccesskey.NewValidator(), "secrets/awsaccesskeyvalidate", 0),
		fromVeles(codecatalyst.NewValidator(), "secrets/codecatalystcredentialsvalidate", 0),
		fromVeles(codecommit.NewValidator(), "secrets/codecommitcredentialsvalidate", 0),
		fromVeles(bitbucket.NewValidator(), "secrets/bitbucketcredentialsvalidate", 0),
		fromVeles(urlcreds.NewValidator(), "secrets/urlcredsvalidate", 0),
		fromVeles(telegrambotapitoken.NewValidator(), "secrets/telegrombotapitokenvalidate", 0),
		fromVeles(discordbottoken.NewValidator(), "secrets/discordbottokenvalidate", 0),
		fromVeles(salesforceoauth2access.NewValidator(), "secrets/salesforceoauth2accessvalidate", 0),
		fromVeles(salesforceoauth2client.NewValidator(), "secrets/salesforceoauth2clientvalidate", 0),
		fromVeles(salesforceoauth2refresh.NewValidator(), "secrets/salesforceoauth2refreshvalidate", 0),
		fromVeles(salesforceoauth2jwt.NewValidator(), "secrets/salesforceoauth2jwtvalidate", 0),
		fromVeles(cursorapikey.NewValidator(), "secrets/cursorapikeyvalidate", 0),
		fromVeles(qwenpat.NewValidator(), "secrets/qwenpatvalidate", 0),
		fromVeles(ibmclouduserkey.NewValidator(), "secrets/ibmclouduserkeyvalidate", 0),
		fromVeles(jdbcurlcreds.NewValidator(), "secrets/jdbcurlcredsvalidate", 0),
		fromVeles(sap.NewSAPAribaOAuth2ClientCredentialsValidator(), "secrets/saparibaoauth2clientvalidate", 0),
		fromVeles(sap.NewSAPSuccessFactorsAccessTokenValidator(), "secrets/sapsuccessfactorsaccesstokenvalidate", 0),
		fromVeles(sap.NewBTPOAuth2ClientCredentialsValidator(), "secrets/btpoauth2clientcredentialsvalidate", 0),
		fromVeles(sap.NewSAPConcurAccessTokenValidator(), "secrets/sapconcuraccesstokenvalidate", 0),
		fromVeles(sap.NewSAPConcurRefreshTokenValidator(), "secrets/sapconcurrefreshtokenvalidate", 0),
	})

	// SecretsEnrich lists enrichers that add data to detected secrets.
	SecretsEnrich = InitMap{
		hcpidentity.Name:        {hcpidentity.New},
		herokuexpiration.Name:   {herokuexpiration.New},
		ibmcloudexpiration.Name: {ibmcloudexpiration.New},
	}

	// HuggingfaceMeta enricher.
	HuggingfaceMeta = InitMap{
		huggingfacemeta.Name: {huggingfacemeta.New},
	}

	// Reachability enrichers.
	Reachability = InitMap{
		java.Name:       {java.New},
		govcsource.Name: {protoCfg(govcsource.New)},
		rust.Name:       {protoCfg(rust.New)},
		javascript.Name: {protoCfg(javascript.New)},
	}

	// TransitiveDependency enrichers.
	TransitiveDependency = InitMap{
		requirements.Name: {requirements.New},
		pomxml.Name:       {pomxml.New},
	}

	// PackageDeprecation enricher.
	PackageDeprecation = InitMap{
		packagedeprecation.Name: {packagedeprecation.New},
	}

	// FFA enrichers.
	FFA = InitMap{
		baseimage.Name:     {baseimage.New},
		baseimageattr.Name: {protoCfg(baseimageattr.New)},
	}

	// Default enrichers.
	Default = concat()

	// All enrichers.
	All = concat(
		LayerDetails,
		OSPackageMetadata,
		VulnMatching,
		VEX,
		SecretsValidate,
		SecretsEnrich,
		HuggingfaceMeta,
		License,
		Reachability,
		TransitiveDependency,
		PackageDeprecation,
		FFA,
	)

	enricherNames = concat(All, InitMap{
		"license":              vals(License),
		"vex":                  vals(VEX),
		"ospackagemetadata":    vals(OSPackageMetadata),
		"vulnmatch":            vals(VulnMatching),
		"layerdetails":         vals(LayerDetails),
		"secretsvalidate":      vals(SecretsValidate),
		"secretsenrich":        vals(SecretsEnrich),
		"reachability":         vals(Reachability),
		"transitivedependency": vals(TransitiveDependency),
		"packagedeprecation":   vals(PackageDeprecation),
		"ffa":                  vals(FFA),

		"enrichers/default": vals(Default),
		"default":           vals(Default),
		"enrichers/all":     vals(All),
		"all":               vals(All),
	})
)

func concat(initMaps ...InitMap) InitMap {
	result := InitMap{}
	for _, m := range initMaps {
		maps.Copy(result, m)
	}
	return result
}

func vals(initMap InitMap) []InitFn {
	return slices.Concat(slices.AppendSeq(make([][]InitFn, 0, len(initMap)), maps.Values(initMap))...)
}

// EnricherFromName returns a single enricher based on its exact name.
func EnricherFromName(name string, cfg *config.PluginConfig) (enricher.Enricher, error) {
	initers, ok := enricherNames[name]
	if !ok {
		return nil, fmt.Errorf("unknown enricher %q", name)
	}
	if len(initers) != 1 {
		return nil, fmt.Errorf("not an exact name for an enricher: %s", name)
	}
	e, err := initers[0](cfg)
	if err != nil {
		return nil, err
	}
	if e.Name() != name {
		return nil, fmt.Errorf("not an exact name for an enricher: %s", name)
	}
	return e, nil
}

// EnrichersFromName returns a list of enrichers from a name.
func EnrichersFromName(name string, cfg *config.PluginConfig) ([]enricher.Enricher, error) {
	if initers, ok := enricherNames[name]; ok {
		var result []enricher.Enricher
		for _, initer := range initers {
			p, err := initer(cfg)
			if err != nil {
				return nil, err
			}
			result = append(result, p)
		}
		return result, nil
	}
	return nil, fmt.Errorf("unknown enricher %q", name)
}

type velesPlugin struct {
	initFunc InitFn
	name     string
}

func fromVeles[S veles.Secret](validator veles.Validator[S], name string, version int) velesPlugin {
	return velesPlugin{
		initFunc: protoCfg(convert.FromVelesValidator(validator, name, version)),
		name:     name,
	}
}

func fromVelesWithCfg(initFunc func(cfg *cpb.PluginConfig) (enricher.Enricher, error), name string) velesPlugin {
	return velesPlugin{
		initFunc: protoCfg(initFunc),
		name:     name,
	}
}

func initMapFromVelesPlugins(plugins []velesPlugin) InitMap {
	result := InitMap{}
	for _, p := range plugins {
		result[p.name] = []InitFn{p.initFunc}
	}
	return result
}
