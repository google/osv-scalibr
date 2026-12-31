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

// Package osvtest provides packages and vulnerabilities for use as shared test fixtures.
package osvtest

import (
	"time"

	"github.com/google/osv-scalibr/extractor"
	jsmeta "github.com/google/osv-scalibr/extractor/filesystem/language/javascript/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/inventory/vex"
	"github.com/google/osv-scalibr/purl"
	osvpb "github.com/ossf/osv-schema/bindings/go/osvschema"
	"google.golang.org/protobuf/proto"
	structpb "google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// Packages that are affected by (or deliberately unrelated to) the vulnerabilities below.
var (
	JsPkg      = &extractor.Package{Name: "express", Version: "4.17.1", PURLType: purl.TypeNPM}
	LocalJsPkg = &extractor.Package{
		Name:     "express",
		Version:  "4.17.1",
		PURLType: purl.TypeNPM,
		Metadata: &jsmeta.JavascriptPackageMetadata{
			Source: jsmeta.Local,
		},
	}
	GoPkg            = &extractor.Package{Name: "github.com/gin-gonic/gin", Version: "1.8.1", PURLType: purl.TypeGolang}
	FzfPkg           = &extractor.Package{Name: "fzf", Version: "0.63.0", PURLType: purl.TypeBrew}
	PyPkg            = &extractor.Package{Name: "requests", Version: "1.63.0", PURLType: purl.TypePyPi}
	UnknownPkg       = &extractor.Package{Name: "unknown", PURLType: purl.TypeGolang}
	GoPkgWithSignals = &extractor.Package{
		Name:     "github.com/gin-gonic/gin",
		Version:  "1.8.1",
		PURLType: purl.TypeGolang,
		ExploitabilitySignals: []*vex.PackageExploitabilitySignal{
			{
				Plugin: "annotator/example", VulnIdentifiers: []string{"GHSA-2c4m-59x9-fr2g"},
			},
		},
	}
)

// Vulnerabilities based on real advisories, except for those with an ID of "mockID".
var (
	GoVuln1 = &osvpb.Vulnerability{
		SchemaVersion: "1.7.0",
		Id:            "GHSA-2c4m-59x9-fr2g",
		Modified:      timestamppb.New(time.Date(2023, 11, 8, 4, 12, 18, 674169000, time.UTC)),
		Published:     timestamppb.New(time.Date(2023, 5, 12, 20, 19, 25, 0, time.UTC)),
		Aliases:       []string{"CVE-2023-29401", "GO-2023-1737"},
		Summary:       "Gin Web Framework does not properly sanitize filename parameter ...",
		Details:       "The filename parameter of the Context.FileAttachment function is ...",
		Severity:      []*osvpb.Severity{{Type: osvpb.Severity_CVSS_V3, Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N"}},
		References: []*osvpb.Reference{
			{Type: osvpb.Reference_ADVISORY, Url: "https://nvd.nist.gov/vuln/detail/CVE-2023-29401"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/gin-gonic/gin/issues/3555"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/gin-gonic/gin/pull/3556"},
			{Type: osvpb.Reference_PACKAGE, Url: "https://github.com/gin-gonic/gin"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/gin-gonic/gin/releases/tag/v1.9.1"},
			{Type: osvpb.Reference_WEB, Url: "https://pkg.go.dev/vuln/GO-2023-1737"},
		},
		DatabaseSpecific: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"cwe_ids": {Kind: &structpb.Value_ListValue{ListValue: &structpb.ListValue{Values: []*structpb.Value{
					{Kind: &structpb.Value_StringValue{StringValue: "CWE-494"}},
				}}}},
				"github_reviewed":    {Kind: &structpb.Value_BoolValue{BoolValue: true}},
				"github_reviewed_at": {Kind: &structpb.Value_StringValue{StringValue: "2023-05-12T20:19:25Z"}},
				"nvd_published_at":   {Kind: &structpb.Value_StringValue{StringValue: "2023-06-08T21:15:16Z"}},
				"severity":           {Kind: &structpb.Value_StringValue{StringValue: "MODERATE"}},
			},
		},
		Affected: []*osvpb.Affected{
			{
				Package: &osvpb.Package{
					Ecosystem: GoPkg.Ecosystem().String(),
					Name:      GoPkg.Name,
					Purl:      "pkg:golang/github.com/gin-gonic/gin",
				},
				Ranges: []*osvpb.Range{
					{Type: osvpb.Range_SEMVER, Events: []*osvpb.Event{{Introduced: "1.3.1-0.20190301021747-ccb9e902956d"}, {Fixed: "1.9.1"}}},
				},
				DatabaseSpecific: &structpb.Struct{
					Fields: map[string]*structpb.Value{
						"source": {Kind: &structpb.Value_StringValue{StringValue: "https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2023/05/GHSA-2c4m-59x9-fr2g/GHSA-2c4m-59x9-fr2g.json"}},
					},
				},
			},
		},
	}

	GoVuln2 = &osvpb.Vulnerability{
		SchemaVersion: "1.7.0",
		Id:            "GHSA-3vp4-m3rf-835h",
		Aliases:       []string{"CVE-2023-26125"},
		Summary:       "Improper input validation in github.com/gin-gonic/gin",
		Details:       "Versions of the package github.com/gin-gonic/gin before version ...",
		Severity:      []*osvpb.Severity{{Type: osvpb.Severity_CVSS_V3, Score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L"}},
		Modified:      timestamppb.New(time.Date(2023, 11, 8, 4, 11, 58, 943766000, time.UTC)),
		Published:     timestamppb.New(time.Date(2023, 5, 4, 6, 30, 12, 0, time.UTC)),
		Affected: []*osvpb.Affected{
			{
				Package: &osvpb.Package{
					Ecosystem: GoPkg.Ecosystem().String(),
					Name:      GoPkg.Name,
					Purl:      "pkg:golang/github.com/gin-gonic/gin",
				},
				Ranges: []*osvpb.Range{
					{Type: osvpb.Range_SEMVER, Events: []*osvpb.Event{{Introduced: "0"}, {Fixed: "1.9.0"}}},
				},
				DatabaseSpecific: &structpb.Struct{
					Fields: map[string]*structpb.Value{
						"source": {Kind: &structpb.Value_StringValue{StringValue: "https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2023/05/GHSA-3vp4-m3rf-835h/GHSA-3vp4-m3rf-835h.json"}},
					},
				},
			},
		},
		References: []*osvpb.Reference{
			{Type: osvpb.Reference_ADVISORY, Url: "https://nvd.nist.gov/vuln/detail/CVE-2023-26125"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/gin-gonic/gin/pull/3500"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/gin-gonic/gin/pull/3503"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/t0rchwo0d/gin/commit/fd9f98e70fb4107ee68c783482d231d35e60507b"},
			{Type: osvpb.Reference_PACKAGE, Url: "https://github.com/gin-gonic/gin"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/gin-gonic/gin/releases/tag/v1.9.0"},
			{Type: osvpb.Reference_WEB, Url: "https://security.snyk.io/vuln/SNYK-GOLANG-GITHUBCOMGINGONICGIN-3324285"},
		},
		DatabaseSpecific: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"cwe_ids": {Kind: &structpb.Value_ListValue{ListValue: &structpb.ListValue{Values: []*structpb.Value{
					{Kind: &structpb.Value_StringValue{StringValue: "CWE-20"}},
					{Kind: &structpb.Value_StringValue{StringValue: "CWE-77"}},
				}}}},
				"github_reviewed":    {Kind: &structpb.Value_BoolValue{BoolValue: true}},
				"github_reviewed_at": {Kind: &structpb.Value_StringValue{StringValue: "2023-05-05T02:20:00Z"}},
				"nvd_published_at":   {Kind: &structpb.Value_StringValue{StringValue: "2023-05-04T05:15:09Z"}},
				"severity":           {Kind: &structpb.Value_StringValue{StringValue: "MODERATE"}},
			},
		},
	}

	GoVuln3 = &osvpb.Vulnerability{
		SchemaVersion: "1.7.0",
		Id:            "GO-2023-1737",
		Aliases:       []string{"CVE-2023-29401", "GHSA-2c4m-59x9-fr2g"},
		Summary:       "Improper handling of filenames in Content-Disposition HTTP heade...",
		Details:       "The filename parameter of the Context.FileAttachment function is ...",
		DatabaseSpecific: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"review_status": {Kind: &structpb.Value_StringValue{StringValue: "REVIEWED"}},
				"url":           {Kind: &structpb.Value_StringValue{StringValue: "https://pkg.go.dev/vuln/GO-2023-1737"}},
			},
		},
		Affected: []*osvpb.Affected{
			{
				Package: &osvpb.Package{
					Ecosystem: GoPkg.Ecosystem().String(),
					Name:      GoPkg.Name,
					Purl:      "pkg:golang/github.com/gin-gonic/gin",
				},
				Ranges: []*osvpb.Range{
					{Type: osvpb.Range_SEMVER, Events: []*osvpb.Event{{Introduced: "1.3.1-0.20190301021747-ccb9e902956d"}, {Fixed: "1.9.1"}}},
				},
				DatabaseSpecific: &structpb.Struct{
					Fields: map[string]*structpb.Value{
						"source": {Kind: &structpb.Value_StringValue{StringValue: "https://vuln.go.dev/ID/GO-2023-1737.json"}},
					},
				},
				EcosystemSpecific: &structpb.Struct{
					Fields: map[string]*structpb.Value{
						"imports": {Kind: &structpb.Value_ListValue{ListValue: &structpb.ListValue{
							Values: []*structpb.Value{
								{Kind: &structpb.Value_StructValue{StructValue: &structpb.Struct{
									Fields: map[string]*structpb.Value{
										"path": {Kind: &structpb.Value_StringValue{StringValue: "github.com/gin-gonic/gin"}},
										"symbols": {Kind: &structpb.Value_ListValue{ListValue: &structpb.ListValue{
											Values: []*structpb.Value{
												{Kind: &structpb.Value_StringValue{StringValue: "Context.FileAttachment"}},
											},
										}}},
									},
								}}},
							},
						}}},
					},
				},
			},
		},
		Modified:  timestamppb.New(time.Date(2024, 5, 20, 16, 3, 47, 0, time.UTC)),
		Published: timestamppb.New(time.Date(2023, 5, 11, 18, 59, 56, 0, time.UTC)),
		Credits:   []*osvpb.Credit{{Name: "motoyasu-saburi"}},
		References: []*osvpb.Reference{
			{Type: osvpb.Reference_REPORT, Url: "https://github.com/gin-gonic/gin/issues/3555"},
			{Type: osvpb.Reference_FIX, Url: "https://github.com/gin-gonic/gin/pull/3556"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/gin-gonic/gin/releases/tag/v1.9.1"},
		},
	}

	JsVuln1 = &osvpb.Vulnerability{
		SchemaVersion: "1.7.0",
		Id:            "GHSA-qw6h-vgh9-j6wx",
		Modified:      timestamppb.New(time.Date(2024, 11, 18, 16, 27, 11, 0, time.UTC)),
		Published:     timestamppb.New(time.Date(2024, 9, 10, 19, 41, 4, 0, time.UTC)),
		Aliases:       []string{"CVE-2024-43796"},
		Related:       []string{"CGA-7rmh-796c-qmq8", "CGA-8w92-879x-f9wc", "CGA-jq8v-jx6x-3fpc"},
		Summary:       "express vulnerable to XSS via response.redirect()",
		Details:       "In express <4.20.0, passing untrusted user input ...",
		Severity: []*osvpb.Severity{
			{Type: osvpb.Severity_CVSS_V3, Score: "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:L"},
			{Type: osvpb.Severity_CVSS_V4, Score: "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:N/VI:N/VA:N/SC:L/SI:L/SA:L"},
		},
		Affected: []*osvpb.Affected{
			{
				Package: &osvpb.Package{Ecosystem: "npm", Name: "express", Purl: "pkg:npm/express"},
				Ranges: []*osvpb.Range{
					{Type: osvpb.Range_SEMVER, Events: []*osvpb.Event{{Introduced: "0"}, {Fixed: "4.20.0"}}},
				},
				DatabaseSpecific: &structpb.Struct{
					Fields: map[string]*structpb.Value{
						"source": {Kind: &structpb.Value_StringValue{StringValue: "https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2024/09/GHSA-qw6h-vgh9-j6wx/GHSA-qw6h-vgh9-j6wx.json"}},
					},
				},
			},
			{
				Package: &osvpb.Package{Ecosystem: "npm", Name: "express", Purl: "pkg:npm/express"},
				Ranges: []*osvpb.Range{
					{Type: osvpb.Range_SEMVER, Events: []*osvpb.Event{{Introduced: "5.0.0-alpha.1"}, {Fixed: "5.0.0"}}},
				},
				DatabaseSpecific: &structpb.Struct{
					Fields: map[string]*structpb.Value{
						"source": {Kind: &structpb.Value_StringValue{StringValue: "https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2024/09/GHSA-qw6h-vgh9-j6wx/GHSA-qw6h-vgh9-j6wx.json"}},
					},
				},
			},
		},
		References: []*osvpb.Reference{
			{Type: osvpb.Reference_WEB, Url: "https://github.com/expressjs/express/security/advisories/GHSA-qw6h-vgh9-j6wx"},
			{Type: osvpb.Reference_ADVISORY, Url: "https://nvd.nist.gov/vuln/detail/CVE-2024-43796"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/expressjs/express/commit/54271f69b511fea198471e6ff3400ab805d6b553"},
			{Type: osvpb.Reference_PACKAGE, Url: "https://github.com/expressjs/express"},
		},
		DatabaseSpecific: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"cwe_ids": {Kind: &structpb.Value_ListValue{ListValue: &structpb.ListValue{Values: []*structpb.Value{
					{Kind: &structpb.Value_StringValue{StringValue: "CWE-79"}},
				}}}},
				"github_reviewed":    {Kind: &structpb.Value_BoolValue{BoolValue: true}},
				"github_reviewed_at": {Kind: &structpb.Value_StringValue{StringValue: "2024-09-10T19:41:04Z"}},
				"nvd_published_at":   {Kind: &structpb.Value_StringValue{StringValue: "2024-09-10T15:15:17Z"}},
				"severity":           {Kind: &structpb.Value_StringValue{StringValue: "LOW"}},
			},
		},
	}

	// JsVuln1Local is JsVuln1 with less detail, so tests can tell which of the two was kept
	JsVuln1Local = func() *osvpb.Vulnerability {
		v := proto.Clone(JsVuln1).(*osvpb.Vulnerability)
		v.Severity = v.GetSeverity()[:1] // just the CVSS v3 score
		v.References = nil
		v.DatabaseSpecific = nil

		return v
	}()

	JsVuln2 = &osvpb.Vulnerability{
		SchemaVersion: "1.7.0",
		Id:            "GHSA-rv95-896h-c2vc",
		Modified:      timestamppb.New(time.Date(2025, 7, 21, 16, 57, 31, 0, time.UTC)),
		Published:     timestamppb.New(time.Date(2024, 3, 25, 19, 40, 26, 0, time.UTC)),
		Aliases:       []string{"CVE-2024-29041"},
		Related:       []string{"CGA-5389-98xc-vr78", "CGA-qg2p-wmx3-mx9q", "CGA-rjrm-49wc-v48x", "CGA-w26h-h47r-f6rx", "CVE-2024-29041"},
		Summary:       "Express.js Open Redirect in malformed URLs",
		Details:       "Versions of Express.js prior to 4.19.2 ...",
		Severity:      []*osvpb.Severity{{Type: osvpb.Severity_CVSS_V3, Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}},
		Affected: []*osvpb.Affected{
			{
				Package: &osvpb.Package{Ecosystem: "npm", Name: "express", Purl: "pkg:npm/express"},
				Ranges:  []*osvpb.Range{{Type: osvpb.Range_SEMVER, Events: []*osvpb.Event{{Introduced: "0"}, {Fixed: "4.19.2"}}}},
				DatabaseSpecific: &structpb.Struct{
					Fields: map[string]*structpb.Value{
						"source": {Kind: &structpb.Value_StringValue{StringValue: "https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2024/03/GHSA-rv95-896h-c2vc/GHSA-rv95-896h-c2vc.json"}},
					},
				},
			},
			{
				Package: &osvpb.Package{Ecosystem: "npm", Name: "express", Purl: "pkg:npm/express"},
				Ranges:  []*osvpb.Range{{Type: osvpb.Range_SEMVER, Events: []*osvpb.Event{{Introduced: "5.0.0-alpha.1"}, {Fixed: "5.0.0-beta.3"}}}},
				DatabaseSpecific: &structpb.Struct{
					Fields: map[string]*structpb.Value{
						"source": {Kind: &structpb.Value_StringValue{StringValue: "https://github.com/github/advisory-database/blob/main/advisories/github-reviewed/2024/03/GHSA-rv95-896h-c2vc/GHSA-rv95-896h-c2vc.json"}},
					},
				}},
		},
		References: []*osvpb.Reference{
			{Type: osvpb.Reference_WEB, Url: "https://github.com/expressjs/express/security/advisories/GHSA-rv95-896h-c2vc"},
			{Type: osvpb.Reference_ADVISORY, Url: "https://nvd.nist.gov/vuln/detail/CVE-2024-29041"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/koajs/koa/issues/1800"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/expressjs/express/pull/5539"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/expressjs/express/commit/0867302ddbde0e9463d0564fea5861feb708c2dd"},
			{Type: osvpb.Reference_WEB, Url: "https://github.com/expressjs/express/commit/0b746953c4bd8e377123527db11f9cd866e39f94"},
			{Type: osvpb.Reference_WEB, Url: "https://expressjs.com/en/4x/api.html#res.location"},
			{Type: osvpb.Reference_PACKAGE, Url: "https://github.com/expressjs/express"},
		},
		DatabaseSpecific: &structpb.Struct{
			Fields: map[string]*structpb.Value{
				"cwe_ids": {Kind: &structpb.Value_ListValue{ListValue: &structpb.ListValue{Values: []*structpb.Value{
					{Kind: &structpb.Value_StringValue{StringValue: "CWE-1286"}},
					{Kind: &structpb.Value_StringValue{StringValue: "CWE-601"}},
				}}}},
				"github_reviewed":    {Kind: &structpb.Value_BoolValue{BoolValue: true}},
				"github_reviewed_at": {Kind: &structpb.Value_StringValue{StringValue: "2024-03-25T19:40:26Z"}},
				"nvd_published_at":   {Kind: &structpb.Value_StringValue{StringValue: "2024-03-25T21:15:46Z"}},
				"severity":           {Kind: &structpb.Value_StringValue{StringValue: "MODERATE"}},
			},
		},
	}

	FzfVulnLocal = &osvpb.Vulnerability{
		Id: "mockID",
		Affected: inventory.PackageToAffected(FzfPkg, "3002.1", &osvpb.Severity{
			Type:  osvpb.Severity_CVSS_V3,
			Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		}),
	}

	PyPkgSameVulnAsFzf = &osvpb.Vulnerability{
		Id: "mockID",
		Affected: inventory.PackageToAffected(PyPkg, "3.002.1", &osvpb.Severity{
			Type:  osvpb.Severity_CVSS_V3,
			Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		}),
	}

	// FulsomeVuln has most fields set, based on GO-2022-1144 but without the details that vary
	// between govulncheck versions, so its (zero) timestamps and affected packages are not accurate
	FulsomeVuln = &osvpb.Vulnerability{
		Id:        "GO-2022-1144",
		Modified:  &timestamppb.Timestamp{},
		Published: &timestamppb.Timestamp{},
		Withdrawn: &timestamppb.Timestamp{},
		Aliases:   []string{"CVE-2022-41717", "GHSA-xrjj-mj9h-534m"},
		Summary:   "Excessive memory growth in net/http and golang.org/x/net/http2",
		Details: "An attacker can cause excessive memory growth in a Go server accepting HTTP/2 requests.\n\n" +
			"HTTP/2 server connections contain a cache of HTTP header keys sent by the client. While the total " +
			"number of entries in this cache is capped, an attacker sending very large keys can cause the " +
			"server to allocate approximately 64 MiB per open connection.",
		Affected: []*osvpb.Affected{
			{
				Package: &osvpb.Package{Ecosystem: "Go", Name: "stdlib"},
			},
		},
		References: []*osvpb.Reference{
			{Type: osvpb.Reference_REPORT, Url: "https://go.dev/issue/56350"},
			{Type: osvpb.Reference_FIX, Url: "https://go.dev/cl/455717"},
			{Type: osvpb.Reference_FIX, Url: "https://go.dev/cl/455635"},
			{
				Type: osvpb.Reference_WEB,
				Url:  "https://groups.google.com/g/golang-announce/c/L_3rmdT0BMU/m/yZDrXjIiBQAJ",
			},
		},
		Credits: []*osvpb.Credit{{Name: "Josselin Costanzi"}},
	}
)
