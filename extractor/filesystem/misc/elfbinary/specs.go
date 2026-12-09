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

package elfbinary

import "regexp"

// binarySpec defines the static ELF section matching rules and metadata for a
// supported standalone ELF application binary family.
type binarySpec struct {
	// vendor is the canonical vendor namespace emitted in package metadata and
	// generic PURLs (for example, "google" or "envoyproxy").
	vendor string
	// product is the canonical product name emitted as the package name,
	// metadata product, and PURL name (for example, "chrome" or "envoy").
	product string
	// scanData enables scanning the ELF .data section in addition to .rodata for
	// binaries whose version strings are stored in initialized data (such as
	// HAProxy).
	scanData bool
	// anchoredPatterns are primary regexes matched against scanned sections.
	// Capture group 1 must contain the extracted version string.
	anchoredPatterns []*regexp.Regexp
	// excludeMarkers are lowercase ASCII substrings checked case-insensitively
	// across scanned sections; matching any marker suppresses extraction to
	// avoid misattributing forks (such as OpenResty/Angie or Valkey).
	excludeMarkers [][]byte
	// fallbackAnyMarkers are product identity byte markers where matching at
	// least one satisfies the "any" gate for fallback version extraction.
	fallbackAnyMarkers [][]byte
	// fallbackAllBytes are product identity byte markers that must all appear
	// in the scanned section before accepting a fallback version candidate.
	fallbackAllBytes [][]byte
	// fallbackAllPatterns are regex markers that must all match in the scanned
	// section before accepting a fallback version candidate.
	fallbackAllPatterns []*regexp.Regexp
	// fallbackVersionRe extracts standalone version candidates in capture group
	// 1 when no anchored pattern matches and all fallback gates are satisfied;
	// the most frequent candidate wins.
	fallbackVersionRe *regexp.Regexp
}

var (
	chromeSpec = &binarySpec{
		vendor:  "google",
		product: "chrome",
		anchoredPatterns: []*regexp.Regexp{
			regexp.MustCompile(`[^A-Za-z0-9_](?:Headless)?Chrome/(\d{2,3}\.\d{1,4}\.\d{4,5}\.\d{1,4})[^0-9.]`),
			regexp.MustCompile(`[^A-Za-z0-9_]ChromeDriver\s{1,8}(\d{2,3}\.\d{1,4}\.\d{4,5}\.\d{1,4})[^0-9.]`),
			regexp.MustCompile(`[^A-Za-z0-9_](?:Google Chrome|Chromium)\s{1,8}(\d{2,3}\.\d{1,4}\.\d{4,5}\.\d{1,4})[^0-9.]`),
		},
		fallbackAnyMarkers: [][]byte{
			[]byte("Chrome/"),
			[]byte("HeadlessChrome/"),
			[]byte("ChromeDriver"),
			[]byte("Google Chrome"),
			[]byte("Chromium"),
		},
		fallbackVersionRe: regexp.MustCompile(`\x00(\d{2,3}\.\d{1,4}\.\d{4,5}\.\d{1,4})\x00`),
	}

	envoySpec = &binarySpec{
		vendor:  "envoyproxy",
		product: "envoy",
		anchoredPatterns: []*regexp.Regexp{
			regexp.MustCompile(`[^0-9a-f][0-9a-f]{40}/(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.]{1,32})?)/(?:Clean|Modified)/(?:RELEASE|DEBUG)/`),
			regexp.MustCompile(`[^A-Za-z0-9_](?:envoy\s{1,8}version:\s{0,8}(?:[0-9a-f]{7,40}/)?|[Ee]nvoy[/-])(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.]{1,32})?)[^0-9A-Za-z.-]`),
		},
		// Bazel-built Envoy binaries store BUILD_SCM_REVISION + BUILD_SCM_STATUS
		// and VersionInfo::version() as separate NUL-terminated strings in .rodata.
		// Require both SCM revision/status and "envoy." markers before accepting a
		// standalone 1.x (minor >= 15) semver, excluding bundled gRPC (54.0.0),
		// 1.0.0, and bundled 1.x libraries such as zlib (1.2.x/1.3.x) and libpng (1.6.x).
		fallbackAllBytes: [][]byte{
			[]byte("envoy."),
		},
		fallbackAllPatterns: []*regexp.Regexp{
			regexp.MustCompile(`[^0-9a-f][0-9a-f]{40}\x00(?:Clean|Modified)\x00`),
		},
		fallbackVersionRe: regexp.MustCompile(`\x00(1\.(?:1[5-9]|[2-9]\d{1,3})\.\d{1,4}(?:-[A-Za-z0-9.]{1,32})?)\x00`),
	}

	redisSpec = &binarySpec{
		vendor:  "redis",
		product: "redis",
		anchoredPatterns: []*regexp.Regexp{
			regexp.MustCompile(`[^A-Za-z0-9_]Redis server v=(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.]{1,32})?)[^0-9A-Za-z.-]`),
			regexp.MustCompile(`[^A-Za-z0-9_]redis_version:(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.]{1,32})?)[^0-9A-Za-z.-]`),
			regexp.MustCompile(`[^A-Za-z0-9_](?:Redis|redis-server)[ /-]v?(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.]{1,32})?)[^0-9A-Za-z.-]`),
			// Compiled Redis binaries embed REDIS_VERSION concatenated with
			// REDIS_BUILD_ID (<hostname>-<timestamp>) via mkreleasehdr.sh.
			regexp.MustCompile(`\x00(\d{1,4}\.\d{1,4}\.\d{1,4})[A-Za-z_][A-Za-z0-9._-]{1,63}-\d{9,20}\x00`),
		},
		// Valkey compatibility binaries named redis-server embed Redis version
		// strings alongside Valkey markers; exclude them to avoid misattribution.
		excludeMarkers: [][]byte{
			[]byte("valkey"),
		},
	}

	nginxSpec = &binarySpec{
		vendor:  "f5",
		product: "nginx",
		anchoredPatterns: []*regexp.Regexp{
			regexp.MustCompile(`[^A-Za-z0-9_]nginx/(\d{1,4}\.\d{1,4}\.\d{1,4})[^0-9.]`),
		},
		// Forks named nginx (OpenResty, Angie) embed upstream nginx/X.Y.Z
		// banners; exclude them to avoid misattribution to f5:nginx.
		excludeMarkers: [][]byte{
			[]byte("openresty"),
			[]byte("angie"),
		},
	}

	haproxySpec = &binarySpec{
		vendor:   "haproxy",
		product:  "haproxy",
		scanData: true,
		anchoredPatterns: []*regexp.Regexp{
			regexp.MustCompile(`[^A-Za-z0-9_](?:HA-?Proxy version |haproxy/)(\d{1,4}\.\d{1,4}\.\d{1,4})(?:-[0-9a-fA-F]{1,40})?[^0-9A-Za-z.-]`),
			regexp.MustCompile(`[^A-Za-z0-9_] version (\d{1,4}\.\d{1,4}\.\d{1,4})(?:-[0-9a-fA-F]{1,40})?, released \d{4}/\d{2}/\d{2}[^0-9A-Za-z.-]`),
			regexp.MustCompile(`\x00(\d{1,4}\.\d{1,4}\.\d{1,4})(?:-[0-9a-fA-F]{7,40})?\x00{1,8}(?:HAProxy version follows|haproxy_)`),
		},
	}

	fluentBitSpec = &binarySpec{
		vendor:  "treasuredata",
		product: "fluent_bit",
		anchoredPatterns: []*regexp.Regexp{
			regexp.MustCompile(`[^A-Za-z0-9_](?:Fluent[- ]Bit v|fluent-bit[/-]v?)(\d{1,4}\.\d{1,4}\.\d{1,4})[^0-9.]`),
			regexp.MustCompile(`"name":"fluent-bit","lang":"c","version":"(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.]{1,32})?)"`),
			regexp.MustCompile(`\x00(\d{1,4}\.\d{1,4}\.\d{1,4}(?:-[A-Za-z0-9.]{1,32})?)\x00%sFluent Bit v%s%s`),
		},
	}

	memcachedSpec = &binarySpec{
		vendor:  "memcached",
		product: "memcached",
		anchoredPatterns: []*regexp.Regexp{
			regexp.MustCompile(`[^A-Za-z0-9_]memcached[ /-]v?(\d{1,4}\.\d{1,4}\.\d{1,4})[^0-9.]`),
		},
	}

	binarySpecs = map[string]*binarySpec{
		"chrome":                chromeSpec,
		"chromium":              chromeSpec,
		"chromium-browser":      chromeSpec,
		"chrome-headless-shell": chromeSpec,
		"headless_shell":        chromeSpec,
		"headless-shell":        chromeSpec,
		"chromedriver":          chromeSpec,
		"envoy":                 envoySpec,
		"redis-server":          redisSpec,
		"nginx":                 nginxSpec,
		"haproxy":               haproxySpec,
		"fluent-bit":            fluentBitSpec,
		"memcached":             memcachedSpec,
	}
)
