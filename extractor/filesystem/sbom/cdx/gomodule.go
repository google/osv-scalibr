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

package cdx

import (
	"net/url"
	"strings"

	"github.com/CycloneDX/cyclonedx-go"
	"github.com/google/osv-scalibr/purl"
	"golang.org/x/mod/module"
)

// goModulePathFromPURL returns the Go module path of a component that has a
// golang PURL but no group, with the namespace written as in the PURL of the
// SBOM.
//
// Go module paths are case-sensitive, but PURL parsing lowercases the
// namespace of golang PURLs. When the component has a group, the group keeps
// the original case. Without a group, the PURL string in the SBOM is the only
// place that still has it.
//
// The namespace is only used if it matches the parsed PURL when case is
// ignored, if the name of the component matches the name in the PURL when case
// is ignored, and if the result is a valid Go module path (for example, the
// first path element must be lowercase). Otherwise, or if the case did not
// change, it returns false.
func goModulePathFromPURL(cdxPkg cyclonedx.Component, p *purl.PackageURL) (string, bool) {
	if p == nil || p.Type != purl.TypeGolang || p.Namespace == "" || cdxPkg.Group != "" || cdxPkg.Name == "" {
		return "", false
	}
	namespace, name, ok := purlNamespaceAndName(cdxPkg.PackageURL)
	if !ok || namespace == p.Namespace {
		return "", false
	}
	if !strings.EqualFold(namespace, p.Namespace) || !strings.EqualFold(name, p.Name) ||
		!strings.EqualFold(cdxPkg.Name, name) {
		return "", false
	}
	path := namespace + "/" + cdxPkg.Name
	if module.CheckPath(path) != nil {
		return "", false
	}
	return path, true
}

// purlNamespaceAndName returns the namespace and the name of a PURL string as
// they are written, percent-decoded, but without the changes to case that
// PURL parsing makes for some types.
//
// The string is split like FromString in packageurl-go v0.1.7 does it: the
// subpath after the first '#', the qualifiers after the first '?', the type
// before the first '/', the version after the last '@', the name after the
// last '/'. Empty namespace segments are removed. It returns false if the
// string has no namespace or cannot be decoded. In rare inputs the result can
// differ from packageurl-go by more than case (for example a percent-encoded
// '/' at the edge of the namespace); goModulePathFromPURL then makes no change,
// because the parts no longer match.
func purlNamespaceAndName(s string) (namespace, name string, ok bool) {
	if len(s) < 4 || !strings.EqualFold(s[:4], "pkg:") {
		return "", "", false
	}
	rest := strings.TrimLeft(s[4:], "/")
	rest, _, _ = strings.Cut(rest, "#")
	rest, _, _ = strings.Cut(rest, "?")
	_, rest, found := strings.Cut(rest, "/")
	if !found {
		return "", "", false
	}
	if i := strings.LastIndex(rest, "@"); i > 0 {
		rest = rest[:i]
	}
	i := strings.LastIndex(rest, "/")
	if i < 0 {
		return "", "", false
	}
	name, err := url.PathUnescape(rest[i+1:])
	if err != nil {
		return "", "", false
	}
	var segments []string
	for _, segment := range strings.Split(rest[:i], "/") {
		if segment == "" {
			continue
		}
		decoded, err := url.PathUnescape(segment)
		if err != nil {
			return "", "", false
		}
		segments = append(segments, decoded)
	}
	if len(segments) == 0 || name == "" {
		return "", "", false
	}
	return strings.Join(segments, "/"), name, true
}
