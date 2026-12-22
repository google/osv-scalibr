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

package spdx

import (
	"strings"

	"github.com/google/osv-scalibr/purl"
	"golang.org/x/mod/module"
)

// goModulePath returns the SPDX package name if it is the Go module path of a
// golang PURL in its original case.
//
// packageurl-go lowercases the namespace and the name of golang PURLs, but Go
// module paths are case-sensitive. The SPDX package name is used only if it
// differs from the full PURL path (namespace + "/" + name), is equal to it when
// lowercased the same way, and is a valid module path.
func goModulePath(spdxName string, p purl.PackageURL) (string, bool) {
	if p.Type != purl.TypeGolang || p.Namespace == "" {
		return "", false
	}
	purlPath := p.Namespace + "/" + p.Name
	if spdxName == purlPath || strings.ToLower(spdxName) != purlPath {
		return "", false
	}
	if module.CheckPath(spdxName) != nil {
		return "", false
	}
	return spdxName, true
}
