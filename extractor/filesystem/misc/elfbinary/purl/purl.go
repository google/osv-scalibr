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

// Package purl converts standalone ELF application binary metadata into a Package URL.
package purl

import (
	elfbinarymeta "github.com/google/osv-scalibr/extractor/filesystem/misc/elfbinary/metadata"
	"github.com/google/osv-scalibr/purl"
)

// MakePackageURL builds a generic Package URL of the form
// pkg:generic/<vendor>/<product>@<version>.
func MakePackageURL(name, version string, m *elfbinarymeta.Metadata) *purl.PackageURL {
	if m == nil {
		return nil
	}
	product := m.Product
	if product == "" {
		product = name
	}
	return &purl.PackageURL{
		Type:      purl.TypeGeneric,
		Namespace: m.Vendor,
		Name:      product,
		Version:   version,
	}
}
