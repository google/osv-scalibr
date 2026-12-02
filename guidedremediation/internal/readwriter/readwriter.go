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

// Package readwriter selects manifest and lockfile ReadWriter implementations by file path.
package readwriter

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/guidedremediation/internal/lockfile"
	npmlock "github.com/google/osv-scalibr/guidedremediation/internal/lockfile/npm"
	pythonlock "github.com/google/osv-scalibr/guidedremediation/internal/lockfile/python"
	"github.com/google/osv-scalibr/guidedremediation/internal/manifest"
	"github.com/google/osv-scalibr/guidedremediation/internal/manifest/maven"
	"github.com/google/osv-scalibr/guidedremediation/internal/manifest/npm"
	"github.com/google/osv-scalibr/guidedremediation/internal/manifest/python"
)

// ForManifest returns the manifest read/write interface for the given manifest path.
// mavenClient is used to read/write Maven manifests, and may be nil for other ecosystems.
func ForManifest(manifestPath string, mavenClient *datasource.MavenRegistryAPIClient, projectRoot string) (manifest.ReadWriter, error) {
	baseName := filepath.Base(manifestPath)
	switch strings.ToLower(baseName) {
	case "pom.xml":
		if mavenClient == nil {
			return nil, errors.New("a maven client must be provided for pom.xml")
		}

		return maven.GetReadWriter(mavenClient, projectRoot)
	case "package.json":
		return npm.GetReadWriter()
	case "requirements.in", "requirements.txt":
		return python.GetRequirementsReadWriter()
	case "pyproject.toml":
		return python.GetPoetryReadWriter()
	case "pipfile":
		return python.GetPipfileReadWriter()
	}
	return nil, fmt.Errorf("unsupported manifest: %q", baseName)
}

// ForLockfile returns the lockfile read/write interface for the given lockfile path.
func ForLockfile(lockfilePath string, httpClient *http.Client) (lockfile.ReadWriter, error) {
	baseName := filepath.Base(lockfilePath)
	switch strings.ToLower(baseName) {
	case "package-lock.json":
		return npmlock.GetReadWriter(httpClient)
	case "requirements.txt":
		return pythonlock.GetReadWriter()
	}
	return nil, fmt.Errorf("unsupported lockfile: %q", baseName)
}
