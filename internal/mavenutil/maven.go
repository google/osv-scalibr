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

// Package mavenutil provides utilities for merging Maven pom/xml.
package mavenutil

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strings"

	"deps.dev/util/maven"
	"deps.dev/util/resolve"
	"deps.dev/util/semver"
	"github.com/google/osv-scalibr/clients/datasource"
	"github.com/google/osv-scalibr/extractor/filesystem"
	scalibrfs "github.com/google/osv-scalibr/fs"
	"github.com/google/osv-scalibr/internal/mavenutil/pom"
	"github.com/google/osv-scalibr/log"
)

// Origin of the dependencies.
const (
	OriginManagement = "management"
	OriginParent     = "parent"
	OriginPlugin     = "plugin"
	OriginProfile    = "profile"
)

// MaxParent sets a limit on the number of parents to avoid indefinite loop.
const MaxParent = 100

// Options for merging parent data.
//   - Input is the scan input for the current project.
//   - Client is the Maven registry API client for fetching remote pom.xml.
//   - AllowLocal indicates whether parsing local parent pom.xml is allowed.
//   - InitialParentIndex indicates the index of the current parent project, which is
//     used to check if the packaging has to be `pom`.
type Options struct {
	Input  *filesystem.ScanInput
	Client *datasource.MavenRegistryAPIClient

	AddRegistry        bool
	AllowLocal         bool
	InitialParentIndex int
}

// MergeParents parses local accessible parent pom.xml or fetches it from
// upstream, merges into root project, then interpolate the properties.
//   - current holds the current parent project to merge.
//   - result holds the Maven project to merge into, this is modified in place.
//   - opts holds the options for merging parent data.
func MergeParents(ctx context.Context, current maven.Parent, result *maven.Project, opts Options) error {
	currentPath := ""
	if opts.Input != nil {
		currentPath = opts.Input.Path
	}

	allowLocal := opts.AllowLocal
	visited := make(map[maven.ProjectKey]struct{}, MaxParent)
	for n := opts.InitialParentIndex; n < MaxParent; n++ {
		if current.GroupID == "" || current.ArtifactID == "" || current.Version == "" {
			break
		}
		if _, ok := visited[current.ProjectKey]; ok {
			// A cycle of parents is detected
			return errors.New("a cycle of parents is detected")
		}
		visited[current.ProjectKey] = struct{}{}

		var proj maven.Project
		parentFoundLocally := false
		resolvedVersion := current.Version
		if allowLocal {
			var parentPath string
			var err error
			parentFoundLocally, parentPath, resolvedVersion, err = loadParentLocal(opts.Input, current, currentPath, &proj)
			if err != nil {
				return fmt.Errorf("failed to load parent at %s: %w", currentPath, err)
			}
			if parentPath != "" {
				currentPath = parentPath
			}
		}
		if !parentFoundLocally {
			// Once we fetch a parent pom.xml from upstream, we should not
			// allow parsing parent pom.xml locally anymore.
			allowLocal = false
			var err error
			proj, resolvedVersion, err = loadParentRemote(ctx, opts.Client, current, n)
			if err != nil {
				return fmt.Errorf("failed to load parent from remote: %w", err)
			}
		}
		if n == opts.InitialParentIndex && isVersionRange(string(current.Version)) {
			// The project's own parent was declared with a version range.
			// Record the resolved version so that ${project.parent.version}
			// interpolates to the version Maven would have selected, not
			// to the range itself.
			result.Parent.Version = resolvedVersion
		}
		// Use an empty JDK string and ActivationOS here to merge the default profiles.
		if err := result.MergeProfiles("", maven.ActivationOS{}); err != nil {
			return fmt.Errorf("failed to merge default profiles: %w", err)
		}
		// Interpolate the repositories in the project to get rid of the placeholders in URLs.
		if err := proj.InterpolateRepositories(); err != nil {
			return fmt.Errorf("failed to interpolate repositories: %w", err)
		}
		if opts.Client != nil && opts.AddRegistry && len(proj.Repositories) > 0 {
			for _, repo := range proj.Repositories {
				if err := opts.Client.AddRegistry(ctx, datasource.MavenRegistry{
					URL:              string(repo.URL),
					ID:               string(repo.ID),
					ReleasesEnabled:  repo.Releases.Enabled.Boolean(),
					SnapshotsEnabled: repo.Snapshots.Enabled.Boolean(),
				}); err != nil {
					return fmt.Errorf("failed to add registry %s: %w", repo.URL, err)
				}
			}
		}
		result.MergeParent(proj)
		current = proj.Parent
	}
	// Interpolate the project to resolve the properties.
	return result.Interpolate()
}

// loadParentLocal loads a parent Maven project from local file system
// and returns whether parent is found locally, the parent path, and the
// version of the parent that was found. When the parent is declared with
// a version range, a local parent whose version is in the range counts
// as found, and its version is the resolved version.
func loadParentLocal(input *filesystem.ScanInput, parent maven.Parent, path string, result *maven.Project) (bool, string, maven.String, error) {
	parentPath := ParentPOMPath(input, path, string(parent.RelativePath))
	if parentPath == "" {
		return false, "", parent.Version, nil
	}
	f, err := input.FS.Open(parentPath)
	if err != nil {
		return false, "", parent.Version, fmt.Errorf("failed to open parent file %s: %w", parentPath, err)
	}
	err = pom.NewDecoder(f).Decode(result)
	if closeErr := f.Close(); closeErr != nil {
		return false, "", parent.Version, fmt.Errorf("failed to close file: %w", closeErr)
	}
	if err != nil {
		return false, "", parent.Version, fmt.Errorf("failed to unmarshal project: %w", err)
	}
	key := ProjectKey(*result)
	if result.Packaging != "pom" || key.GroupID != parent.GroupID || key.ArtifactID != parent.ArtifactID {
		// Only mark parent as found when the identifiers and packaging are expected.
		return false, "", parent.Version, nil
	}
	if isVersionRange(string(parent.Version)) {
		if !versionInRange(string(parent.Version), string(key.Version)) {
			return false, "", parent.Version, nil
		}
		return true, parentPath, key.Version, nil
	}
	if key != parent.ProjectKey {
		return false, "", parent.Version, nil
	}
	return true, parentPath, parent.Version, nil
}

// loadParentRemote loads a parent from remote registry, returning the
// parent project and the version it was resolved to. A parent declared
// with a version range (for example [1.0,2.0)) is resolved first, the
// way Maven resolves it: to the highest available version in the range.
func loadParentRemote(ctx context.Context, mavenClient *datasource.MavenRegistryAPIClient, parent maven.Parent, parentIndex int) (maven.Project, maven.String, error) {
	if mavenClient == nil {
		// The client is not available, so return an empty project.
		return maven.Project{}, parent.Version, nil
	}

	version := parent.Version
	if isVersionRange(string(version)) {
		resolved, err := resolveVersionRange(ctx, mavenClient, parent.GroupID, parent.ArtifactID, version)
		if err != nil {
			return maven.Project{}, parent.Version, err
		}
		version = resolved
	}

	proj, err := mavenClient.GetProject(ctx, string(parent.GroupID), string(parent.ArtifactID), string(version))
	if err != nil {
		return maven.Project{}, parent.Version, fmt.Errorf("failed to get Maven project %s:%s:%s: %w", parent.GroupID, parent.ArtifactID, version, err)
	}
	if parentIndex > 0 && proj.Packaging != "pom" {
		// A parent project should only be of "pom" packaging type.
		return maven.Project{}, parent.Version, fmt.Errorf("invalid packaging for parent project %s", proj.Packaging)
	}
	expect := parent.ProjectKey
	expect.Version = version
	if key := ProjectKey(proj); key != expect && !(isVersionRange(string(parent.Version)) && key.GroupID == expect.GroupID && key.ArtifactID == expect.ArtifactID && key.Version == "") {
		// The identifiers in parent does not match what we want. A parent
		// POM fetched by its resolved coordinates may omit its own
		// version (inheriting it from its parent); that is not a
		// mismatch when the declared version was a range.
		return maven.Project{}, parent.Version, fmt.Errorf("parent identifiers mismatch: %v, expect %v", proj.ProjectKey, expect)
	}
	return proj, version, nil
}

// isVersionRange reports whether a Maven version string is a version
// range such as [1.0,2.0), (,1.0] or [1.0], as opposed to a plain
// (soft) version such as 1.0. Ranges are the only version syntax that
// starts with a bracket; see
// https://maven.apache.org/pom.html#dependency-version-requirement-specification
func isVersionRange(version string) bool {
	version = strings.TrimSpace(version)
	return strings.HasPrefix(version, "[") || strings.HasPrefix(version, "(")
}

// versionInRange reports whether version is in the given Maven version
// range. Range parsing and Maven version comparison (numeric segments,
// so 1.10 > 1.9, trailing zeros equal, qualifiers ordered) are provided
// by deps.dev/util/semver.
func versionInRange(versionRange, version string) bool {
	constraint, err := semver.Maven.ParseConstraint(versionRange)
	if err != nil {
		return false
	}
	return constraint.Match(version)
}

// resolveVersionRange resolves a Maven version range for a parent to
// the highest available version in the range, matching Maven's
// behaviour. The available versions come from the registries'
// maven-metadata.xml, so the result depends on the state of the
// registry at scan time: publishing a new version inside the range
// changes what the same POM resolves to. That is inherent to how Maven
// treats parent version ranges.
//
// Snapshot versions are not considered unless the range itself mentions
// SNAPSHOT, again matching Maven. The deprecated LATEST and RELEASE
// meta-versions are not ranges and are not handled here.
func resolveVersionRange(ctx context.Context, mavenClient *datasource.MavenRegistryAPIClient, groupID, artifactID, versionRange maven.String) (maven.String, error) {
	constraint, err := semver.Maven.ParseConstraint(string(versionRange))
	if err != nil {
		return "", fmt.Errorf("failed to parse parent version range %s:%s:%s: %w", groupID, artifactID, versionRange, err)
	}
	versions, err := mavenClient.GetVersions(ctx, string(groupID), string(artifactID))
	if err != nil {
		return "", fmt.Errorf("failed to list versions of parent %s:%s: %w", groupID, artifactID, err)
	}
	allowSnapshots := strings.Contains(string(versionRange), "SNAPSHOT")
	var best maven.String
	for _, v := range versions {
		if !allowSnapshots && strings.HasSuffix(string(v), "-SNAPSHOT") {
			continue
		}
		if !constraint.Match(string(v)) {
			continue
		}
		if best == "" || semver.Maven.Compare(string(v), string(best)) > 0 {
			best = v
		}
	}
	if best == "" {
		return "", fmt.Errorf("no available version of parent %s:%s matches range %s", groupID, artifactID, versionRange)
	}
	return best, nil
}

// ProjectKey returns a project key with empty groupId/version
// filled by corresponding fields in parent.
func ProjectKey(proj maven.Project) maven.ProjectKey {
	return pom.ProjectKey(proj)
}

// ParentPOMPath returns the path of a parent pom.xml.
// Maven looks for the parent POM first in 'relativePath', then
// the local repository '../pom.xml', and lastly in the remote repo.
// An empty string is returned if failed to resolve the parent path.
func ParentPOMPath(input *filesystem.ScanInput, currentPath, relativePath string) string {
	if relativePath == "" {
		relativePath = "../pom.xml"
	}

	path := filepath.ToSlash(filepath.Join(filepath.Dir(currentPath), relativePath))
	if info, err := input.FS.Stat(path); err == nil {
		if !info.IsDir() {
			return path
		}
		// Current path is a directory, so look for pom.xml in the directory.
		path = filepath.ToSlash(filepath.Join(path, "pom.xml"))
		if _, err := input.FS.Stat(path); err == nil {
			return path
		}
	}

	return ""
}

// GetDependencyManagement returns managed dependencies in the specified Maven project by fetching remote pom.xml.
func GetDependencyManagement(ctx context.Context, client *datasource.MavenRegistryAPIClient, groupID, artifactID, version maven.String) (maven.DependencyManagement, error) {
	key := maven.ProjectKey{GroupID: groupID, ArtifactID: artifactID, Version: version}
	return client.GetDependencyManagement(key, func() (maven.DependencyManagement, error) {
		root := maven.Parent{ProjectKey: key}
		var result maven.Project
		// To get dependency management from another project, we need the
		// project with parents merged, so we call MergeParents by passing
		// an empty project.
		if err := MergeParents(ctx, root, &result, Options{
			Client:             client,
			AddRegistry:        false,
			AllowLocal:         false,
			InitialParentIndex: 0,
		}); err != nil {
			return maven.DependencyManagement{}, err
		}

		return result.DependencyManagement, nil
	})
}

// FinalizeDependencies dedupes the project's dependencies, imports dependency management from
// remote BOMs, fills in managed versions, and checks that every dependency has a version.
func FinalizeDependencies(ctx context.Context, client *datasource.MavenRegistryAPIClient, project *maven.Project) error {
	var errs []error
	project.ProcessDependencies(func(groupID, artifactID, version maven.String) (maven.DependencyManagement, error) {
		dm, err := GetDependencyManagement(ctx, client, groupID, artifactID, version)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to import BOM %s:%s:%s: %w", groupID, artifactID, version, err))
		}
		return dm, err
	})
	for _, d := range project.Dependencies {
		if d.Version == "" {
			errs = append(errs, fmt.Errorf("'dependencies.dependency.version' for %s:%s is missing", d.Name(), cmp.Or(string(d.Type), "jar")))
		}
	}
	return errors.Join(errs...)
}

// CompareVersions compares two Maven semver versions with special behaviour for specific packages,
// producing more desirable ordering using non-standard comparison.
func CompareVersions(vk resolve.VersionKey, a *semver.Version, b *semver.Version) int {
	if a == nil || b == nil {
		if a == nil {
			return -1
		}

		return 1
	}

	if vk.Name == "com.google.guava:guava" {
		// com.google.guava:guava has 'flavors' with versions ending with -jre or -android.
		// https://github.com/google/guava/wiki/ReleasePolicy#flavors
		// To preserve the flavor in updates, we make the opposite flavor considered the earliest versions.

		// Old versions have '22.0' and '22.0-android', and even older version don't have any flavors.
		// Only check for the android flavor, and assume its jre otherwise.
		wantAndroid := strings.HasSuffix(vk.Version, "-android")

		aIsAndroid := strings.HasSuffix(a.String(), "-android")
		bIsAndroid := strings.HasSuffix(b.String(), "-android")

		if aIsAndroid == bIsAndroid {
			return a.Compare(b)
		}

		if aIsAndroid == wantAndroid {
			return 1
		}

		return -1
	}

	// Old versions of apache commons-* libraries (commons-io:commons-io, commons-math:commons-math, etc.)
	// used date-based versions (e.g. 20040118.003354), which naturally sort after the more recent semver versions.
	// We manually force the date versions to come before the others to prevent downgrades.
	if strings.HasPrefix(vk.Name, "commons-") {
		// All date-based versions of these packages seem to be in the years 2002-2005.
		// It's extremely unlikely we'd see any versions dated before 1999 or after 2010.
		// It's also unlikely we'd see any major versions of these packages reach up to 200.0.0.
		// Checking if the version starts with "200" should therefore be sufficient to determine if it's a year.
		aCal := strings.HasPrefix(a.String(), "200")
		bCal := strings.HasPrefix(b.String(), "200")

		if aCal == bCal {
			return a.Compare(b)
		}

		if aCal {
			return -1
		}

		return 1
	}

	return a.Compare(b)
}

// IsPrerelease returns whether the given version is a prerelease version.
// There is a special handling for com.google.guava:guava, which has 'flavors' with versions ending
// with '-jre' or '-android'. These versions are not considered as prerelease versions.
func IsPrerelease(ver *semver.Version, vk resolve.VersionKey) bool {
	if vk.Name == "com.google.guava:guava" {
		return false
	}
	return ver.IsPrerelease()
}

// DiscoverModules recursively discovers local modules by following module tags and adds them to client.
func DiscoverModules(scanRoot *scalibrfs.ScanRoot, initialPaths []string, client *datasource.MavenRegistryAPIClient) {
	visited := make(map[string]bool)
	var queue []string
	queue = append(queue, initialPaths...)

	for len(queue) > 0 {
		path := queue[0]
		queue = queue[1:]

		if visited[path] {
			continue
		}
		visited[path] = true

		f, err := scanRoot.FS.Open(path)
		if err != nil {
			log.Errorf("Failed to open pom.xml at %s: %v", path, err)
			continue
		}
		content, err := io.ReadAll(f)
		f.Close()
		if err != nil {
			log.Errorf("Failed to read pom.xml at %s: %v", path, err)
			continue
		}
		var project maven.Project
		if err := pom.NewDecoder(bytes.NewReader(content)).Decode(&project); err != nil {
			log.Errorf("Failed to decode pom.xml at %s: %v", path, err)
			continue
		}

		// Merge profiles activated by the assumed JDK version.
		if err := project.MergeProfiles("", maven.ActivationOS{}); err != nil {
			log.Errorf("Failed to merge profiles for pom.xml at %s: %v", path, err)
			continue
		}

		pk := ProjectKey(project)
		g, a, v := string(pk.GroupID), string(pk.ArtifactID), string(pk.Version)
		if g != "" && a != "" && v != "" {
			log.Debugf("Discovered local module %s:%s:%s at %s", g, a, v, path)
			if client != nil {
				client.AddLocalProject(g, a, v, content)
			}
		}

		// Add modules to queue
		dir := filepath.Dir(path)
		for _, m := range project.Modules {
			modulePath := filepath.ToSlash(filepath.Join(dir, string(m)))
			if info, err := fs.Stat(scanRoot.FS, modulePath); err == nil && !info.IsDir() {
				queue = append(queue, modulePath)
			} else {
				queue = append(queue, filepath.ToSlash(filepath.Join(modulePath, "pom.xml")))
			}
		}

		// Add parent to queue if it exists locally
		if project.Parent.GroupID != "" && project.Parent.ArtifactID != "" && project.Parent.Version != "" {
			parentPath := ParentPOMPath(&filesystem.ScanInput{FS: scanRoot.FS}, path, string(project.Parent.RelativePath))
			if parentPath != "" {
				queue = append(queue, parentPath)
			}
		}
	}
}
