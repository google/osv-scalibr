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
		if allowLocal {
			var parentPath string
			var err error
			parentFoundLocally, parentPath, err = loadParentLocal(opts.Input, current, currentPath, &proj)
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
			proj, err = loadParentRemote(ctx, opts.Client, current, n)
			if err != nil {
				return fmt.Errorf("failed to load parent from remote: %w", err)
			}
		}
		if resolvedKey := ProjectKey(proj); resolvedKey.Version != "" {
			if resolvedKey != current.ProjectKey {
				if _, ok := visited[resolvedKey]; ok {
					// A cycle of parents is detected
					return errors.New("a cycle of parents is detected")
				}
				visited[resolvedKey] = struct{}{}
			}
			if n == opts.InitialParentIndex && result.Parent.ProjectKey == current.ProjectKey {
				// Update result.Parent.Version to the resolved concrete version
				// so ${project.parent.version} interpolates to it rather than the range.
				result.Parent.Version = resolvedKey.Version
			}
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
// and returns whether parent is found locally as well as parent path.
func loadParentLocal(input *filesystem.ScanInput, parent maven.Parent, path string, result *maven.Project) (bool, string, error) {
	parentPath := ParentPOMPath(input, path, string(parent.RelativePath))
	if parentPath == "" {
		return false, "", nil
	}
	f, err := input.FS.Open(parentPath)
	if err != nil {
		return false, "", fmt.Errorf("failed to open parent file %s: %w", parentPath, err)
	}
	err = pom.NewDecoder(f).Decode(result)
	if closeErr := f.Close(); closeErr != nil {
		return false, "", fmt.Errorf("failed to close file: %w", err)
	}
	if err != nil {
		return false, "", fmt.Errorf("failed to unmarshal project: %w", err)
	}
	if !parentMatchesProject(parent, *result) || result.Packaging != "pom" {
		// Only mark parent as found when the identifiers and packaging are expected.
		return false, "", nil
	}
	return true, parentPath, nil
}

// loadParentRemote loads a parent from remote registry.
func loadParentRemote(ctx context.Context, mavenClient *datasource.MavenRegistryAPIClient, parent maven.Parent, parentIndex int) (maven.Project, error) {
	if mavenClient == nil {
		// The client is not available, so return an empty project.
		return maven.Project{}, nil
	}

	resolvedVersion, err := resolveParentVersion(ctx, mavenClient, parent)
	if err != nil {
		return maven.Project{}, err
	}
	parent.Version = resolvedVersion

	proj, err := mavenClient.GetProject(ctx, string(parent.GroupID), string(parent.ArtifactID), string(parent.Version))
	if err != nil {
		return maven.Project{}, fmt.Errorf("failed to get Maven project %s:%s:%s: %w", parent.GroupID, parent.ArtifactID, parent.Version, err)
	}
	if parentIndex > 0 && proj.Packaging != "pom" {
		// A parent project should only be of "pom" packaging type.
		return maven.Project{}, fmt.Errorf("invalid packaging for parent project %s", proj.Packaging)
	}
	if ProjectKey(proj) != parent.ProjectKey {
		// The identifiers in parent does not match what we want.
		return maven.Project{}, fmt.Errorf("parent identifiers mismatch: %v, expect %v", proj.ProjectKey, parent.ProjectKey)
	}
	return proj, nil
}

// parentMatchesProject reports whether proj satisfies parent's coordinates,
// supporting both exact versions and bounded Maven version ranges.
func parentMatchesProject(parent maven.Parent, proj maven.Project) bool {
	key := ProjectKey(proj)
	if key == parent.ProjectKey {
		return true
	}
	if key.GroupID != parent.GroupID || key.ArtifactID != parent.ArtifactID || key.Version == "" {
		return false
	}
	raw := strings.TrimSpace(string(parent.Version))
	if !isVersionRange(raw) {
		return false
	}
	constraint, err := parseParentVersionRange(raw)
	if err != nil {
		return false
	}
	return constraint.Match(string(key.Version))
}

// resolveParentVersion resolves parent.Version against available versions from
// the registry when it is a Maven version range, selecting the highest matching
// version to match Maven's ProjectModelResolver behavior. Concrete versions are
// returned unchanged.
func resolveParentVersion(ctx context.Context, mavenClient *datasource.MavenRegistryAPIClient, parent maven.Parent) (maven.String, error) {
	raw := strings.TrimSpace(string(parent.Version))
	if !isVersionRange(raw) {
		return parent.Version, nil
	}

	constraint, err := parseParentVersionRange(raw)
	if err != nil {
		return "", err
	}

	versions, err := mavenClient.GetVersions(ctx, string(parent.GroupID), string(parent.ArtifactID))
	if err != nil {
		return "", fmt.Errorf("failed to get versions for %s:%s: %w", parent.GroupID, parent.ArtifactID, err)
	}

	// GetVersions returns versions sorted in ascending Maven semver order,
	// so iterate in reverse to select the highest matching version.
	for i := len(versions) - 1; i >= 0; i-- {
		if constraint.Match(string(versions[i])) {
			return versions[i], nil
		}
	}

	return "", fmt.Errorf("no versions of %s:%s matched version range %q", parent.GroupID, parent.ArtifactID, raw)
}

// parseParentVersionRange parses a Maven parent version range specification.
// Following Maven (MNG-2199), parent version ranges must specify an upper bound.
func parseParentVersionRange(raw string) (*semver.Constraint, error) {
	constraint, err := semver.Maven.ParseConstraint(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid parent version range %q: %w", raw, err)
	}
	if strings.Contains(constraint.Set().String(), "∞") {
		return nil, fmt.Errorf("parent version range %q does not specify an upper bound", raw)
	}
	return constraint, nil
}

// isVersionRange reports whether raw uses Maven version range syntax
// (a specification starting with '[' or '(').
func isVersionRange(raw string) bool {
	return strings.HasPrefix(raw, "[") || strings.HasPrefix(raw, "(")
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

		// Empty JDK and ActivationOS indicates merging the default profiles.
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
