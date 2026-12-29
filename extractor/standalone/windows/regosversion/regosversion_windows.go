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

//go:build windows

// Package regosversion extracts the OS version (build, major, minor release) from the registry.
package regosversion

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/osv-scalibr/common/windows/registry"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/standalone"
	"github.com/google/osv-scalibr/extractor/standalone/windows/common/metadata"
	"github.com/google/osv-scalibr/extractor/standalone/windows/common/winproducts"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

const (
	// Name of the DISM patch level extractor
	Name            = "windows/regosversion"
	regVersionPath  = `SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	regPackagesRoot = `SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`
	// CBS CurrentState 0x60 (96) = InstallPending (staged, awaiting reboot).
	// Note: 0x50 (80) is Superseded and 0x70 (112) is Installed.
	cbsStateInstallPending = "96"
)

var cbsVersionRegexp = regexp.MustCompile(`~([^~]+)$`)

// Extractor provides a metadata extractor for the patch level on Windows.
type Extractor struct {
	Opener registry.Opener
}

// New returns a new instance of the extractor.
func New(cfg *cpb.PluginConfig) (standalone.Extractor, error) {
	return &Extractor{Opener: registry.NewLiveOpener()}, nil
}

// Name of the extractor.
func (e *Extractor) Name() string { return Name }

// Version of the extractor.
func (e *Extractor) Version() int { return 0 }

// Requirements of the extractor.
func (e *Extractor) Requirements() *plugin.Capabilities {
	return &plugin.Capabilities{OS: plugin.OSWindows, RunningSystem: true}
}

// Extract the DISM patch level on Windows.
func (e *Extractor) Extract(ctx context.Context, input *standalone.ScanInput) (inventory.Inventory, error) {
	reg, err := e.Opener.Open()
	if err != nil {
		return inventory.Inventory{}, err
	}
	defer reg.Close()

	key, err := reg.OpenKey("HKLM", regVersionPath)
	if err != nil {
		return inventory.Inventory{}, err
	}
	defer key.Close()

	currentVersion, err := e.windowsVersion(key)
	if err != nil {
		return inventory.Inventory{}, err
	}

	// CurrentBuildNumber should be available on a large range of Windows versions.
	buildNumber, err := key.ValueString("CurrentBuildNumber")
	if err != nil {
		return inventory.Inventory{}, err
	}

	revision, err := e.windowsRevision(key)
	if err != nil {
		return inventory.Inventory{}, err
	}

	flavor := winproducts.WindowsFlavorFromRegistry(reg)
	fullVersion := fmt.Sprintf("%s.%s.%s", currentVersion, buildNumber, revision)
	winproduct := winproducts.WindowsProductFromVersion(flavor, fullVersion)
	pendingVersion := e.pendingOSVersion(reg, currentVersion, buildNumber, revision)
	return inventory.Inventory{Packages: []*extractor.Package{
		{
			Name:     winproduct,
			Version:  fullVersion,
			PURLType: "windows",
			Metadata: &metadata.OSVersion{
				Product:        winproduct,
				FullVersion:    fullVersion,
				PendingVersion: pendingVersion,
			},
		},
	}}, nil
}

// pendingOSVersion inspects CBS Packages for staged (InstallPending) OS
// cumulative/security updates that advance the current build's UBR upon reboot.
func (e *Extractor) pendingOSVersion(reg registry.Registry, currentVersion, buildNumber, revision string) string {
	currentUBR, err := strconv.ParseUint(revision, 10, 64)
	if err != nil {
		return ""
	}
	packagesKey, err := reg.OpenKey("HKLM", regPackagesRoot)
	if err != nil {
		return ""
	}
	defer packagesKey.Close()

	subkeys, err := packagesKey.SubkeyNames()
	if err != nil {
		return ""
	}

	var bestUBR uint64
	found := false
	for _, subkey := range subkeys {
		if !isOSUpdateCBSPackage(subkey) {
			continue
		}
		ubr, ok := pendingPackageUBR(reg, subkey, buildNumber)
		if !ok || ubr <= currentUBR {
			continue
		}
		if !found || ubr > bestUBR {
			bestUBR = ubr
			found = true
		}
	}
	if !found {
		return ""
	}
	return fmt.Sprintf("%s.%s.%d", currentVersion, buildNumber, bestUBR)
}

func isOSUpdateCBSPackage(subkey string) bool {
	// Only OS cumulative updates (LCUs) register under Package_for_RollupFix~.
	// Non-LCU Package_for_KB* entries (such as SSUs, WinRE/SafeOS, or .NET KBs)
	// can carry a higher revision number without advancing the OS UBR or
	// patching OS kernel CVEs.
	return strings.HasPrefix(strings.ToLower(subkey), "package_for_rollupfix~")
}

// cbsServicingBaseBuild maps enablement-package Windows builds to the shared
// servicing baseline build used in their CBS Package_for_RollupFix~ keys.
func cbsServicingBaseBuild(buildNumber string) string {
	switch buildNumber {
	case "19042", "19043", "19044", "19045":
		return "19041"
	case "22631":
		return "22621"
	case "26200", "26300":
		return "26100"
	default:
		return buildNumber
	}
}

func pendingPackageUBR(reg registry.Registry, subkey, buildNumber string) (uint64, bool) {
	submatch := cbsVersionRegexp.FindStringSubmatch(subkey)
	if len(submatch) < 2 {
		return 0, false
	}
	parts := strings.Split(submatch[1], ".")
	if len(parts) < 2 || (parts[0] != buildNumber && parts[0] != cbsServicingBaseBuild(buildNumber)) {
		return 0, false
	}
	ubr, err := strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return 0, false
	}

	keyPath := fmt.Sprintf("%s\\%s", regPackagesRoot, subkey)
	pkgKey, err := reg.OpenKey("HKLM", keyPath)
	if err != nil {
		return 0, false
	}
	defer pkgKey.Close()

	if currentState, err := pkgKey.ValueString("CurrentState"); err != nil || currentState != cbsStateInstallPending {
		return 0, false
	}
	if visibility, err := pkgKey.ValueString("Visibility"); err != nil || visibility != "1" {
		return 0, false
	}
	return ubr, true
}

// windowsVersion extracts the version of Windows (major and minor, e.g. 6.3 or 10.0)
func (e *Extractor) windowsVersion(key registry.Key) (string, error) {
	// recent version of Windows
	majorVersion, majorErr := key.ValueString("CurrentMajorVersionNumber")
	minorVersion, minorErr := key.ValueString("CurrentMinorVersionNumber")

	if majorErr == nil && minorErr == nil {
		return fmt.Sprintf("%s.%s", majorVersion, minorVersion), nil
	}

	// older versions of Windows
	return key.ValueString("CurrentVersion")
}

// windowsRevision extracts the revision within the current build.
func (e *Extractor) windowsRevision(key registry.Key) (string, error) {
	// recent version of Windows
	if revision, err := key.ValueString("UBR"); err == nil {
		return revision, nil
	}

	// on older version, we have to parse the BuildLabEx key
	buildLabEx, err := key.ValueString("BuildLabEx")
	if err != nil {
		return "", err
	}

	buildLabParts := strings.Split(buildLabEx, ".")
	if len(buildLabParts) < 2 {
		return "", fmt.Errorf("could not parse BuildLabEx: %q", buildLabEx)
	}

	return buildLabParts[1], nil
}
