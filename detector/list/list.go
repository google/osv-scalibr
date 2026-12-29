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

// Package list provides a public list of SCALIBR-internal detection plugins.
package list

import (
	"fmt"
	"maps"
	"slices"

	"github.com/google/osv-scalibr/detector"
	"github.com/google/osv-scalibr/detector/cis/generic_linux/etcpasswdpermissions"
	"github.com/google/osv-scalibr/detector/cve/cve202438474"
	"github.com/google/osv-scalibr/detector/cve/cve20257775"
	"github.com/google/osv-scalibr/detector/cve/cve2026140097"
	"github.com/google/osv-scalibr/detector/cve/cve2026145650"
	"github.com/google/osv-scalibr/detector/cve/npm/canisterworm"
	"github.com/google/osv-scalibr/detector/cve/untested/cve202011978"
	"github.com/google/osv-scalibr/detector/cve/untested/cve202016846"
	"github.com/google/osv-scalibr/detector/cve/untested/cve202233891"
	"github.com/google/osv-scalibr/detector/cve/untested/cve202338408"
	"github.com/google/osv-scalibr/detector/cve/untested/cve20236019"
	"github.com/google/osv-scalibr/detector/cve/untested/cve20242912"
	"github.com/google/osv-scalibr/detector/endoflife/linuxdistro"
	"github.com/google/osv-scalibr/detector/govulncheck/binary"
	"github.com/google/osv-scalibr/detector/misc/cronjobprivesc"
	"github.com/google/osv-scalibr/detector/misc/dockersocket"
	"github.com/google/osv-scalibr/detector/misc/ldsopreload"
	"github.com/google/osv-scalibr/detector/misc/pammisconfig"
	"github.com/google/osv-scalibr/detector/misc/sshhole"
	"github.com/google/osv-scalibr/detector/weakcredentials/codeserver"
	"github.com/google/osv-scalibr/detector/weakcredentials/etcshadow"
	"github.com/google/osv-scalibr/detector/weakcredentials/filebrowser"
	"github.com/google/osv-scalibr/detector/weakcredentials/winlocal"
	"github.com/google/osv-scalibr/plugin/config"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

// InitFn is the detector initializer function.
type InitFn func(cfg *config.PluginConfig) (detector.Detector, error)

func protoCfg(f func(cfg *cpb.PluginConfig) (detector.Detector, error)) InitFn {
	return func(cfg *config.PluginConfig) (detector.Detector, error) {
		if cfg != nil && cfg.ProtoConfig != nil {
			return f(cfg.ProtoConfig)
		}
		return f(&cpb.PluginConfig{})
	}
}

// InitMap is a map of detector names to their initers.
type InitMap map[string][]InitFn

// CIS scanning related detectors.
var CIS = InitMap{
	etcpasswdpermissions.Name: {protoCfg(etcpasswdpermissions.New)},
}

// Govulncheck detectors.
var Govulncheck = InitMap{binary.Name: {protoCfg(binary.New)}}

// EndOfLife detectors.
var EndOfLife = InitMap{linuxdistro.Name: {protoCfg(linuxdistro.New)}}

// Untested CVE scanning related detectors - since they don't have proper testing they
// might not work as expected in the future.
// TODO(b/405223999): Add tests.
var Untested = InitMap{
	// CVE-2023-38408 OpenSSH detector.
	cve202338408.Name: {protoCfg(cve202338408.New)},
	// CVE-2022-33891 Spark UI detector.
	cve202233891.Name: {protoCfg(cve202233891.New)},
	// CVE-2020-16846 Salt detector.
	cve202016846.Name: {protoCfg(cve202016846.New)},
	// CVE-2023-6019 Ray Dashboard detector.
	cve20236019.Name: {protoCfg(cve20236019.New)},
	// CVE-2020-11978 Apache Airflow detector.
	cve202011978.Name: {protoCfg(cve202011978.New)},
	// CVE-2024-2912 BentoML detector.
	cve20242912.Name: {protoCfg(cve20242912.New)},
}

// Weakcredentials detectors for weak credentials.
var Weakcredentials = InitMap{
	codeserver.Name:  {protoCfg(codeserver.New)},
	etcshadow.Name:   {protoCfg(etcshadow.New)},
	filebrowser.Name: {protoCfg(filebrowser.New)},
	winlocal.Name:    {protoCfg(winlocal.New)},
}

// Misc detectors for miscellaneous security issues.
var Misc = InitMap{
	cronjobprivesc.Name: {protoCfg(cronjobprivesc.New)},
	dockersocket.Name:   {protoCfg(dockersocket.New)},
	ldsopreload.Name:    {protoCfg(ldsopreload.New)},
	pammisconfig.Name:   {protoCfg(pammisconfig.New)},
	sshhole.Name:        {protoCfg(sshhole.New)},
}

// CVE for vulnerabilities that have a CVE associated
var CVE = InitMap{
	// CVE-2024-38474 Apache HTTP Server mod_rewrite detector
	cve202438474.Name: {protoCfg(cve202438474.New)},
	// CVE-2025-7775 detector
	cve20257775.Name: {protoCfg(cve20257775.New)},
	// CVE-2026-140097 Vite network-exposed dev server detector
	cve2026140097.Name: {protoCfg(cve2026140097.New)},
	// CVE-2026-145650 pnpm v12 global virtual store detector
	cve2026145650.Name: {protoCfg(cve2026145650.New)},
}

// SupplyChain related vulnerability detectors.
var SupplyChain = InitMap{
	// Malicious NPM for CanisterWorm
	canisterworm.Name: {protoCfg(canisterworm.New)},
}

// Default detectors that are recommended to be enabled.
var Default = InitMap{}

// All detectors internal to SCALIBR.
var All = concat(
	CIS,
	EndOfLife,
	Govulncheck,
	Misc,
	Weakcredentials,
	Untested,
	CVE,
	SupplyChain,
)

var detectorNames = concat(All, InitMap{
	"cis":               vals(CIS),
	"endoflife":         vals(EndOfLife),
	"govulncheck":       vals(Govulncheck),
	"misc":              vals(Misc),
	"weakcredentials":   vals(Weakcredentials),
	"untested":          vals(Untested),
	"cve":               vals(CVE),
	"supplychain":       vals(SupplyChain),
	"detectors/default": vals(Default),
	"default":           vals(Default),
	"detectors/all":     vals(All),
	"all":               vals(All),
})

func concat(initMaps ...InitMap) InitMap {
	result := InitMap{}
	for _, m := range initMaps {
		maps.Copy(result, m)
	}
	return result
}

func vals(initMap InitMap) []InitFn {
	return slices.Concat(slices.Collect(maps.Values(initMap))...)
}

// DetectorsFromName returns a list of detectors from a name.
func DetectorsFromName(name string, cfg *config.PluginConfig) ([]detector.Detector, error) {
	if initers, ok := detectorNames[name]; ok {
		result := []detector.Detector{}
		for _, initer := range initers {
			p, err := initer(cfg)
			if err != nil {
				return nil, err
			}
			result = append(result, p)
		}
		return result, nil
	}
	return nil, fmt.Errorf("unknown detector %q", name)
}
