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

// Package list provides a list of annotation plugins.
package list

import (
	"fmt"
	"maps"
	"slices"

	"github.com/google/osv-scalibr/annotator"
	"github.com/google/osv-scalibr/annotator/cachedir"
	"github.com/google/osv-scalibr/annotator/ffa/unknownbinariesanno"
	"github.com/google/osv-scalibr/annotator/layerdetails/buildpacks"
	"github.com/google/osv-scalibr/annotator/misc/brewsource"
	"github.com/google/osv-scalibr/annotator/misc/dpkgsource"
	"github.com/google/osv-scalibr/annotator/misc/npmsource"
	noexecutabledpkg "github.com/google/osv-scalibr/annotator/noexecutable/dpkg"
	"github.com/google/osv-scalibr/annotator/osduplicate/apk"
	"github.com/google/osv-scalibr/annotator/osduplicate/cos"
	"github.com/google/osv-scalibr/annotator/osduplicate/dpkg"
	"github.com/google/osv-scalibr/annotator/osduplicate/rpm"
	"github.com/google/osv-scalibr/annotator/transitivedependency/javaarchive"
	"github.com/google/osv-scalibr/annotator/transitivedependency/nodemodules"
	"github.com/google/osv-scalibr/plugin/config"

	cpb "github.com/google/osv-scalibr/binary/proto/config_go_proto"
)

// InitFn is the annotator initializer function.
type InitFn func(cfg *config.PluginConfig) (annotator.Annotator, error)

func protoCfg(f func(cfg *cpb.PluginConfig) (annotator.Annotator, error)) InitFn {
	return func(cfg *config.PluginConfig) (annotator.Annotator, error) {
		if cfg != nil && cfg.ProtoConfig != nil {
			return f(cfg.ProtoConfig)
		}
		return f(&cpb.PluginConfig{})
	}
}

// InitMap is a map of annotator names to their initers.
type InitMap map[string][]InitFn

// LayerDetails related annotators.
var LayerDetails = InitMap{
	buildpacks.Name: {protoCfg(buildpacks.New)},
}

// VEX generation related annotators.
var VEX = InitMap{
	apk.Name:              {protoCfg(apk.New)},
	cachedir.Name:         {protoCfg(cachedir.New)},
	cos.Name:              {protoCfg(cos.New)},
	dpkg.Name:             {protoCfg(dpkg.New)},
	rpm.Name:              {protoCfg(rpm.New)},
	noexecutabledpkg.Name: {protoCfg(noexecutabledpkg.New)},
}

// Misc annotators.
var Misc = InitMap{
	npmsource.Name:  {protoCfg(npmsource.New)},
	dpkgsource.Name: {protoCfg(dpkgsource.New)},
	brewsource.Name: {protoCfg(brewsource.New)},
}

// FFA (Full Filesystem Accountability) related annotators.
var FFA = InitMap{unknownbinariesanno.Name: {protoCfg(unknownbinariesanno.New)}}

// TransitiveDependency related annotators.
var TransitiveDependency = InitMap{
	javaarchive.Name: {javaarchive.New},
	nodemodules.Name: {nodemodules.New},
}

// Default detectors that are recommended to be enabled.
var Default = InitMap{cachedir.Name: {protoCfg(cachedir.New)}}

// All annotators.
var All = concat(
	LayerDetails,
	VEX,
	Misc,
	FFA,
	TransitiveDependency,
)

var annotatorNames = concat(All, InitMap{
	"layerdetails":         vals(LayerDetails),
	"vex":                  vals(VEX),
	"misc":                 vals(Misc),
	"ffa":                  vals(FFA),
	"transitivedependency": vals(TransitiveDependency),
	"annotators/default":   vals(Default),
	"default":              vals(Default),
	"annotators/all":       vals(All),
	"all":                  vals(All),
})

func concat(initMaps ...InitMap) InitMap {
	result := InitMap{}
	for _, m := range initMaps {
		maps.Copy(result, m)
	}
	return result
}

func vals(initMap InitMap) []InitFn {
	result := make([]InitFn, 0, len(initMap))
	for _, k := range slices.Sorted(maps.Keys(initMap)) {
		result = append(result, initMap[k]...)
	}
	return result
}

// AnnotatorsFromName returns a list of annotators from a name.
func AnnotatorsFromName(name string, cfg *config.PluginConfig) ([]annotator.Annotator, error) {
	if initers, ok := annotatorNames[name]; ok {
		result := []annotator.Annotator{}
		for _, initer := range initers {
			p, err := initer(cfg)
			if err != nil {
				return nil, err
			}
			result = append(result, p)
		}
		return result, nil
	}
	return nil, fmt.Errorf("unknown annotator %q", name)
}
