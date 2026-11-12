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

// Package osvecosystem provides the Parsed type which represents an OSV ecosystem string.
package osvecosystem

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/ossf/osv-schema/bindings/go/osvconstants"
)

// Parsed represents an ecosystem-with-suffix string as defined by the [spec], parsed into
// a structured format.
//
// The suffix is optional and is separated from the ecosystem by a colon.
//
// For example, "Debian:7" would be parsed into Parsed{Ecosystem: constants.EcosystemDebian, Suffix: "7"}
//
// [spec]: https://ossf.github.io/osv-schema/
type Parsed struct {
	Ecosystem osvconstants.Ecosystem
	Suffix    string
}

// IsEmpty returns true if the Ecosystem struct is empty.
func (p Parsed) IsEmpty() bool {
	return p.Ecosystem == ""
}

var ubuntuVariantReplacer = strings.NewReplacer(":Pro", "", ":LTS", "")
var pypiNameNormalizerRe = regexp.MustCompile(`[-_.]+`)

func (p Parsed) normalizeSuffix() string {
	if p.Ecosystem == osvconstants.EcosystemUbuntu && p.Suffix != "" {
		return strings.TrimPrefix(ubuntuVariantReplacer.Replace(":"+p.Suffix), ":")
	}
	return p.Suffix
}

// Equal returns true if the two Parsed structs are equal.
func (p Parsed) Equal(other Parsed) bool {
	if p.Ecosystem != other.Ecosystem {
		return false
	}

	pSuffix := p.normalizeSuffix()
	otherSuffix := other.normalizeSuffix()

	// An Echo suffix names a different package ecosystem (e.g. "Echo:npm"),
	// not a release of the same one, so a bare "Echo" OS package must not
	// match an "Echo:<ECOSYSTEM>" advisory that happens to share its name.
	if p.Ecosystem == osvconstants.EcosystemEcho {
		return pSuffix == otherSuffix
	}

	// only care about the minor version if both ecosystems have one
	// otherwise we just assume that they're the same and move on
	if pSuffix != "" && otherSuffix != "" {
		return pSuffix == otherSuffix
	}

	return true
}

func (p Parsed) String() string {
	str := string(p.Ecosystem)

	if p.Suffix != "" {
		str += ":" + p.Suffix
	}

	return str
}

// UnmarshalJSON handles unmarshalls a JSON string into a Parsed struct.
//
// This method implements the json.Unmarshaler interface.
func (p *Parsed) UnmarshalJSON(data []byte) error {
	var str string
	err := json.Unmarshal(data, &str)

	if err != nil {
		return err
	}

	*p, err = Parse(str)

	return err
}

// MarshalJSON handles marshals a Parsed struct into a JSON string.
//
// This method implements the json.Marshaler interface.
func (p Parsed) MarshalJSON() ([]byte, error) {
	return []byte(`"` + p.String() + `"`), nil
}

// NormalizePackageName applies ecosystem specific normalization rules to the name of
// a package, to make it suitable to compare to other names from the same ecosystem.
func (p Parsed) NormalizePackageName(name string) string {
	// NuGet package IDs are case-insensitive
	if p.Ecosystem == osvconstants.EcosystemNuGet {
		return strings.ToLower(name)
	}

	// crates.io names are case-insensitive, and treat '-' and '_' as equivalent
	if p.Ecosystem == osvconstants.EcosystemCratesIO {
		return strings.ReplaceAll(strings.ToLower(name), "_", "-")
	}

	// PyPI names are normalized per https://www.python.org/dev/peps/pep-0503/#normalized-names
	if p.Ecosystem == osvconstants.EcosystemPyPI {
		return strings.ToLower(pypiNameNormalizerRe.ReplaceAllString(name, "-"))
	}

	return name
}

// GetValidity checks if the ecosystem is a valid OSV ecosystem value. Returns nil if valid, error otherwise.
func (p Parsed) GetValidity() error {
	if p.IsEmpty() {
		return nil
	}

	// Missing ecosystems here would be caught by the "exhaustive" linter
	//exhaustive:enforce
	switch p.Ecosystem {
	case osvconstants.EcosystemAlmaLinux,
		osvconstants.EcosystemAlpaquita,
		osvconstants.EcosystemAlpine,
		osvconstants.EcosystemAndroid,
		osvconstants.EcosystemAzureLinux,
		osvconstants.EcosystemBellSoftHardenedContainers,
		osvconstants.EcosystemBioconductor,
		osvconstants.EcosystemBitnami,
		osvconstants.EcosystemChainguard,
		osvconstants.EcosystemCleanStart,
		osvconstants.EcosystemConanCenter,
		osvconstants.EcosystemCRAN,
		osvconstants.EcosystemCratesIO,
		osvconstants.EcosystemDebian,
		osvconstants.EcosystemDockerHardenedImages,
		osvconstants.EcosystemEcho,
		osvconstants.EcosystemFreeBSD,
		osvconstants.EcosystemGHC,
		osvconstants.EcosystemGitHubActions,
		osvconstants.EcosystemGo,
		osvconstants.EcosystemHackage,
		osvconstants.EcosystemHex,
		osvconstants.EcosystemJulia,
		osvconstants.EcosystemKubernetes,
		osvconstants.EcosystemLinux,
		osvconstants.EcosystemMageia,
		osvconstants.EcosystemMaven,
		osvconstants.EcosystemMinimOS,
		osvconstants.EcosystemNPM,
		osvconstants.EcosystemNuGet,
		osvconstants.EcosystemOpam,
		osvconstants.EcosystemOpenEuler,
		osvconstants.EcosystemOpenSUSE,
		osvconstants.EcosystemOSSFuzz,
		osvconstants.EcosystemPackagist,
		osvconstants.EcosystemPhotonOS,
		osvconstants.EcosystemPub,
		osvconstants.EcosystemPyPI,
		osvconstants.EcosystemRedHat,
		osvconstants.EcosystemRockyLinux,
		osvconstants.EcosystemRoot,
		osvconstants.EcosystemRubyGems,
		osvconstants.EcosystemSUSE,
		osvconstants.EcosystemSwiftURL,
		osvconstants.EcosystemTuxCare,
		osvconstants.EcosystemUbuntu,
		osvconstants.EcosystemVSCode,
		osvconstants.EcosystemWolfi,
		// GIT is a pseudo ecosystem that can be used in queries, so should be considered valid.
		"GIT":

	default:
		return fmt.Errorf("base ecosystem does not exist in osvschema: %q", p.Ecosystem)
	}

	return nil
}

// MustParse parses a string into a constants.Ecosystem and an optional suffix specified with a ":"
// Panics if there is an invalid ecosystem
func MustParse(str string) Parsed {
	parsed, err := Parse(str)
	if err != nil {
		panic("Failed MustParse: " + err.Error())
	}

	return parsed
}

// Parse parses a string into a constants.Ecosystem and an optional suffix specified with a ":"
func Parse(str string) (Parsed, error) {
	// Special case to return an empty ecosystem if str is empty
	// This is not considered an error.
	if str == "" {
		return Parsed{}, nil
	}

	// We will also add a check for whether the ecosystem is valid to have a suffix here.
	// And return an error if not.
	ecosystem, suffix, _ := strings.Cut(str, ":")

	result := Parsed{osvconstants.Ecosystem(ecosystem), suffix}

	return result, result.GetValidity()
}

// FromEcosystem creates a Parsed struct from an osvschema.Ecosystem.
func FromEcosystem(ecosystem osvconstants.Ecosystem) Parsed {
	return Parsed{Ecosystem: ecosystem}
}
