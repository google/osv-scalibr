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

package regosversion

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/standalone/windows/common/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/testing/mockregistry"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name    string
		reg     *mockregistry.Registry
		want    []*extractor.Package
		wantErr bool
	}{
		{
			name: "newerKnownWindows_returnsFullVersion",
			reg: mockregistry.New(map[string]mockregistry.Key{
				`HKLM\` + regVersionPath: {
					Values: map[string]mockregistry.Value{
						"CurrentMajorVersionNumber": {DataString: "10"},
						"CurrentMinorVersionNumber": {DataString: "0"},
						"CurrentBuildNumber":        {DataString: "22000"},
						"UBR":                       {DataString: "1234"},
						"InstallationType":          {DataString: "client"},
					},
				},
			}),
			want: []*extractor.Package{
				{
					Name:     "windows_11:21H2",
					Version:  "10.0.22000.1234",
					PURLType: "windows",
					Metadata: &metadata.OSVersion{
						Product:     "windows_11:21H2",
						FullVersion: "10.0.22000.1234",
					},
				},
			},
		},
		{
			name: "newerUnknownWindows_returnsFullVersion",
			reg: mockregistry.New(map[string]mockregistry.Key{
				`HKLM\` + regVersionPath: {
					Values: map[string]mockregistry.Value{
						"CurrentMajorVersionNumber": {DataString: "10"},
						"CurrentMinorVersionNumber": {DataString: "0"},
						"CurrentBuildNumber":        {DataString: "12345"},
						"UBR":                       {DataString: "1234"},
						"InstallationType":          {DataString: "client"},
					},
				},
			}),
			want: []*extractor.Package{
				{
					Name:     "unknownWindows",
					Version:  "10.0.12345.1234",
					PURLType: "windows",
					Metadata: &metadata.OSVersion{
						Product:     "unknownWindows",
						FullVersion: "10.0.12345.1234",
					},
				},
			},
		},
		{
			name: "olderKnownWindows_returnsFullVersion",
			reg: mockregistry.New(map[string]mockregistry.Key{
				`HKLM\` + regVersionPath: {
					Values: map[string]mockregistry.Value{
						"CurrentVersion":     {DataString: "5.1"},
						"CurrentBuildNumber": {DataString: "2600"},
						"BuildLabEx":         {DataString: "5678.1234"},
						"InstallationType":   {DataString: "client"},
					},
				},
			}),
			want: []*extractor.Package{
				{
					Name:     "windows_xp",
					Version:  "5.1.2600.1234",
					PURLType: "windows",
					Metadata: &metadata.OSVersion{
						Product:     "windows_xp",
						FullVersion: "5.1.2600.1234",
					},
				},
			},
		},
		{
			name: "olderUnknownWindows_returnsFullVersion",
			reg: mockregistry.New(map[string]mockregistry.Key{
				`HKLM\` + regVersionPath: {
					Values: map[string]mockregistry.Value{
						"CurrentVersion":     {DataString: "5.1"},
						"CurrentBuildNumber": {DataString: "1234"},
						"BuildLabEx":         {DataString: "5678.1234"},
						"InstallationType":   {DataString: "client"},
					},
				},
			}),
			want: []*extractor.Package{
				{
					Name:     "unknownWindows",
					Version:  "5.1.1234.1234",
					PURLType: "windows",
					Metadata: &metadata.OSVersion{
						Product:     "unknownWindows",
						FullVersion: "5.1.1234.1234",
					},
				},
			},
		},
		{
			name: "installPendingRollupFix_setsHighestPendingVersion",
			reg: mockregistry.New(map[string]mockregistry.Key{
				`HKLM\` + regVersionPath: {
					Values: map[string]mockregistry.Value{
						"CurrentMajorVersionNumber": {DataString: "10"},
						"CurrentMinorVersionNumber": {DataString: "0"},
						"CurrentBuildNumber":        {DataString: "22000"},
						"UBR":                       {DataString: "1234"},
						"InstallationType":          {DataString: "client"},
					},
				},
				`HKLM\` + regPackagesRoot: {
					Subkeys: map[string]mockregistry.Key{
						// Lower InstallPending UBR ensures highest pending UBR wins.
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1300.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
								"Visibility":   {DataString: "1"},
							},
						},
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1455.1.12": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
								"Visibility":   {DataString: "1"},
							},
						},
						// Superseded (80 / 0x50) and Staged (64 / 0x40) must not be treated as InstallPending.
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1500.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "80"},
								"Visibility":   {DataString: "1"},
							},
						},
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1550.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "64"},
								"Visibility":   {DataString: "1"},
							},
						},
						// Non-LCU Package_for_KB* (e.g. WinRE/SSU) with higher revision must be ignored.
						"Package_for_KB5034441~31bf3856ad364e35~amd64~~22000.9998.1.3": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
								"Visibility":   {DataString: "1"},
							},
						},
						// Already installed (112) must not be treated as pending.
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1600.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "112"},
								"Visibility":   {DataString: "1"},
							},
						},
						// Non-OS component package must be ignored.
						"Package_for_DotNetRollup~31bf3856ad364e35~amd64~~22000.9999.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
								"Visibility":   {DataString: "1"},
							},
						},
						// Mismatched OS build must be ignored.
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.9999.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
								"Visibility":   {DataString: "1"},
							},
						},
					},
				},
			}),
			want: []*extractor.Package{
				{
					Name:     "windows_11:21H2",
					Version:  "10.0.22000.1234",
					PURLType: "windows",
					Metadata: &metadata.OSVersion{
						Product:        "windows_11:21H2",
						FullVersion:    "10.0.22000.1234",
						PendingVersion: "10.0.22000.1455",
					},
				},
			},
		},
		{
			name: "windows11_23H2_enablementBuildMatchesBaseBuild22621",
			reg: mockregistry.New(map[string]mockregistry.Key{
				`HKLM\` + regVersionPath: {
					Values: map[string]mockregistry.Value{
						"CurrentMajorVersionNumber": {DataString: "10"},
						"CurrentMinorVersionNumber": {DataString: "0"},
						"CurrentBuildNumber":        {DataString: "22631"},
						"UBR":                       {DataString: "4317"},
						"InstallationType":          {DataString: "Client"},
					},
				},
				`HKLM\` + regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.4602.1.15`: {
					Values: map[string]mockregistry.Value{
						"CurrentState": {DataString: "96"},
						"Visibility":   {DataString: "1"},
					},
				},
			}),
			want: []*extractor.Package{
				{
					Name:     "windows_11:23H2",
					Version:  "10.0.22631.4317",
					PURLType: "windows",
					Metadata: &metadata.OSVersion{
						Product:        "windows_11:23H2",
						FullVersion:    "10.0.22631.4317",
						PendingVersion: "10.0.22631.4602",
					},
				},
			},
		},
		{
			name: "windows10_22H2_enablementBuildMatchesBaseBuild19041",
			reg: mockregistry.New(map[string]mockregistry.Key{
				`HKLM\` + regVersionPath: {
					Values: map[string]mockregistry.Value{
						"CurrentMajorVersionNumber": {DataString: "10"},
						"CurrentMinorVersionNumber": {DataString: "0"},
						"CurrentBuildNumber":        {DataString: "19045"},
						"UBR":                       {DataString: "5011"},
						"InstallationType":          {DataString: "Client"},
					},
				},
				`HKLM\` + regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.5129.1.12`: {
					Values: map[string]mockregistry.Value{
						"CurrentState": {DataString: "96"},
						"Visibility":   {DataString: "1"},
					},
				},
			}),
			want: []*extractor.Package{
				{
					Name:     "windows_10:22H2",
					Version:  "10.0.19045.5011",
					PURLType: "windows",
					Metadata: &metadata.OSVersion{
						Product:        "windows_10:22H2",
						FullVersion:    "10.0.19045.5011",
						PendingVersion: "10.0.19045.5129",
					},
				},
			},
		},
		{
			name: "windows11_26H2_enablementBuildMatchesBaseBuild26100",
			reg: mockregistry.New(map[string]mockregistry.Key{
				`HKLM\` + regVersionPath: {
					Values: map[string]mockregistry.Value{
						"CurrentMajorVersionNumber": {DataString: "10"},
						"CurrentMinorVersionNumber": {DataString: "0"},
						"CurrentBuildNumber":        {DataString: "26300"},
						"UBR":                       {DataString: "10251"},
						"InstallationType":          {DataString: "Client"},
					},
				},
				`HKLM\` + regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.10500.1.1`: {
					Values: map[string]mockregistry.Value{
						"CurrentState": {DataString: "96"},
						"Visibility":   {DataString: "1"},
					},
				},
			}),
			want: []*extractor.Package{
				{
					Name:     "unknownWindows",
					Version:  "10.0.26300.10251",
					PURLType: "windows",
					Metadata: &metadata.OSVersion{
						Product:        "unknownWindows",
						FullVersion:    "10.0.26300.10251",
						PendingVersion: "10.0.26300.10500",
					},
				},
			},
		},
		{
			name: "ignored_pending_candidates_leave_pending_version_empty",
			reg: mockregistry.New(map[string]mockregistry.Key{
				`HKLM\` + regVersionPath: {
					Values: map[string]mockregistry.Value{
						"CurrentMajorVersionNumber": {DataString: "10"},
						"CurrentMinorVersionNumber": {DataString: "0"},
						"CurrentBuildNumber":        {DataString: "22000"},
						"UBR":                       {DataString: "1234"},
						"InstallationType":          {DataString: "Client"},
					},
				},
				`HKLM\` + regPackagesRoot: {
					Subkeys: map[string]mockregistry.Key{
						// Trailing tilde without a version suffix.
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~": {},
						// Non-numeric UBR in version suffix.
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.invalid.1.1": {},
						// Overflowing UBR (ParseUint returns MaxUint64 with ErrRange).
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.999999999999999999999.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
								"Visibility":   {DataString: "1"},
							},
						},
						// Listed subkey that cannot be opened.
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1455.1.1": {
							OpenErr: errors.New("access denied"),
						},
						// InstallPending packages at or below the running UBR (1234).
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1200.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
								"Visibility":   {DataString: "1"},
							},
						},
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1234.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
								"Visibility":   {DataString: "1"},
							},
						},
						// Hidden (Visibility != 1) InstallPending package.
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1500.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
								"Visibility":   {DataString: "2"},
							},
						},
						// InstallPending package missing Visibility.
						"Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1600.1.1": {
							Values: map[string]mockregistry.Value{
								"CurrentState": {DataString: "96"},
							},
						},
					},
				},
			}),
			want: []*extractor.Package{
				{
					Name:     "windows_11:21H2",
					Version:  "10.0.22000.1234",
					PURLType: "windows",
					Metadata: &metadata.OSVersion{
						Product:     "windows_11:21H2",
						FullVersion: "10.0.22000.1234",
					},
				},
			},
		},
		{
			name:    "emptyRegistry_returnsError",
			reg:     &mockregistry.Registry{},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := &Extractor{Opener: mockregistry.NewOpener(tc.reg)}
			got, err := e.Extract(t.Context(), nil)
			if tc.wantErr != (err != nil) {
				t.Fatalf("Extract() returned an unexpected error: %v", err)
			}

			if tc.wantErr == true {
				return
			}

			if diff := cmp.Diff(inventory.Inventory{Packages: tc.want}, got); diff != "" {
				t.Errorf("Extract() returned an unexpected diff (-want +got): %v", diff)
			}
		})
	}
}
