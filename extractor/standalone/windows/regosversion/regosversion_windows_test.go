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
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/google/osv-scalibr/common/windows/registry"
	"github.com/google/osv-scalibr/extractor"
	"github.com/google/osv-scalibr/extractor/standalone/windows/common/metadata"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/testing/mockregistry"
)

func TestExtract(t *testing.T) {
	tests := []struct {
		name    string
		reg     *mockregistry.MockRegistry
		want    []*extractor.Package
		wantErr bool
	}{
		{
			name: "newerKnownWindows_returnsFullVersion",
			reg: &mockregistry.MockRegistry{
				Keys: map[string]registry.Key{
					regVersionPath: &mockregistry.MockKey{
						KName: "CurrentVersion",
						KValues: []registry.Value{
							&mockregistry.MockValue{
								VName:       "CurrentMajorVersionNumber",
								VDataString: "10",
							},
							&mockregistry.MockValue{
								VName:       "CurrentMinorVersionNumber",
								VDataString: "0",
							},
							&mockregistry.MockValue{
								VName:       "CurrentBuildNumber",
								VDataString: "22000",
							},
							&mockregistry.MockValue{
								VName:       "UBR",
								VDataString: "1234",
							},
							&mockregistry.MockValue{
								VName:       "InstallationType",
								VDataString: "client",
							},
						},
					},
				},
			},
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
			reg: &mockregistry.MockRegistry{
				Keys: map[string]registry.Key{
					regVersionPath: &mockregistry.MockKey{
						KName: "CurrentVersion",
						KValues: []registry.Value{
							&mockregistry.MockValue{
								VName:       "CurrentMajorVersionNumber",
								VDataString: "10",
							},
							&mockregistry.MockValue{
								VName:       "CurrentMinorVersionNumber",
								VDataString: "0",
							},
							&mockregistry.MockValue{
								VName:       "CurrentBuildNumber",
								VDataString: "12345",
							},
							&mockregistry.MockValue{
								VName:       "UBR",
								VDataString: "1234",
							},
							&mockregistry.MockValue{
								VName:       "InstallationType",
								VDataString: "client",
							},
						},
					},
				},
			},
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
			reg: &mockregistry.MockRegistry{
				Keys: map[string]registry.Key{
					regVersionPath: &mockregistry.MockKey{
						KName: "CurrentVersion",
						KValues: []registry.Value{
							&mockregistry.MockValue{
								VName:       "CurrentVersion",
								VDataString: "5.1",
							},
							&mockregistry.MockValue{
								VName:       "CurrentBuildNumber",
								VDataString: "2600",
							},
							&mockregistry.MockValue{
								VName:       "BuildLabEx",
								VDataString: "5678.1234",
							},
							&mockregistry.MockValue{
								VName:       "InstallationType",
								VDataString: "client",
							},
						},
					},
				},
			},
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
			reg: &mockregistry.MockRegistry{
				Keys: map[string]registry.Key{
					regVersionPath: &mockregistry.MockKey{
						KName: "CurrentVersion",
						KValues: []registry.Value{
							&mockregistry.MockValue{
								VName:       "CurrentVersion",
								VDataString: "5.1",
							},
							&mockregistry.MockValue{
								VName:       "CurrentBuildNumber",
								VDataString: "1234",
							},
							&mockregistry.MockValue{
								VName:       "BuildLabEx",
								VDataString: "5678.1234",
							},
							&mockregistry.MockValue{
								VName:       "InstallationType",
								VDataString: "client",
							},
						},
					},
				},
			},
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
			reg: &mockregistry.MockRegistry{
				Keys: map[string]registry.Key{
					regVersionPath: &mockregistry.MockKey{
						KName: "CurrentVersion",
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentMajorVersionNumber", VDataString: "10"},
							&mockregistry.MockValue{VName: "CurrentMinorVersionNumber", VDataString: "0"},
							&mockregistry.MockValue{VName: "CurrentBuildNumber", VDataString: "22000"},
							&mockregistry.MockValue{VName: "UBR", VDataString: "1234"},
							&mockregistry.MockValue{VName: "InstallationType", VDataString: "client"},
						},
					},
					regPackagesRoot: &mockregistry.MockKey{
						KName: "Packages",
						KSubkeys: []registry.Key{
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1300.1.1"},
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1455.1.12"},
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1500.1.1"},
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1550.1.1"},
							&mockregistry.MockKey{KName: "Package_for_KB5034441~31bf3856ad364e35~amd64~~22000.9998.1.3"},
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1600.1.1"},
							&mockregistry.MockKey{KName: "Package_for_DotNetRollup~31bf3856ad364e35~amd64~~22000.9999.1.1"},
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.9999.1.1"},
						},
					},
					// Lower InstallPending UBR ensures highest pending UBR wins.
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1300.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1455.1.12`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					// Superseded (80 / 0x50) and Staged (64 / 0x40) must not be treated as InstallPending.
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1500.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "80"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1550.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "64"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					// Non-LCU Package_for_KB* (e.g. WinRE/SSU) with higher revision must be ignored.
					regPackagesRoot + `\Package_for_KB5034441~31bf3856ad364e35~amd64~~22000.9998.1.3`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					// Already installed (112) must not be treated as pending.
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1600.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "112"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					// Non-OS component package must be ignored.
					regPackagesRoot + `\Package_for_DotNetRollup~31bf3856ad364e35~amd64~~22000.9999.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					// Mismatched OS build must be ignored.
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.9999.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
				},
			},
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
			reg: &mockregistry.MockRegistry{
				Keys: map[string]registry.Key{
					regVersionPath: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentMajorVersionNumber", VDataString: "10"},
							&mockregistry.MockValue{VName: "CurrentMinorVersionNumber", VDataString: "0"},
							&mockregistry.MockValue{VName: "CurrentBuildNumber", VDataString: "22631"},
							&mockregistry.MockValue{VName: "UBR", VDataString: "4317"},
							&mockregistry.MockValue{VName: "InstallationType", VDataString: "Client"},
						},
					},
					regPackagesRoot: &mockregistry.MockKey{
						KName: "Packages",
						KSubkeys: []registry.Key{
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.4602.1.15"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22621.4602.1.15`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
				},
			},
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
			reg: &mockregistry.MockRegistry{
				Keys: map[string]registry.Key{
					regVersionPath: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentMajorVersionNumber", VDataString: "10"},
							&mockregistry.MockValue{VName: "CurrentMinorVersionNumber", VDataString: "0"},
							&mockregistry.MockValue{VName: "CurrentBuildNumber", VDataString: "19045"},
							&mockregistry.MockValue{VName: "UBR", VDataString: "5011"},
							&mockregistry.MockValue{VName: "InstallationType", VDataString: "Client"},
						},
					},
					regPackagesRoot: &mockregistry.MockKey{
						KName: "Packages",
						KSubkeys: []registry.Key{
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.5129.1.12"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~19041.5129.1.12`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
				},
			},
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
			reg: &mockregistry.MockRegistry{
				Keys: map[string]registry.Key{
					regVersionPath: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentMajorVersionNumber", VDataString: "10"},
							&mockregistry.MockValue{VName: "CurrentMinorVersionNumber", VDataString: "0"},
							&mockregistry.MockValue{VName: "CurrentBuildNumber", VDataString: "26300"},
							&mockregistry.MockValue{VName: "UBR", VDataString: "10251"},
							&mockregistry.MockValue{VName: "InstallationType", VDataString: "Client"},
						},
					},
					regPackagesRoot: &mockregistry.MockKey{
						KName: "Packages",
						KSubkeys: []registry.Key{
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.10500.1.1"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.10500.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
				},
			},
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
			reg: &mockregistry.MockRegistry{
				Keys: map[string]registry.Key{
					regVersionPath: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentMajorVersionNumber", VDataString: "10"},
							&mockregistry.MockValue{VName: "CurrentMinorVersionNumber", VDataString: "0"},
							&mockregistry.MockValue{VName: "CurrentBuildNumber", VDataString: "22000"},
							&mockregistry.MockValue{VName: "UBR", VDataString: "1234"},
							&mockregistry.MockValue{VName: "InstallationType", VDataString: "Client"},
						},
					},
					regPackagesRoot: &mockregistry.MockKey{
						KName: "Packages",
						KSubkeys: []registry.Key{
							// Trailing tilde without a version suffix.
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~"},
							// Non-numeric UBR in version suffix.
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.invalid.1.1"},
							// Overflowing UBR (ParseUint returns MaxUint64 with ErrRange).
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.999999999999999999999.1.1"},
							// Listed subkey that cannot be opened.
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1455.1.1"},
							// InstallPending packages at or below the running UBR (1234).
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1200.1.1"},
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1234.1.1"},
							// Hidden (Visibility != 1) InstallPending package.
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1500.1.1"},
							// InstallPending package missing Visibility.
							&mockregistry.MockKey{KName: "Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1600.1.1"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.999999999999999999999.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1200.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1234.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "1"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1500.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
							&mockregistry.MockValue{VName: "Visibility", VDataString: "2"},
						},
					},
					regPackagesRoot + `\Package_for_RollupFix~31bf3856ad364e35~amd64~~22000.1600.1.1`: &mockregistry.MockKey{
						KValues: []registry.Value{
							&mockregistry.MockValue{VName: "CurrentState", VDataString: "96"},
						},
					},
				},
			},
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
			reg:     &mockregistry.MockRegistry{},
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
