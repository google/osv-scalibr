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

package mockregistry

import (
	"errors"
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestOpenerReturnsConfiguredRegistry(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Software`: {},
	})
	o := NewOpener(reg)

	got, err := o.Open()
	if err != nil {
		t.Fatalf("Open() returned unexpected error: %v", err)
	}
	if got != reg {
		t.Errorf("Open() = %p, want %p", got, reg)
	}
}

func TestOpenerReturnsConfiguredError(t *testing.T) {
	wantErr := errors.New("open failed")
	o := &Opener{Err: wantErr}

	got, err := o.Open()
	if !errors.Is(err, wantErr) {
		t.Fatalf("Open() error = %v, want %v", err, wantErr)
	}
	if got != nil {
		t.Errorf("Open() = %v, want nil", got)
	}
}

func TestOpenerZeroValueOpensEmptyRegistry(t *testing.T) {
	o := &Opener{}

	reg, err := o.Open()
	if err != nil {
		t.Fatalf("Open() returned unexpected error: %v", err)
	}
	if _, err := reg.OpenKey("HKLM", ""); !errors.Is(err, errFailedToOpenKey) {
		t.Errorf("OpenKey(%q, %q) error = %v, want %v", "HKLM", "", err, errFailedToOpenKey)
	}
}

func TestOpenKeyFlatPathSynthesizesParents(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Software\Vendor\App`: {
			ClassName: "app-class",
			Values: map[string]Value{
				"Version": {DataString: "1.2.3"},
			},
		},
	})
	if err := reg.Close(); err != nil {
		t.Fatalf("Close() returned unexpected error: %v", err)
	}

	parent, err := reg.OpenKey("HKLM", `Software\Vendor`)
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", `Software\Vendor`, err)
	}
	if err := parent.Close(); err != nil {
		t.Fatalf("parent.Close() returned unexpected error: %v", err)
	}

	gotNames, err := parent.SubkeyNames()
	if err != nil {
		t.Fatalf("parent.SubkeyNames() failed: %v", err)
	}
	if diff := cmp.Diff([]string{"App"}, gotNames); diff != "" {
		t.Errorf("parent.SubkeyNames() diff (-want +got):\n%s", diff)
	}

	subkeys, err := parent.Subkeys()
	if err != nil {
		t.Fatalf("parent.Subkeys() failed: %v", err)
	}
	if len(subkeys) != 1 {
		t.Fatalf("len(parent.Subkeys()) = %d, want 1", len(subkeys))
	}
	gotVer, err := subkeys[0].ValueString("Version")
	if err != nil || gotVer != "1.2.3" {
		t.Errorf("subkeys[0].ValueString(%q) = (%q, %v), want (%q, nil)", "Version", gotVer, err, "1.2.3")
	}
	gotClass, err := subkeys[0].ClassName()
	if err != nil || string(gotClass) != "app-class" {
		t.Errorf("subkeys[0].ClassName() = (%q, %v), want (%q, nil)", gotClass, err, "app-class")
	}

	opened, err := reg.OpenKey("HKLM", `Software\Vendor\App`)
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", `Software\Vendor\App`, err)
	}
	openedVer, err := opened.ValueString("Version")
	if err != nil || openedVer != "1.2.3" {
		t.Errorf("opened.ValueString(%q) = (%q, %v), want (%q, nil)", "Version", openedVer, err, "1.2.3")
	}
}

func TestOpenKeyNestedSubkeys(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\ControlSet001\Control\Lsa`: {
			Subkeys: map[string]Key{
				"JD":    {ClassName: "jd"},
				"Skew1": {ClassName: "skew"},
			},
		},
	})

	jd, err := reg.OpenKey("HKLM", `ControlSet001\Control\Lsa\JD`)
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", `ControlSet001\Control\Lsa\JD`, err)
	}
	gotClass, err := jd.ClassName()
	if err != nil || string(gotClass) != "jd" {
		t.Errorf("jd.ClassName() = (%q, %v), want (%q, nil)", gotClass, err, "jd")
	}
}

func TestOpenKeyOverlappingFlatAndNestedSpecsMerge(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Software\Vendor`: {
			ClassName: "vendor-class",
			Values: map[string]Value{
				"Owner": {DataString: "acme"},
			},
			Subkeys: map[string]Key{
				"App": {
					Values: map[string]Value{
						"FromNested": {DataString: "yes"},
					},
				},
			},
		},
		`HKLM\Software\Vendor\App`: {
			ClassName: "app-class",
			Values: map[string]Value{
				"FromFlat": {DataString: "yes"},
			},
		},
	})

	vendor, err := reg.OpenKey("HKLM", `Software\Vendor`)
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", `Software\Vendor`, err)
	}
	if owner, err := vendor.ValueString("Owner"); err != nil || owner != "acme" {
		t.Errorf("vendor.ValueString(%q) = (%q, %v), want (%q, nil)", "Owner", owner, err, "acme")
	}
	if cls, err := vendor.ClassName(); err != nil || string(cls) != "vendor-class" {
		t.Errorf("vendor.ClassName() = (%q, %v), want (%q, nil)", cls, err, "vendor-class")
	}

	app, err := reg.OpenKey("HKLM", `Software\Vendor\App`)
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", `Software\Vendor\App`, err)
	}
	for _, valName := range []string{"FromNested", "FromFlat"} {
		if got, err := app.ValueString(valName); err != nil || got != "yes" {
			t.Errorf("app.ValueString(%q) = (%q, %v), want (%q, nil)", valName, got, err, "yes")
		}
	}
	if cls, err := app.ClassName(); err != nil || string(cls) != "app-class" {
		t.Errorf("app.ClassName() = (%q, %v), want (%q, nil)", cls, err, "app-class")
	}
}

func TestOpenKeyHivesAreIsolated(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Shared`: {
			Values: map[string]Value{"Source": {DataString: "hklm"}},
		},
		`HKU\Shared`: {
			Values: map[string]Value{"Source": {DataString: "hku"}},
		},
	})

	hkuRoot, err := reg.OpenKey("HKU", "")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKU", "", err)
	}
	gotNames, err := hkuRoot.SubkeyNames()
	if err != nil {
		t.Fatalf("hkuRoot.SubkeyNames() failed: %v", err)
	}
	if diff := cmp.Diff([]string{"Shared"}, gotNames); diff != "" {
		t.Errorf("hkuRoot.SubkeyNames() diff (-want +got):\n%s", diff)
	}

	for hive, want := range map[string]string{"HKLM": "hklm", "HKU": "hku"} {
		k, err := reg.OpenKey(hive, "Shared")
		if err != nil {
			t.Fatalf("OpenKey(%q, %q) failed: %v", hive, "Shared", err)
		}
		got, err := k.ValueString("Source")
		if err != nil || got != want {
			t.Errorf("(%q, Shared).ValueString(%q) = (%q, %v), want (%q, nil)", hive, "Source", got, err, want)
		}
	}
}

func TestOpenKeyEmptyHiveAndRootPath(t *testing.T) {
	reg := New(map[string]Key{
		"": {
			Values: map[string]Value{"RootVal": {DataString: "ok"}},
		},
	})

	root, err := reg.OpenKey("", "")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "", "", err)
	}
	got, err := root.ValueString("RootVal")
	if err != nil || got != "ok" {
		t.Errorf("root.ValueString(%q) = (%q, %v), want (%q, nil)", "RootVal", got, err, "ok")
	}
}

func TestOpenKeyEmptyRegistriesReturnError(t *testing.T) {
	cases := []struct {
		name string
		reg  *Registry
	}{
		{name: "new_nil", reg: New(nil)},
		{name: "new_empty_map", reg: New(map[string]Key{})},
		{name: "zero_value", reg: &Registry{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, target := range []struct{ hive, path string }{
				{"HKLM", ""},
				{"HKLM", "foo"},
				{"", ""},
			} {
				if _, err := tc.reg.OpenKey(target.hive, target.path); !errors.Is(err, errFailedToOpenKey) {
					t.Errorf("OpenKey(%q, %q) error = %v, want %v", target.hive, target.path, err, errFailedToOpenKey)
				}
			}
		})
	}
}

func TestOpenKeyCaseInsensitiveLookupPreservesCasing(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Software\MyApp`: {},
	})

	sw, err := reg.OpenKey("hklm", "software")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "hklm", "software", err)
	}
	if got := sw.Name(); got != "Software" {
		t.Errorf("sw.Name() = %q, want %q", got, "Software")
	}
	gotNames, err := sw.SubkeyNames()
	if err != nil {
		t.Fatalf("sw.SubkeyNames() failed: %v", err)
	}
	if diff := cmp.Diff([]string{"MyApp"}, gotNames); diff != "" {
		t.Errorf("sw.SubkeyNames() diff (-want +got):\n%s", diff)
	}

	app, err := reg.OpenKey("hklm", `SOFTWARE\myapp`)
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "hklm", `SOFTWARE\myapp`, err)
	}
	if got := app.Name(); got != "MyApp" {
		t.Errorf("app.Name() = %q, want %q", got, "MyApp")
	}
}

func TestOpenKeyNormalizesBackslashesAndPreservesForwardSlashes(t *testing.T) {
	reg := New(map[string]Key{
		`\\HKLM\\Software\\a/b\\`: {},
	})

	k, err := reg.OpenKey("HKLM", `\Software\\a/b\`)
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", `\Software\\a/b\`, err)
	}
	if got := k.Name(); got != "a/b" {
		t.Errorf("k.Name() = %q, want %q", got, "a/b")
	}
}

func TestAddKeyIncrementallyOnZeroValue(t *testing.T) {
	var reg Registry
	reg.AddKey("HKLM", `Software\Vendor`, Key{
		Values: map[string]Value{"First": {DataString: "1"}},
	})
	reg.AddKey("HKLM", `Software\Vendor`, Key{
		Values: map[string]Value{"Second": {DataString: "2"}},
	})

	k, err := reg.OpenKey("HKLM", `Software\Vendor`)
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", `Software\Vendor`, err)
	}
	for name, want := range map[string]string{"First": "1", "Second": "2"} {
		got, err := k.ValueString(name)
		if err != nil || got != want {
			t.Errorf("k.ValueString(%q) = (%q, %v), want (%q, nil)", name, got, err, want)
		}
	}
}

func TestOpenKeyOpenErrKeepsKeyListedInParent(t *testing.T) {
	wantErr := errors.New("access denied")
	reg := New(map[string]Key{
		`HKLM\Packages`: {
			Subkeys: map[string]Key{
				"Locked": {OpenErr: wantErr},
				"Open":   {},
			},
		},
	})

	parent, err := reg.OpenKey("HKLM", "Packages")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", "Packages", err)
	}
	gotNames, err := parent.SubkeyNames()
	if err != nil {
		t.Fatalf("parent.SubkeyNames() failed: %v", err)
	}
	if diff := cmp.Diff([]string{"Locked", "Open"}, gotNames); diff != "" {
		t.Errorf("parent.SubkeyNames() diff (-want +got):\n%s", diff)
	}
	subkeys, err := parent.Subkeys()
	if err != nil {
		t.Fatalf("parent.Subkeys() failed: %v", err)
	}
	if len(subkeys) != 2 || subkeys[0].Name() != "Locked" || subkeys[1].Name() != "Open" {
		t.Errorf("parent.Subkeys() = %v, want [Locked Open]", subkeys)
	}
	if _, err := reg.OpenKey("HKLM", `Packages\Locked`); !errors.Is(err, wantErr) {
		t.Errorf("OpenKey(%q, %q) error = %v, want %v", "HKLM", `Packages\Locked`, err, wantErr)
	}
}

func TestEnumerationsAreSortedLexicographically(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Root`: {
			Subkeys: map[string]Key{
				"c": {},
				"a": {},
				"b": {},
			},
			Values: map[string]Value{
				"z": {DataString: "3"},
				"x": {DataString: "1"},
				"y": {DataString: "2"},
			},
		},
	})

	k, err := reg.OpenKey("HKLM", "Root")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", "Root", err)
	}

	subkeyNames, err := k.SubkeyNames()
	if err != nil {
		t.Fatalf("k.SubkeyNames() failed: %v", err)
	}
	if diff := cmp.Diff([]string{"a", "b", "c"}, subkeyNames); diff != "" {
		t.Errorf("k.SubkeyNames() diff (-want +got):\n%s", diff)
	}

	subkeys, err := k.Subkeys()
	if err != nil {
		t.Fatalf("k.Subkeys() failed: %v", err)
	}
	var gotSubkeyOrder []string
	for _, sk := range subkeys {
		gotSubkeyOrder = append(gotSubkeyOrder, sk.Name())
	}
	if diff := cmp.Diff([]string{"a", "b", "c"}, gotSubkeyOrder); diff != "" {
		t.Errorf("k.Subkeys() order diff (-want +got):\n%s", diff)
	}

	values, err := k.Values()
	if err != nil {
		t.Fatalf("k.Values() failed: %v", err)
	}
	var gotValueOrder []string
	for _, v := range values {
		gotValueOrder = append(gotValueOrder, v.Name())
	}
	if diff := cmp.Diff([]string{"x", "y", "z"}, gotValueOrder); diff != "" {
		t.Errorf("k.Values() order diff (-want +got):\n%s", diff)
	}
}

func TestValueStringOnly(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Test`: {
			Values: map[string]Value{
				"StrOnly": {DataString: "hello"},
			},
		},
	})
	k, err := reg.OpenKey("HKLM", "Test")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", "Test", err)
	}

	gotStr, err := k.ValueString("StrOnly")
	if err != nil || gotStr != "hello" {
		t.Errorf("ValueString(%q) = (%q, %v), want (%q, nil)", "StrOnly", gotStr, err, "hello")
	}
	gotBytes, err := k.ValueBytes("StrOnly")
	if err != nil || string(gotBytes) != "hello" {
		t.Errorf("ValueBytes(%q) = (%q, %v), want (%q, nil)", "StrOnly", gotBytes, err, "hello")
	}
}

func TestValueBytesOnlyAndMutationIsolation(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Test`: {
			Values: map[string]Value{
				"BytesOnly":  {Data: []byte("raw")},
				"EmptyBytes": {Data: []byte{}},
			},
		},
	})
	k, err := reg.OpenKey("HKLM", "Test")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", "Test", err)
	}

	gotBytes, err := k.ValueBytes("BytesOnly")
	if err != nil || string(gotBytes) != "raw" {
		t.Fatalf("ValueBytes(%q) = (%q, %v), want (%q, nil)", "BytesOnly", gotBytes, err, "raw")
	}
	gotBytes[0] = 'X'

	gotAgain, err := k.ValueBytes("BytesOnly")
	if err != nil || string(gotAgain) != "raw" {
		t.Errorf("post-mutation ValueBytes(%q) = (%q, %v), want (%q, nil)", "BytesOnly", gotAgain, err, "raw")
	}
	gotStr, err := k.ValueString("BytesOnly")
	if err != nil || gotStr != "raw" {
		t.Errorf("ValueString(%q) = (%q, %v), want (%q, nil)", "BytesOnly", gotStr, err, "raw")
	}

	gotEmpty, err := k.ValueBytes("EmptyBytes")
	if err != nil || gotEmpty == nil || len(gotEmpty) != 0 {
		t.Errorf("ValueBytes(%q) = (%#v, %v), want ([]byte{}, nil)", "EmptyBytes", gotEmpty, err)
	}
}

func TestValueBothDataAndDataString(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Test`: {
			Values: map[string]Value{
				"Both": {Data: []byte{0x01, 0x02}, DataString: "two"},
			},
		},
	})
	k, err := reg.OpenKey("HKLM", "Test")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", "Test", err)
	}

	gotBytes, err := k.ValueBytes("Both")
	if err != nil {
		t.Fatalf("ValueBytes(%q) failed: %v", "Both", err)
	}
	if diff := cmp.Diff([]byte{0x01, 0x02}, gotBytes); diff != "" {
		t.Errorf("ValueBytes(%q) diff (-want +got):\n%s", "Both", diff)
	}
	gotStr, err := k.ValueString("Both")
	if err != nil || gotStr != "two" {
		t.Errorf("ValueString(%q) = (%q, %v), want (%q, nil)", "Both", gotStr, err, "two")
	}
}

func TestValueZero(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Test`: {
			Values: map[string]Value{
				"Zero": {},
			},
		},
	})
	k, err := reg.OpenKey("HKLM", "Test")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", "Test", err)
	}

	gotBytes, err := k.ValueBytes("Zero")
	if err != nil || gotBytes != nil {
		t.Errorf("ValueBytes(%q) = (%#v, %v), want (nil, nil)", "Zero", gotBytes, err)
	}
	gotStr, err := k.ValueString("Zero")
	if err != nil || gotStr != "" {
		t.Errorf("ValueString(%q) = (%q, %v), want (%q, nil)", "Zero", gotStr, err, "")
	}
}

func TestValueErrPropagates(t *testing.T) {
	wantValErr := errors.New("read error")
	reg := New(map[string]Key{
		`HKLM\Test`: {
			Values: map[string]Value{
				"WithErr": {Err: wantValErr},
			},
		},
	})
	k, err := reg.OpenKey("HKLM", "Test")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", "Test", err)
	}

	val, err := k.Value("WithErr")
	if err != nil {
		t.Fatalf("Value(%q) failed: %v", "WithErr", err)
	}
	if _, err := val.Data(); !errors.Is(err, wantValErr) {
		t.Errorf("val.Data() error = %v, want %v", err, wantValErr)
	}
	if _, err := val.DataString(); !errors.Is(err, wantValErr) {
		t.Errorf("val.DataString() error = %v, want %v", err, wantValErr)
	}
	if _, err := k.ValueBytes("WithErr"); !errors.Is(err, wantValErr) {
		t.Errorf("ValueBytes(%q) error = %v, want %v", "WithErr", err, wantValErr)
	}
	if _, err := k.ValueString("WithErr"); !errors.Is(err, wantValErr) {
		t.Errorf("ValueString(%q) error = %v, want %v", "WithErr", err, wantValErr)
	}
}

func TestValueMissingReturnsNotFound(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Test`: {},
	})
	k, err := reg.OpenKey("HKLM", "Test")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", "Test", err)
	}

	if _, err := k.Value("Missing"); !errors.Is(err, errValueNotFound) {
		t.Errorf("Value(%q) error = %v, want %v", "Missing", err, errValueNotFound)
	}
	if _, err := k.ValueBytes("Missing"); !errors.Is(err, errValueNotFound) {
		t.Errorf("ValueBytes(%q) error = %v, want %v", "Missing", err, errValueNotFound)
	}
	if _, err := k.ValueString("Missing"); !errors.Is(err, errValueNotFound) {
		t.Errorf("ValueString(%q) error = %v, want %v", "Missing", err, errValueNotFound)
	}
}

func TestClassNameMutationIsolation(t *testing.T) {
	reg := New(map[string]Key{
		`HKLM\Test`: {
			ClassName: "cls",
		},
	})
	k, err := reg.OpenKey("HKLM", "Test")
	if err != nil {
		t.Fatalf("OpenKey(%q, %q) failed: %v", "HKLM", "Test", err)
	}

	got, err := k.ClassName()
	if err != nil || string(got) != "cls" {
		t.Fatalf("ClassName() = (%q, %v), want (%q, nil)", got, err, "cls")
	}
	got[0] = 'X'

	gotAgain, err := k.ClassName()
	if err != nil || string(gotAgain) != "cls" {
		t.Errorf("post-mutation ClassName() = (%q, %v), want (%q, nil)", gotAgain, err, "cls")
	}
}
