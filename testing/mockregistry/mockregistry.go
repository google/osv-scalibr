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

// Package mockregistry provides a tree-based mock implementation of the registry.Registry interface.
package mockregistry

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/google/osv-scalibr/common/windows/registry"
)

var (
	errFailedToOpenKey = errors.New("failed to open key")
	errValueNotFound   = errors.New("value not found")
)

var (
	_ registry.Opener   = (*Opener)(nil)
	_ registry.Registry = (*Registry)(nil)
	_ registry.Key      = (*keyNode)(nil)
	_ registry.Value    = (*valueNode)(nil)
)

// Opener is an opener for the mock registry.
type Opener struct {
	Registry registry.Registry
	Err      error
}

// NewOpener creates a new Opener for the mock registry.
func NewOpener(reg registry.Registry) *Opener {
	return &Opener{Registry: reg}
}

// Open returns the mock registry, or Err if configured.
func (o *Opener) Open() (registry.Registry, error) {
	if o.Err != nil {
		return nil, o.Err
	}
	if o.Registry == nil {
		return New(nil), nil
	}
	return o.Registry, nil
}

// Key is a declarative specification of a mock registry key and its contents.
type Key struct {
	ClassName string
	Subkeys   map[string]Key
	Values    map[string]Value
	// OpenErr, if non-nil, is returned by Registry.OpenKey when opening this key,
	// while the key remains visible in its parent's SubkeyNames and Subkeys.
	OpenErr error
}

// Value is a declarative specification of a mock registry value.
type Value struct {
	Data       []byte
	DataString string
	// Err, if non-nil, is returned by Data and DataString.
	Err error
}

// Registry mocks registry access backed by an in-memory key tree.
// The zero value is a valid empty registry.
type Registry struct {
	root *keyNode
}

// New creates a new mock Registry populated from keys.
// Map keys are backslash-separated paths (for example, `HKLM\Software\Vendor`).
// Missing intermediate parent keys are created automatically.
func New(keys map[string]Key) *Registry {
	if len(keys) == 0 {
		return &Registry{}
	}
	r := &Registry{}
	root := r.ensureRoot()
	for _, path := range slices.Sorted(maps.Keys(keys)) {
		root.insertPath(path, keys[path])
	}
	return r
}

// AddKey inserts or merges key at the given hive and backslash-separated path.
// Missing intermediate parent keys are created automatically.
func (r *Registry) AddKey(hive, path string, key Key) {
	curr := r.ensureRoot()
	curr.exists = true
	if hive != "" {
		curr = curr.getOrCreateChild(hive)
	}
	curr.insertPath(path, key)
}

// OpenKey opens the requested registry key using case-insensitive hive and path matching.
func (r *Registry) OpenKey(hive, path string) (registry.Key, error) {
	if r == nil || r.root == nil || !r.root.exists {
		return nil, fmt.Errorf("%w: %q (hive %q)", errFailedToOpenKey, path, hive)
	}
	curr := r.root
	if hive != "" {
		next, ok := curr.subkeys[strings.ToLower(hive)]
		if !ok {
			return nil, fmt.Errorf("%w: %q (hive %q)", errFailedToOpenKey, path, hive)
		}
		curr = next
	}
	for _, part := range splitPath(path) {
		next, ok := curr.subkeys[strings.ToLower(part)]
		if !ok {
			return nil, fmt.Errorf("%w: %q (hive %q)", errFailedToOpenKey, path, hive)
		}
		curr = next
	}
	if curr.openErr != nil {
		return nil, curr.openErr
	}
	return curr, nil
}

// Close does nothing when mocking.
func (r *Registry) Close() error {
	return nil
}

func (r *Registry) ensureRoot() *keyNode {
	if r.root == nil {
		r.root = &keyNode{}
	}
	return r.root
}

type keyNode struct {
	name      string
	className string
	openErr   error
	exists    bool
	subkeys   map[string]*keyNode
	values    map[string]*valueNode
}

func (k *keyNode) Name() string {
	return k.name
}

func (k *keyNode) Close() error {
	return nil
}

func (k *keyNode) ClassName() ([]byte, error) {
	return []byte(k.className), nil
}

func (k *keyNode) SubkeyNames() ([]string, error) {
	if len(k.subkeys) == 0 {
		return nil, nil
	}
	names := make([]string, 0, len(k.subkeys))
	for _, child := range k.subkeys {
		names = append(names, child.name)
	}
	slices.Sort(names)
	return names, nil
}

func (k *keyNode) Subkeys() ([]registry.Key, error) {
	if len(k.subkeys) == 0 {
		return nil, nil
	}
	subkeys := make([]registry.Key, 0, len(k.subkeys))
	for _, child := range k.subkeys {
		subkeys = append(subkeys, child)
	}
	slices.SortFunc(subkeys, func(a, b registry.Key) int {
		return cmp.Compare(a.Name(), b.Name())
	})
	return subkeys, nil
}

func (k *keyNode) Value(name string) (registry.Value, error) {
	val, ok := k.values[name]
	if !ok {
		return nil, fmt.Errorf("%w: %q", errValueNotFound, name)
	}
	return val, nil
}

func (k *keyNode) ValueBytes(name string) ([]byte, error) {
	val, err := k.Value(name)
	if err != nil {
		return nil, err
	}
	return val.Data()
}

func (k *keyNode) ValueString(name string) (string, error) {
	val, err := k.Value(name)
	if err != nil {
		return "", err
	}
	return val.DataString()
}

func (k *keyNode) Values() ([]registry.Value, error) {
	if len(k.values) == 0 {
		return nil, nil
	}
	values := make([]registry.Value, 0, len(k.values))
	for _, val := range k.values {
		values = append(values, val)
	}
	slices.SortFunc(values, func(a, b registry.Value) int {
		return cmp.Compare(a.Name(), b.Name())
	})
	return values, nil
}

func (k *keyNode) insertPath(path string, spec Key) {
	k.exists = true
	curr := k
	for _, part := range splitPath(path) {
		curr = curr.getOrCreateChild(part)
	}
	curr.merge(spec)
}

func (k *keyNode) getOrCreateChild(name string) *keyNode {
	if k.subkeys == nil {
		k.subkeys = make(map[string]*keyNode)
	}
	lower := strings.ToLower(name)
	if child, ok := k.subkeys[lower]; ok {
		child.exists = true
		return child
	}
	child := &keyNode{name: name, exists: true}
	k.subkeys[lower] = child
	return child
}

func (k *keyNode) merge(spec Key) {
	k.exists = true
	if spec.ClassName != "" {
		k.className = spec.ClassName
	}
	if spec.OpenErr != nil {
		k.openErr = spec.OpenErr
	}
	if len(spec.Values) > 0 {
		if k.values == nil {
			k.values = make(map[string]*valueNode, len(spec.Values))
		}
		for name, val := range spec.Values {
			k.values[name] = &valueNode{
				name:       name,
				data:       slices.Clone(val.Data),
				dataString: val.DataString,
				err:        val.Err,
			}
		}
	}
	for _, subPath := range slices.Sorted(maps.Keys(spec.Subkeys)) {
		k.insertPath(subPath, spec.Subkeys[subPath])
	}
}

type valueNode struct {
	name       string
	data       []byte
	dataString string
	err        error
}

func (v *valueNode) Name() string {
	return v.name
}

func (v *valueNode) Data() ([]byte, error) {
	if v.err != nil {
		return nil, v.err
	}
	if v.data != nil {
		return slices.Clone(v.data), nil
	}
	if v.dataString != "" {
		return []byte(v.dataString), nil
	}
	return nil, nil
}

func (v *valueNode) DataString() (string, error) {
	if v.err != nil {
		return "", v.err
	}
	if v.dataString != "" {
		return v.dataString, nil
	}
	if len(v.data) > 0 {
		return string(v.data), nil
	}
	return "", nil
}

// splitPath splits a Windows registry path on backslashes only, since key names may contain '/'.
func splitPath(path string) []string {
	var parts []string
	for _, p := range strings.Split(path, `\`) {
		if p != "" {
			parts = append(parts, p)
		}
	}
	return parts
}
