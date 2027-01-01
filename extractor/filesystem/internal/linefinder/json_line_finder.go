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

// Package linefinder provides utility functions for finding package line numbers in manifest files.
package linefinder

import (
	"strconv"
	"strings"

	"github.com/tidwall/gjson"
)

// JSONLineFinder finds line numbers of JSON paths.
type JSONLineFinder struct {
	// json is the JSON being analyzed.
	json string
	// valid reports whether json is well-formed, which indexing relies on.
	valid bool
	// offsetFinder delegates the binary search.
	offsetFinder *OffsetFinder
	// children holds the members of each object or array looked into so far, by path.
	children map[string]map[string]member
}

// member is a value in an object or array.
type member struct {
	value gjson.Result
	// repeated reports whether the key appears again in the same object.
	repeated bool
}

// NewJSONLineFinder creates a new JSONLineFinder.
func NewJSONLineFinder(json []byte) *JSONLineFinder {
	return &JSONLineFinder{
		json:         string(json),
		valid:        gjson.ValidBytes(json),
		offsetFinder: NewOffsetFinder(json),
		children:     map[string]map[string]member{},
	}
}

// LineOf returns the line number of the given JSON path.
// If the path is not found or cannot be parsed, it returns 0.
func (f *JSONLineFinder) LineOf(path string) int {
	// Verify the path exists in the JSON.
	res := f.get(path)
	if !res.Exists() {
		return 0
	}
	// Binary search for the line.
	// `res.Index` is the raw byte offset, NOT the line number, so we need to do
	// a binary search on the line offsets and return the index of the matching offset.
	return f.offsetFinder.LineOfOffset(res.Index)
}

// get is gjson.Get, except that each object and array on a plain path of keys is
// only scanned once, rather than from the start on every call.
func (f *JSONLineFinder) get(path string) gjson.Result {
	dot, plain := lastSeparator(path)
	if !f.valid || !plain {
		return gjson.Get(f.json, path)
	}

	parent, key := "", path
	if dot >= 0 {
		parent, key = path[:dot], path[dot+1:]
	}

	members, ok := f.children[parent]
	if !ok {
		members = f.index(parent)
		f.children[parent] = members
	}
	if members == nil {
		return gjson.Get(f.json, path)
	}

	return members[unescape(key)].value
}

// index returns the members of the object or array at path, by key or position.
// It returns nil if the path goes through a repeated key, as gjson.Get then
// searches each of them.
func (f *JSONLineFinder) index(path string) map[string]member {
	var value gjson.Result
	if path == "" {
		value = gjson.Parse(f.json)
	} else {
		dot, plain := lastSeparator(path)
		if !plain {
			return nil
		}
		value = f.get(path)
		parent := ""
		if dot >= 0 {
			parent = path[:dot]
		}
		siblings := f.children[parent]
		if siblings == nil || siblings[unescape(path[dot+1:])].repeated {
			return nil
		}
	}

	members := map[string]member{}
	if !value.IsObject() && !value.IsArray() {
		return members
	}

	isArray, position := value.IsArray(), 0
	value.ForEach(func(k, v gjson.Result) bool {
		name := k.Str
		if isArray {
			name = strconv.Itoa(position)
			position++
		}
		// the first of any repeated keys wins
		if first, ok := members[name]; ok {
			first.repeated = true
			members[name] = first
		} else {
			members[name] = member{value: v}
		}

		return true
	})

	return members
}

// lastSeparator returns the position of the last unescaped dot in path, or -1,
// and whether path is made only of non-empty keys, without other gjson syntax.
func lastSeparator(path string) (int, bool) {
	dot := -1
	for i := 0; i < len(path); i++ {
		switch path[i] {
		case '\\':
			i++
		case '.':
			if i == dot+1 {
				return dot, false
			}
			dot = i
		case '*', '?', '#', '|', '@', '!', '[', '{':
			return dot, false
		}
	}

	return dot, dot+1 < len(path)
}

// unescape removes the backslashes that gjson.Escape adds to a key.
func unescape(key string) string {
	if !strings.Contains(key, `\`) {
		return key
	}

	var b strings.Builder
	for i := 0; i < len(key); i++ {
		if key[i] == '\\' && i+1 < len(key) {
			i++
		}
		b.WriteByte(key[i])
	}

	return b.String()
}
