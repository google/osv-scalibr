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

//go:build unix

package cve2026140097_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/google/osv-scalibr/testing/fakefs"
)

// TestScanProcFIFOCommandLineDoesNotBlock verifies that a named pipe (FIFO) at
// proc/<pid>/cmdline in an untrusted unpacked rootfs is skipped without hanging.
func TestScanProcFIFOCommandLineDoesNotBlock(t *testing.T) {
	t.Setenv("TEST_SRCDIR", "")
	root := t.TempDir()
	procDir := filepath.Join(root, "proc", "1")
	if err := os.MkdirAll(procDir, 0o755); err != nil {
		t.Fatalf("os.MkdirAll(%q) failed: %v", procDir, err)
	}
	fifoPath := filepath.Join(procDir, "cmdline")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("syscall.Mkfifo(%q) failed: %v", fifoPath, err)
	}

	px := makePkgIndex(t, vitePkg("vite", "6.4.5", "srv/app/node_modules/vite/package.json"))
	det := newTestDetector(t)
	got, err := det.Scan(t.Context(), fakefs.ConfinedScanRoot(t, root), px)
	if err != nil {
		t.Fatalf("Scan(FIFO proc cmdline) error = %v, want nil", err)
	}
	if len(got.GenericFindings) != 0 {
		t.Errorf("Scan(FIFO proc cmdline) returned %+v, want 0 findings", got.GenericFindings)
	}
}
