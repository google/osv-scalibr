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

package gitlabjobtoken

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/osv-scalibr/enricher"
	"github.com/google/osv-scalibr/inventory"
	"github.com/google/osv-scalibr/plugin/config"
	"github.com/google/osv-scalibr/veles/secrets/gitlab"
)

const (
	validJobResponse = `{
  "id": 1234567890,
  "status": "running",
  "user": {
    "id": 9876543,
    "username": "example-user"
  },
  "pipeline": {
    "id": 9876543210,
    "project_id": 12345678
  }
}`
)

func TestEnrich_Success(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The path should match /api/v4/job
		if r.URL.Path != "/api/v4/job" {
			t.Logf("Unexpected path: %s", r.URL.Path)
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet {
			t.Logf("Unexpected method: %s", r.Method)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Job-Token") != "test-token" {
			t.Logf("Unexpected token: %s", r.Header.Get("Job-Token"))
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(validJobResponse))
	}))
	defer srv.Close()

	// Use the full test server URL (includes http://)
	e := mustNew(t)
	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{{
			Secret: gitlab.CIJobToken{
				Token:    "test-token",
				Hostname: srv.URL, // Full URL with protocol
			},
		}},
	}

	if err := e.Enrich(context.Background(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich error: %v", err)
	}

	tok, ok := inv.Secrets[0].Secret.(gitlab.CIJobToken)
	if !ok {
		t.Fatalf("unexpected type: %T", inv.Secrets[0].Secret)
	}

	if tok.JobID != 1234567890 {
		t.Errorf("unexpected JobID: got %d, want 1234567890", tok.JobID)
	}
	if tok.Status != "running" {
		t.Errorf("unexpected Status: got %s, want running", tok.Status)
	}
	if tok.Username != "example-user" {
		t.Errorf("unexpected Username: got %s, want example-user", tok.Username)
	}
	if tok.ProjectID != 12345678 {
		t.Errorf("unexpected ProjectID: got %d, want 12345678", tok.ProjectID)
	}
}

func TestEnrich_DefaultHostname(t *testing.T) {
	var gotURL string
	e := &Enricher{httpClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		gotURL = r.URL.String()
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(validJobResponse)),
		}, nil
	})}}
	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{{
			Secret: gitlab.CIJobToken{Token: "test-token"},
		}},
	}

	if err := e.Enrich(t.Context(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich error: %v", err)
	}

	if want := "https://gitlab.com/api/v4/job"; gotURL != want {
		t.Errorf("request URL = %q, want %q", gotURL, want)
	}
	tok := inv.Secrets[0].Secret.(gitlab.CIJobToken)
	if tok.JobID != 1234567890 {
		t.Errorf("unexpected JobID: got %d, want 1234567890", tok.JobID)
	}
}

func TestEnrich_DoesNotFollowRedirects(t *testing.T) {
	redirected := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		redirected = true
		_, _ = w.Write([]byte(validJobResponse))
	}))
	defer other.Close()
	srv := httptest.NewServer(http.RedirectHandler(other.URL, http.StatusFound))
	defer srv.Close()

	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{{
			Secret: gitlab.CIJobToken{Token: "test-token", Hostname: srv.URL},
		}},
	}
	if err := mustNew(t).Enrich(t.Context(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich error: %v", err)
	}
	if redirected {
		t.Error("the redirect was followed, want the token to stay on the original host")
	}
	if tok := inv.Secrets[0].Secret.(gitlab.CIJobToken); tok.JobID != 0 {
		t.Errorf("should not enrich on redirect: %+v", tok)
	}
}

// roundTripFunc is an http.RoundTripper that answers requests without using
// the network.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func TestEnrich_SkipsOnNon200(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	e := mustNew(t)
	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{{
			Secret: gitlab.CIJobToken{
				Token:    "test-token",
				Hostname: srv.URL,
			},
		}},
	}

	if err := e.Enrich(context.Background(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich error: %v", err)
	}

	tok := inv.Secrets[0].Secret.(gitlab.CIJobToken)
	if tok.JobID != 0 {
		t.Errorf("should not enrich on non-200: %+v", tok)
	}
}

func TestEnrich_ConnectionError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	baseURL := srv.URL
	srv.Close()

	e := mustNew(t)
	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{{
			Secret: gitlab.CIJobToken{
				Token:    "test-token",
				Hostname: baseURL,
			},
		}},
	}

	if err := e.Enrich(context.Background(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich error: %v", err)
	}

	tok := inv.Secrets[0].Secret.(gitlab.CIJobToken)
	if tok.JobID != 0 {
		t.Errorf("unexpected enrichment on connection error: %+v", tok)
	}
}

func TestEnrich_InvalidJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"invalid json`))
	}))
	defer srv.Close()

	e := mustNew(t)
	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{{
			Secret: gitlab.CIJobToken{
				Token:    "test-token",
				Hostname: srv.URL,
			},
		}},
	}

	if err := e.Enrich(context.Background(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich error: %v", err)
	}

	tok := inv.Secrets[0].Secret.(gitlab.CIJobToken)
	if tok.JobID != 0 {
		t.Errorf("should not enrich on invalid JSON: %+v", tok)
	}
}

func TestEnrich_SkipsNonGitLabToken(t *testing.T) {
	e := mustNew(t)
	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{{
			Secret: struct{ X string }{X: "noop"},
		}},
	}

	if err := e.Enrich(context.Background(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich error: %v", err)
	}
}

func TestEnrich_SkipsEmptyToken(t *testing.T) {
	e := mustNew(t)
	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{{
			Secret: gitlab.CIJobToken{
				Token: "",
			},
		}},
	}

	if err := e.Enrich(context.Background(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich error: %v", err)
	}

	tok := inv.Secrets[0].Secret.(gitlab.CIJobToken)
	if tok.JobID != 0 {
		t.Errorf("should not enrich empty token: %+v", tok)
	}
}

func TestEnrich_ContextCanceled(t *testing.T) {
	e := mustNew(t)
	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{{
			Secret: gitlab.CIJobToken{
				Token: "test-token",
			},
		}},
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := e.Enrich(ctx, &enricher.ScanInput{}, inv); err == nil {
		t.Fatalf("expected context error, got nil")
	}
}

func TestEnrich_MultipleSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(validJobResponse))
	}))
	defer srv.Close()

	e := mustNew(t)
	inv := &inventory.Inventory{
		Secrets: []*inventory.Secret{
			{Secret: gitlab.CIJobToken{Token: "token1", Hostname: srv.URL}},
			{Secret: gitlab.CIJobToken{Token: "token2", Hostname: srv.URL}},
			{Secret: struct{ X string }{X: "other"}}, // Non-GitLab secret
		},
	}

	if err := e.Enrich(context.Background(), &enricher.ScanInput{}, inv); err != nil {
		t.Fatalf("Enrich error: %v", err)
	}

	// Check first token was enriched
	tok1 := inv.Secrets[0].Secret.(gitlab.CIJobToken)
	if tok1.JobID != 1234567890 {
		t.Errorf("first token not enriched: %+v", tok1)
	}

	// Check second token was enriched
	tok2 := inv.Secrets[1].Secret.(gitlab.CIJobToken)
	if tok2.JobID != 1234567890 {
		t.Errorf("second token not enriched: %+v", tok2)
	}

	// Check third secret was not modified
	if _, ok := inv.Secrets[2].Secret.(struct{ X string }); !ok {
		t.Errorf("third secret type changed: %T", inv.Secrets[2].Secret)
	}
}

func mustNew(t *testing.T) enricher.Enricher {
	t.Helper()
	e, err := New(&config.PluginConfig{
		ClientFactories: config.NewDefaultClientFactories(""),
	})
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}
	return e
}
