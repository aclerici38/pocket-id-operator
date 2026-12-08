// Package pocketidtest provides utilities for testing against a fake Pocket-ID API.
package pocketidtest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aclerici38/pocket-id-go-client/v3/client"

	"github.com/aclerici38/pocket-id-operator/internal/pocketid"
)

// NewClient returns a Pocket-ID client whose requests are all served by handler over
// httptest's in-memory network. The server shuts down when t's test ends.
func NewClient(tb testing.TB, handler http.Handler) *pocketid.Client {
	tb.Helper()
	ts := httptest.NewTestServer(tb, handler)
	// Server.URL is only populated by the first Client call.
	hc := ts.Client()
	c, err := pocketid.NewClient(ts.URL, client.WithAPIKey(""), pocketid.WithHTTPClient(hc))
	if err != nil {
		tb.Fatalf("pocketid.NewClient: %v", err)
	}
	return c
}

// Problem is the body Pocket-ID answers a failed request with.
func Problem(code client.Code, detail string) client.ProblemDto {
	return client.ProblemDto{Code: string(code), Detail: detail}
}

// WriteJSON answers with v, as problem details when v is a Problem.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	contentType := "application/json"
	if _, ok := v.(client.ProblemDto); ok {
		contentType = "application/problem+json"
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
