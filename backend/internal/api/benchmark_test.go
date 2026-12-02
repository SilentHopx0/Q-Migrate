package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/benchmark"
)

func TestBenchmarkEndpointsLifecycle(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	reqBody, _ := json.Marshal(benchmark.RunRequest{
		Name:       "API Benchmark Test",
		Category:   "kem",
		Algorithms: []string{"ECDH-X25519", "ML-KEM-768", "X25519MLKEM768"},
		Iterations: 8,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/benchmarks/run", bytes.NewReader(reqBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for benchmark run, got %d: %s", w.Code, w.Body.String())
	}

	var runResp struct {
		Data benchmark.Suite `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &runResp)
	suiteID := runResp.Data.ID
	if len(runResp.Data.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(runResp.Data.Results))
	}

	// List suites
	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/benchmarks", nil)
	wList := httptest.NewRecorder()
	handler.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for GET /benchmarks, got %d", wList.Code)
	}

	// Get suite by ID
	reqGet := httptest.NewRequest(http.MethodGet, "/api/v1/benchmarks/"+suiteID, nil)
	wGet := httptest.NewRecorder()
	handler.ServeHTTP(wGet, reqGet)
	if wGet.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for GET /benchmarks/{id}, got %d: %s", wGet.Code, wGet.Body.String())
	}
}
