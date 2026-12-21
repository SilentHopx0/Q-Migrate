package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/api"
	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

func setupTestServer(t *testing.T) (http.Handler, func()) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	cfg := &config.Config{
		Env:               "test",
		BindHost:          "127.0.0.1",
		Port:              8080,
		CORSAllowedOrigin: "http://127.0.0.1:5173",
	}

	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open database: %v", err)
	}

	if err := db.Migrate(ctx); err != nil {
		_ = db.Close()
		t.Fatalf("failed to apply migrations: %v", err)
	}

	auditLogger := audit.NewLogger(db)

	deps := api.ServerDependencies{
		Config: cfg,
		DB:     db,
		Audit:  auditLogger,
	}

	handler := api.NewRouter(deps)

	cleanup := func() {
		_ = db.Close()
	}

	return handler, cleanup
}

func TestHealthEndpoint(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	var resp struct {
		Data api.HealthResponse `json:"data"`
		Meta api.Meta           `json:"meta"`
	}

	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse JSON response: %v", err)
	}

	if resp.Data.Status != "ok" {
		t.Errorf("expected status=ok, got %s", resp.Data.Status)
	}
	if resp.Data.Database != "connected" {
		t.Errorf("expected database=connected, got %s", resp.Data.Database)
	}
	if resp.Data.Service != "q-migrate-backend" {
		t.Errorf("expected service=q-migrate-backend, got %s", resp.Data.Service)
	}
	if resp.Meta.Timestamp == "" {
		t.Error("expected non-empty meta.timestamp")
	}
}

func TestCapabilitiesEndpoint(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/capabilities", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}

	var resp struct {
		Data api.CapabilitiesResponse `json:"data"`
	}

	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse JSON response: %v", err)
	}

	// Verify ML-KEM and ML-DSA are present in capabilities
	hasMLKEM := false
	hasX25519MLKEM768 := false
	for _, k := range resp.Data.KEMSchemes {
		if k.ID == "ML-KEM-768" {
			hasMLKEM = true
		}
		if k.ID == "X25519MLKEM768" {
			hasX25519MLKEM768 = true
		}
	}

	hasMLDSA := false
	for _, s := range resp.Data.SignatureSchemes {
		if s.ID == "ML-DSA-65" {
			hasMLDSA = true
		}
	}

	if !hasMLKEM {
		t.Error("expected ML-KEM-768 to be in KEM capabilities")
	}
	if !hasX25519MLKEM768 {
		t.Error("expected X25519MLKEM768 to be in KEM capabilities")
	}
	if !hasMLDSA {
		t.Error("expected ML-DSA-65 to be in signature capabilities")
	}
}

func TestCORSHeaders(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodOptions, "/api/v1/health", nil)
	req.Header.Set("Origin", "http://127.0.0.1:5173")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusNoContent {
		t.Errorf("expected 204 for OPTIONS preflight, got %d", w.Code)
	}
	if w.Header().Get("Access-Control-Allow-Origin") != "http://127.0.0.1:5173" {
		t.Errorf("expected Access-Control-Allow-Origin=http://127.0.0.1:5173, got %s", w.Header().Get("Access-Control-Allow-Origin"))
	}
}

func TestCORSMultiOriginAndWildcard(t *testing.T) {
	mw := api.CORSMiddleware("https://q-migrate.example.com, https://*.vercel.app")
	handler := mw(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	cases := []struct {
		origin  string
		allowed bool
	}{
		{"https://q-migrate.example.com", true},
		{"https://q-migrate-preview.vercel.app", true},
		{"https://evil.example.org", false},
		{"http://localhost:5173", false},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodOptions, "/api/v1/health", nil)
		req.Header.Set("Origin", tc.origin)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)

		got := w.Header().Get("Access-Control-Allow-Origin")
		if tc.allowed && got != tc.origin {
			t.Errorf("origin %s: expected allowed ACAO=%s, got %q", tc.origin, tc.origin, got)
		}
		if !tc.allowed && got != "" {
			t.Errorf("origin %s: expected disallowed (empty ACAO), got %q", tc.origin, got)
		}
	}
}

func TestNotFoundEndpoint(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/nonexistent", nil)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusNotFound {
		t.Errorf("expected 404, got %d", w.Code)
	}

	var errResp api.ErrorEnvelope
	if err := json.Unmarshal(w.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("failed to parse error envelope: %v", err)
	}
	if errResp.Error == nil || errResp.Error.Code != "NOT_FOUND" {
		t.Errorf("expected error code NOT_FOUND, got %v", errResp.Error)
	}
}

func TestSecurityHeadersAndBodyLimitAndRateLimit(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	// 1. Security headers present on API responses
	req := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("expected X-Content-Type-Options=nosniff, got %q", w.Header().Get("X-Content-Type-Options"))
	}
	if w.Header().Get("X-Frame-Options") != "DENY" {
		t.Errorf("expected X-Frame-Options=DENY, got %q", w.Header().Get("X-Frame-Options"))
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("expected Cache-Control=no-store, got %q", w.Header().Get("Cache-Control"))
	}

	// 2. Oversized body rejected on /api/v1/discovery/tls (> 64 KiB)
	hugeBody := `{"host":"example.com","authorized_confirmed":true,"authorization_note":"` + strings.Repeat("a", 70*1024) + `"}`
	reqHuge := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/tls", bytes.NewBufferString(hugeBody))
	reqHuge.Header.Set("Content-Type", "application/json")
	wHuge := httptest.NewRecorder()
	handler.ServeHTTP(wHuge, reqHuge)
	if wHuge.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for oversized TLS discovery payload, got %d", wHuge.Code)
	}

	// 3. Benchmark algorithm count cap rejected
	algos := make([]string, 20)
	for i := range algos {
		algos[i] = "ML-KEM-768"
	}
	benchBody, _ := json.Marshal(map[string]any{
		"category":   "kem",
		"algorithms": algos,
		"iterations": 1,
	})
	reqBench := httptest.NewRequest(http.MethodPost, "/api/v1/benchmarks/run", bytes.NewReader(benchBody))
	reqBench.Header.Set("Content-Type", "application/json")
	wBench := httptest.NewRecorder()
	handler.ServeHTTP(wBench, reqBench)
	if wBench.Code != http.StatusBadRequest {
		t.Errorf("expected 400 for excessive benchmark algorithms, got %d: %s", wBench.Code, wBench.Body.String())
	}

	// 4. Rate limiter enforces per-IP limit and ignores spoofed X-Forwarded-For when trustProxyHeaders=false
	rl := api.RateLimitMiddleware(2, false)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/tls", nil)
		r.RemoteAddr = "203.0.113.10:1234"
		r.Header.Set("X-Forwarded-For", "198.51.100."+string(rune('1'+i)))
		rw := httptest.NewRecorder()
		rl.ServeHTTP(rw, r)
		if i < 2 && rw.Code != http.StatusOK {
			t.Errorf("request %d: expected 200, got %d", i+1, rw.Code)
		}
		if i == 2 && rw.Code != http.StatusTooManyRequests {
			t.Errorf("request %d: expected 429 RATE_LIMITED, got %d", i+1, rw.Code)
		}
	}
}
