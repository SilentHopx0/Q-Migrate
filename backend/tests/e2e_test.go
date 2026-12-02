package tests

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/analysis"
	"github.com/SilentHopx0/q-migrate/backend/internal/api"
	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/benchmark"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/SilentHopx0/q-migrate/backend/internal/reporting"
	"github.com/SilentHopx0/q-migrate/backend/internal/simulation"
)

func TestFullPipelineEndToEnd(t *testing.T) {
	// Boot clean file-backed SQLite database in temp directory
	tempDir := t.TempDir()
	dbPath := filepath.Join(tempDir, "e2e_test.db")
	db, err := database.Open(dbPath)
	if err != nil {
		t.Fatalf("failed to open sqlite db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("failed to migrate db: %v", err)
	}

	cfg := &config.Config{
		Env:                       "test",
		BindHost:                  "127.0.0.1",
		Port:                      8080,
		CORSAllowedOrigin:         "http://127.0.0.1:5173",
		TLSProbeTimeoutSeconds:    5,
		AllowLocalhostLabProbes:   true,
		AllowPrivateNetworkProbes: false,
		MaxCertUploadBytes:        1048576,
		MaxSSHConfigBytes:         524288,
		BenchmarkMaxIterations:    5000,
		SimulationMaxPayloadBytes: 1048576,
	}

	auditLogger := audit.NewLogger(db)
	handler := api.NewRouter(api.ServerDependencies{
		Config: cfg,
		DB:     db,
		Audit:  auditLogger,
	})

	// Stage 0: Start disposable local TLS lab server
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()
	u, _ := url.Parse(ts.URL)
	labHost := u.Hostname()
	labPort, _ := strconv.Atoi(u.Port())

	// Stage 1: Authorized TLS Discovery Probe
	doRequest(t, handler, http.MethodPost, "/api/v1/discovery/tls", map[string]any{
		"name":                 "E2E Local Lab TLS",
		"host":                 labHost,
		"port":                 labPort,
		"sni":                  labHost,
		"verify_tls_chain":     false,
		"authorized_confirmed": true,
		"authorization_note":   "Automated E2E test",
	}, http.StatusCreated)

	// Stage 1b: Certificate Import (and verify Private Key rejection)
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to gen RSA test key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1001),
		Subject:               pkix.Name{CommonName: "e2e-cert.local"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to sign test cert: %v", err)
	}
	certPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(priv)}))

	// Private key upload MUST be rejected
	doRequest(t, handler, http.MethodPost, "/api/v1/discovery/certificate", map[string]any{
		"name":    "Blocked Key",
		"content": certPEM + "\n" + privPEM,
	}, http.StatusBadRequest)

	// Valid public certificate MUST succeed
	doRequest(t, handler, http.MethodPost, "/api/v1/discovery/certificate", map[string]any{
		"name":    "E2E Public Cert",
		"content": certPEM,
	}, http.StatusCreated)

	// Stage 1c: SSH Config Discovery
	doRequest(t, handler, http.MethodPost, "/api/v1/discovery/ssh-config", map[string]any{
		"name":        "E2E Hybrid SSH",
		"config_type": "sshd_config",
		"content":     "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nCiphers aes256-gcm@openssh.com",
	}, http.StatusCreated)

	// Stage 2: Inventory Summary & Findings
	sumBytes := doRequest(t, handler, http.MethodGet, "/api/v1/inventory/summary", nil, http.StatusOK)
	var sumResp struct {
		Data analysis.InventorySummary `json:"data"`
	}
	_ = json.Unmarshal(sumBytes, &sumResp)
	if sumResp.Data.TotalAssets != 3 {
		t.Fatalf("expected 3 cataloged assets, got %d", sumResp.Data.TotalAssets)
	}

	// Stage 3: Assessment Engine Run
	doRequest(t, handler, http.MethodPost, "/api/v1/assessments/run", map[string]any{}, http.StatusOK)

	// Stage 4: In-Memory PQC & Hybrid Simulations
	doRequest(t, handler, http.MethodPost, "/api/v1/simulations/kem", map[string]any{
		"scheme":                     "X25519MLKEM768",
		"payload_text":               "E2E hybrid confidential message",
		"encrypt_payload_aes256_gcm": true,
	}, http.StatusOK)
	doRequest(t, handler, http.MethodPost, "/api/v1/simulations/signature", map[string]any{
		"scheme":      "Ed25519+ML-DSA-65",
		"message":     "E2E dual signature integrity",
		"tamper_test": true,
	}, http.StatusOK)

	// Verify simulation history
	simListBytes := doRequest(t, handler, http.MethodGet, "/api/v1/simulations", nil, http.StatusOK)
	var simList struct {
		Data []simulation.SimulationSummary `json:"data"`
	}
	_ = json.Unmarshal(simListBytes, &simList)
	if len(simList.Data) != 2 {
		t.Errorf("expected 2 simulations recorded, got %d", len(simList.Data))
	}

	// Stage 5: Benchmarks (KEM & Signatures)
	benchBytes := doRequest(t, handler, http.MethodPost, "/api/v1/benchmarks/run", map[string]any{
		"name":       "E2E KEM Comparison",
		"category":   "kem",
		"algorithms": []string{"ECDH-X25519", "ML-KEM-768", "X25519MLKEM768"},
		"iterations": 10,
	}, http.StatusCreated)
	var benchResp struct {
		Data benchmark.Suite `json:"data"`
	}
	_ = json.Unmarshal(benchBytes, &benchResp)
	if len(benchResp.Data.Results) != 3 {
		t.Errorf("expected 3 KEM benchmark rows, got %d", len(benchResp.Data.Results))
	}

	// Stage 6: Generate Redacted Markdown & Full JSON Reports + Export
	repBytes := doRequest(t, handler, http.MethodPost, "/api/v1/reports/generate", map[string]any{
		"title":            "E2E Readiness Report",
		"format":           "markdown",
		"redact_hostnames": true,
	}, http.StatusCreated)
	var repResp struct {
		Data reporting.Report `json:"data"`
	}
	_ = json.Unmarshal(repBytes, &repResp)
	if strings.Contains(repResp.Data.Content, "E2E Local Lab TLS") {
		t.Errorf("redacted report leaked unredacted asset name")
	}

	expBytes := doRequest(t, handler, http.MethodGet, "/api/v1/reports/"+repResp.Data.ID+"/export", nil, http.StatusOK)
	if !strings.Contains(string(expBytes), "E2E Readiness Report") || !strings.Contains(string(expBytes), "ML-KEM-768") {
		t.Errorf("exported report missing expected content")
	}

	// Stage 7: Audit Logs & Zero Private-Key Persistence Verification
	auditBytes := doRequest(t, handler, http.MethodGet, "/api/v1/audit-logs?limit=50", nil, http.StatusOK)
	var auditResp struct {
		Data []audit.Entry `json:"data"`
	}
	_ = json.Unmarshal(auditBytes, &auditResp)
	if len(auditResp.Data) < 7 {
		t.Errorf("expected at least 7 audit log entries, got %d", len(auditResp.Data))
	}

	// Confirm ZERO private-key headers ever persisted anywhere in reports or audit logs
	if strings.Contains(string(auditBytes), "PRIVATE KEY") || strings.Contains(string(expBytes), "PRIVATE KEY") {
		t.Fatal("security violation: private key marker found in logs or report")
	}
}

func doRequest(t *testing.T, handler http.Handler, method, path string, body any, expectStatus int) []byte {
	t.Helper()
	var reader *bytes.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("failed to marshal request body for %s: %v", path, err)
		}
		reader = bytes.NewReader(b)
	} else {
		reader = bytes.NewReader(nil)
	}
	req := httptest.NewRequest(method, path, reader)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != expectStatus {
		t.Fatalf("%s %s expected HTTP %d, got %d: %s", method, path, expectStatus, w.Code, w.Body.String())
	}
	return w.Body.Bytes()
}
