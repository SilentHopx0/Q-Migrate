package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/reporting"
)

func TestReportingAndAuditEndpoints(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	// Trigger a KEM simulation so audit_logs has an entry
	kemBody, _ := json.Marshal(map[string]any{
		"scheme": "ML-KEM-512",
	})
	reqSim := httptest.NewRequest(http.MethodPost, "/api/v1/simulations/kem", bytes.NewReader(kemBody))
	reqSim.Header.Set("Content-Type", "application/json")
	wSim := httptest.NewRecorder()
	handler.ServeHTTP(wSim, reqSim)
	if wSim.Code != http.StatusOK {
		t.Fatalf("sim failed: %d", wSim.Code)
	}

	// 1. Check GET /api/v1/audit-logs
	reqAudit := httptest.NewRequest(http.MethodGet, "/api/v1/audit-logs?event_type=simulation_kem", nil)
	wAudit := httptest.NewRecorder()
	handler.ServeHTTP(wAudit, reqAudit)
	if wAudit.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for /audit-logs, got %d", wAudit.Code)
	}
	var auditResp struct {
		Data []audit.Entry `json:"data"`
	}
	_ = json.Unmarshal(wAudit.Body.Bytes(), &auditResp)
	if len(auditResp.Data) == 0 {
		t.Fatalf("expected audit entry for simulation_kem")
	}

	// 2. Generate Markdown Report
	repBody, _ := json.Marshal(reporting.GenerateRequest{
		Title:           "PoC Verification Report",
		Format:          "markdown",
		RedactHostnames: true,
	})
	reqRep := httptest.NewRequest(http.MethodPost, "/api/v1/reports/generate", bytes.NewReader(repBody))
	reqRep.Header.Set("Content-Type", "application/json")
	wRep := httptest.NewRecorder()
	handler.ServeHTTP(wRep, reqRep)
	if wRep.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for report generation, got %d: %s", wRep.Code, wRep.Body.String())
	}
	var repResp struct {
		Data reporting.Report `json:"data"`
	}
	_ = json.Unmarshal(wRep.Body.Bytes(), &repResp)
	repID := repResp.Data.ID

	// 3. Export Report (.md download)
	reqExp := httptest.NewRequest(http.MethodGet, "/api/v1/reports/"+repID+"/export", nil)
	wExp := httptest.NewRecorder()
	handler.ServeHTTP(wExp, reqExp)
	if wExp.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for report export, got %d", wExp.Code)
	}
	if !strings.Contains(wExp.Header().Get("Content-Disposition"), "attachment;") {
		t.Errorf("expected Content-Disposition attachment header, got %s", wExp.Header().Get("Content-Disposition"))
	}
	if !strings.Contains(wExp.Body.String(), "PoC Verification Report") {
		t.Errorf("exported markdown body missing report title")
	}
}
