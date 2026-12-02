package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/api"
	"github.com/SilentHopx0/q-migrate/backend/internal/assessment"
)

func TestAssessmentRulesEndpoint(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	req := httptest.NewRequest(http.MethodGet, "/api/v1/assessments/rules", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for assessment rules, got %d", w.Code)
	}

	var resp struct {
		Data struct {
			CatalogVersion string            `json:"catalog_version"`
			Rules          []assessment.Rule `json:"rules"`
		} `json:"data"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to decode rules response: %v", err)
	}

	if len(resp.Data.Rules) < 5 {
		t.Errorf("expected at least 5 rules, got %d", len(resp.Data.Rules))
	}
}

func TestAssessmentRunLifecycle(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	// 1. First import an SSH asset to assess
	sshPayload := api.SSHDiscoveryRequest{
		Name:       "Assessment Target Bastion",
		ConfigType: "sshd_config",
		Content:    "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nCiphers aes128-gcm@openssh.com",
	}
	b, _ := json.Marshal(sshPayload)
	reqSSH := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/ssh-config", bytes.NewReader(b))
	reqSSH.Header.Set("Content-Type", "application/json")
	wSSH := httptest.NewRecorder()
	handler.ServeHTTP(wSSH, reqSSH)

	if wSSH.Code != http.StatusCreated {
		t.Fatalf("failed to import test asset: %s", wSSH.Body.String())
	}

	// 2. Trigger full assessment run
	runReq := httptest.NewRequest(http.MethodPost, "/api/v1/assessments/run", bytes.NewReader([]byte("{}")))
	runReq.Header.Set("Content-Type", "application/json")
	wRun := httptest.NewRecorder()
	handler.ServeHTTP(wRun, runReq)

	if wRun.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for assessment run, got %d: %s", wRun.Code, wRun.Body.String())
	}

	var summaryResp struct {
		Data api.GlobalAssessmentSummary `json:"data"`
	}
	if err := json.Unmarshal(wRun.Body.Bytes(), &summaryResp); err != nil {
		t.Fatalf("failed to parse run response: %v", err)
	}

	if summaryResp.Data.TotalAssetsAssessed != 1 {
		t.Errorf("expected 1 asset assessed, got %d", summaryResp.Data.TotalAssetsAssessed)
	}
	if summaryResp.Data.CriticalRiskAssets != 1 {
		t.Errorf("expected 1 critical risk asset, got %d", summaryResp.Data.CriticalRiskAssets)
	}
	if len(summaryResp.Data.Results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(summaryResp.Data.Results))
	}

	assessmentID := summaryResp.Data.Results[0].ID

	// 3. Test GET /api/v1/assessments list
	listReq := httptest.NewRequest(http.MethodGet, "/api/v1/assessments", nil)
	wList := httptest.NewRecorder()
	handler.ServeHTTP(wList, listReq)

	if wList.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for assessments list, got %d", wList.Code)
	}

	// 4. Test GET /api/v1/assessments/{id}
	getReq := httptest.NewRequest(http.MethodGet, "/api/v1/assessments/"+assessmentID, nil)
	wGet := httptest.NewRecorder()
	handler.ServeHTTP(wGet, getReq)

	if wGet.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for single assessment, got %d: %s", wGet.Code, wGet.Body.String())
	}

	var singleResp struct {
		Data assessment.AssessmentResult `json:"data"`
	}
	if err := json.Unmarshal(wGet.Body.Bytes(), &singleResp); err != nil {
		t.Fatalf("failed to parse single assessment: %v", err)
	}

	if singleResp.Data.ID != assessmentID {
		t.Errorf("expected assessment ID %s, got %s", assessmentID, singleResp.Data.ID)
	}
	if len(singleResp.Data.RuleHits) == 0 {
		t.Error("expected rule hits in single assessment detail")
	}
}
