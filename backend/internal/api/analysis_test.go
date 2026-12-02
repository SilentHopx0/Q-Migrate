package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/analysis"
	"github.com/SilentHopx0/q-migrate/backend/internal/api"
)

func TestAnalysisAndFindingsEndpoints(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	// Seed an SSH asset
	sshPayload := api.SSHDiscoveryRequest{
		Name:       "Analysis Lab SSH",
		ConfigType: "sshd_config",
		Content:    "KexAlgorithms curve25519-sha256,sntrup761x25519-sha512@openssh.com\nHostKeyAlgorithms ssh-ed25519\nCiphers aes256-gcm@openssh.com",
	}
	b, _ := json.Marshal(sshPayload)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/ssh-config", bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusCreated {
		t.Fatalf("failed to seed SSH asset: %d %s", w.Code, w.Body.String())
	}

	var createResp struct {
		Data struct {
			Asset struct {
				ID string `json:"id"`
			} `json:"asset"`
		} `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &createResp)
	assetID := createResp.Data.Asset.ID

	// 1. Test GET /api/v1/findings with filter
	reqF := httptest.NewRequest(http.MethodGet, "/api/v1/findings?hndl_relevant=true", nil)
	wF := httptest.NewRecorder()
	handler.ServeHTTP(wF, reqF)
	if wF.Code != http.StatusOK {
		t.Fatalf("expected 200 for /findings, got %d: %s", wF.Code, wF.Body.String())
	}
	var fResp struct {
		Data []analysis.FindingRecord `json:"data"`
	}
	_ = json.Unmarshal(wF.Body.Bytes(), &fResp)
	if len(fResp.Data) != 1 || fResp.Data[0].AlgorithmName != "curve25519-sha256" {
		t.Errorf("expected 1 HNDL finding (curve25519-sha256), got %+v", fResp.Data)
	}

	// 2. Test GET /api/v1/inventory/summary
	reqS := httptest.NewRequest(http.MethodGet, "/api/v1/inventory/summary", nil)
	wS := httptest.NewRecorder()
	handler.ServeHTTP(wS, reqS)
	if wS.Code != http.StatusOK {
		t.Fatalf("expected 200 for /inventory/summary, got %d", wS.Code)
	}
	var sResp struct {
		Data analysis.InventorySummary `json:"data"`
	}
	_ = json.Unmarshal(wS.Body.Bytes(), &sResp)
	if sResp.Data.TotalAssets != 1 || sResp.Data.HNDLExposedCount != 1 {
		t.Errorf("unexpected inventory summary: %+v", sResp.Data)
	}

	// 3. Test POST /api/v1/assets/{id}/analyze
	reqA := httptest.NewRequest(http.MethodPost, "/api/v1/assets/"+assetID+"/analyze", nil)
	wA := httptest.NewRecorder()
	handler.ServeHTTP(wA, reqA)
	if wA.Code != http.StatusOK {
		t.Fatalf("expected 200 for /assets/{id}/analyze, got %d: %s", wA.Code, wA.Body.String())
	}
}
