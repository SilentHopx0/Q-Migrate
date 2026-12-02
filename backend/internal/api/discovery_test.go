package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/api"
)

func TestDiscoveryTLSRefusesUnauthorized(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	// Request with authorized_confirmed = false
	payload := api.TLSDiscoveryRequest{
		Host:                "127.0.0.1",
		Port:                8443,
		AuthorizedConfirmed: false,
	}
	body, _ := json.Marshal(payload)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/tls", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request for unconfirmed probe, got %d", w.Code)
	}

	var errResp api.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &errResp)
	if errResp.Error == nil || errResp.Error.Code != "VALIDATION_ERROR" {
		t.Errorf("expected VALIDATION_ERROR, got %v", errResp.Error)
	}
}

func TestDiscoveryCertificateRejectsPrivateKey(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	payload := api.CertificateDiscoveryRequest{
		Name:    "Malicious or Accidental Upload",
		Content: "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----",
	}
	body, _ := json.Marshal(payload)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/certificate", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request for private key upload, got %d", w.Code)
	}

	var errResp api.ErrorEnvelope
	_ = json.Unmarshal(w.Body.Bytes(), &errResp)
	if errResp.Error == nil || errResp.Error.Code != "PRIVATE_KEY_REJECTED" {
		t.Errorf("expected PRIVATE_KEY_REJECTED, got %v", errResp.Error)
	}
}

func TestDiscoverySSHConfig(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	payload := api.SSHDiscoveryRequest{
		Name:       "Test Bastion",
		ConfigType: "sshd_config",
		Content:    "KexAlgorithms sntrup761x25519-sha512@openssh.com\nHostKeyAlgorithms ssh-ed25519",
	}
	body, _ := json.Marshal(payload)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/discovery/ssh-config", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created for ssh import, got %d: %s", w.Code, w.Body.String())
	}

	// Verify asset now shows up in GET /api/v1/assets
	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/assets", nil)
	wList := httptest.NewRecorder()
	handler.ServeHTTP(wList, reqList)

	if wList.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for asset list, got %d", wList.Code)
	}

	var assetsResp struct {
		Data []api.AssetSummary `json:"data"`
	}
	_ = json.Unmarshal(wList.Body.Bytes(), &assetsResp)
	if len(assetsResp.Data) != 1 {
		t.Fatalf("expected 1 asset in list, got %d", len(assetsResp.Data))
	}

	assetID := assetsResp.Data[0].ID

	// Test GET single asset detail
	reqGet := httptest.NewRequest(http.MethodGet, "/api/v1/assets/"+assetID, nil)
	wGet := httptest.NewRecorder()
	handler.ServeHTTP(wGet, reqGet)
	if wGet.Code != http.StatusOK {
		t.Errorf("expected 200 OK for single asset, got %d", wGet.Code)
	}

	var detailResp struct {
		Data struct {
			Certificates []any `json:"certificates"`
			Findings     []any `json:"findings"`
			SSHObs       any   `json:"ssh_observation"`
		} `json:"data"`
	}
	if err := json.Unmarshal(wGet.Body.Bytes(), &detailResp); err != nil {
		t.Fatalf("failed to parse asset detail response: %v", err)
	}
	if detailResp.Data.Certificates == nil {
		t.Errorf("expected certificates to be empty array, got nil")
	}
	if len(detailResp.Data.Findings) == 0 {
		t.Errorf("expected findings to be populated for SSH asset, got 0")
	}
	if detailResp.Data.SSHObs == nil {
		t.Errorf("expected ssh_observation to be populated, got nil")
	}

	// Test DELETE asset
	reqDel := httptest.NewRequest(http.MethodDelete, "/api/v1/assets/"+assetID, nil)
	wDel := httptest.NewRecorder()
	handler.ServeHTTP(wDel, reqDel)
	if wDel.Code != http.StatusOK {
		t.Errorf("expected 200 OK for delete asset, got %d", wDel.Code)
	}
}
