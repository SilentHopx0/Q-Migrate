package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/simulation"
)

func TestSimulationEndpointsLifecycle(t *testing.T) {
	handler, cleanup := setupTestServer(t)
	defer cleanup()

	// 1. KEM Simulation
	kemBody, _ := json.Marshal(simulation.KEMRequest{
		Scheme:               "ML-KEM-768",
		PayloadText:          "Confidential KEM test",
		EncryptPayloadAES256: true,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/simulations/kem", bytes.NewReader(kemBody))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for KEM simulation, got %d: %s", w.Code, w.Body.String())
	}

	var kemResp struct {
		Data simulation.KEMResponse `json:"data"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &kemResp)
	if !kemResp.Data.SharedSecretMatched || !kemResp.Data.AEADRoundTripVerified || kemResp.Data.PrivateKeyPersisted {
		t.Errorf("unexpected KEM response: %+v", kemResp.Data)
	}

	// 2. Signature Simulation
	sigBody, _ := json.Marshal(simulation.SignatureRequest{
		Scheme:     "Ed25519+ML-DSA-65",
		Message:    "Dual signature verification check",
		TamperTest: true,
	})
	reqSig := httptest.NewRequest(http.MethodPost, "/api/v1/simulations/signature", bytes.NewReader(sigBody))
	reqSig.Header.Set("Content-Type", "application/json")
	wSig := httptest.NewRecorder()
	handler.ServeHTTP(wSig, reqSig)

	if wSig.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for signature simulation, got %d: %s", wSig.Code, wSig.Body.String())
	}

	var sigResp struct {
		Data simulation.SignatureResponse `json:"data"`
	}
	_ = json.Unmarshal(wSig.Body.Bytes(), &sigResp)
	if !sigResp.Data.SignatureVerified || !sigResp.Data.TamperRejected || sigResp.Data.PrivateKeyPersisted {
		t.Errorf("unexpected signature response: %+v", sigResp.Data)
	}

	// 3. List simulation history
	reqList := httptest.NewRequest(http.MethodGet, "/api/v1/simulations?limit=10", nil)
	wList := httptest.NewRecorder()
	handler.ServeHTTP(wList, reqList)
	if wList.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for GET /simulations, got %d", wList.Code)
	}
	var listResp struct {
		Data []simulation.SimulationSummary `json:"data"`
	}
	_ = json.Unmarshal(wList.Body.Bytes(), &listResp)
	if len(listResp.Data) != 2 {
		t.Errorf("expected 2 simulation history records, got %d", len(listResp.Data))
	}
}
