package discovery_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/certificate"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
	"github.com/SilentHopx0/q-migrate/backend/internal/discovery"
)

func TestParseSSHConfig(t *testing.T) {
	raw := `
# OpenSSH sample config
KexAlgorithms curve25519-sha256,sntrup761x25519-sha512@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com
`
	obs := discovery.ParseSSHConfig(raw, "sshd_config")

	if len(obs.KexAlgorithms) != 2 {
		t.Errorf("expected 2 kex algorithms, got %v", obs.KexAlgorithms)
	}
	if len(obs.HostKeyAlgorithms) != 2 {
		t.Errorf("expected 2 host key algorithms, got %v", obs.HostKeyAlgorithms)
	}
	if len(obs.Ciphers) != 2 {
		t.Errorf("expected 2 ciphers, got %v", obs.Ciphers)
	}

	findings := discovery.ExtractSSHFindings("asset_1", "obs_1", obs)
	if len(findings) != 4 { // 2 kex + 2 host_key (ciphers tested too)
		if len(findings) < 4 {
			t.Errorf("expected at least 4 findings, got %d", len(findings))
		}
	}
}

func TestTLSInspectorAgainstLocalServer(t *testing.T) {
	// Create a test TLS server
	ts := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer ts.Close()

	u, err := url.Parse(ts.URL)
	if err != nil {
		t.Fatalf("failed to parse test server URL: %v", err)
	}
	host := u.Hostname()
	port, _ := strconv.Atoi(u.Port())

	cfg := &config.Config{
		TLSProbeTimeoutSeconds:  5,
		AllowLocalhostLabProbes: true,
	}

	inspector := discovery.NewTLSInspector(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	obs, err := inspector.InspectEndpoint(ctx, host, port, host, false)
	if err != nil {
		t.Fatalf("failed to inspect local TLS server: %v", err)
	}

	if obs.TLSVersion == "" {
		t.Error("expected non-empty TLSVersion")
	}
	if obs.CipherSuite == "" {
		t.Error("expected non-empty CipherSuite")
	}
	if len(obs.Certificates) == 0 {
		t.Error("expected at least 1 certificate in chain")
	}

	findings := discovery.ExtractTLSFindings("asset_test", "obs_test", obs)
	if len(findings) == 0 {
		t.Error("expected findings to be extracted from TLS observation")
	}
}

func TestCipherClassification(t *testing.T) {
	// TLS_AES_128_GCM_SHA256 contains both 128 and 256. It must be classified as 128-bit and weakened_by_grover!
	obs := &discovery.TLSObservation{
		CipherSuite:           "TLS_AES_128_GCM_SHA256",
		KeyExchangeAlgorithm: "ECDHE",
		KeyExchangeGroup:     "X25519",
	}
	findings := discovery.ExtractTLSFindings("asset_1", "obs_1", obs)

	var cipherFinding *discovery.CryptoFinding
	for _, f := range findings {
		if f.ComponentRole == "tls_symmetric_cipher" {
			cipherFinding = f
			break
		}
	}

	if cipherFinding == nil {
		t.Fatal("expected cipher finding to exist")
	}
	if cipherFinding.KeySizeBits != 128 {
		t.Errorf("expected 128 bits for TLS_AES_128_GCM_SHA256, got %d", cipherFinding.KeySizeBits)
	}
	if cipherFinding.QuantumVulnerability != "weakened_by_grover" {
		t.Errorf("expected weakened_by_grover, got %s", cipherFinding.QuantumVulnerability)
	}

	// ECDSA P-256 certificate should be broken_by_shor, NOT deprecated_classical
	certFindings := discovery.ExtractCertificateFindings("asset_1", "cert_1", &certificate.ParsedCertificate{
		PublicKeyAlgorithm: "ECDSA",
		PublicKeyBits:      256,
		SignatureAlgorithm: "ECDSA-SHA256",
	})
	for _, f := range certFindings {
		if f.QuantumVulnerability != "broken_by_shor" {
			t.Errorf("expected ECDSA 256 to be broken_by_shor, got %s for %s", f.QuantumVulnerability, f.AlgorithmName)
		}
	}
}
