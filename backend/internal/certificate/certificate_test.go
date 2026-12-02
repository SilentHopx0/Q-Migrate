package certificate_test

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/certificate"
)

func generateTestCertificatePEM(t *testing.T) ([]byte, []byte) {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject: pkix.Name{
			CommonName:   "test.qmigrate.local",
			Organization: []string{"Q-Migrate Test Lab"},
		},
		NotBefore:             time.Now().Add(-1 * time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})

	privDER := x509.MarshalPKCS1PrivateKey(priv)
	privPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: privDER,
	})

	return certPEM, privPEM
}

func TestCheckNoPrivateKey(t *testing.T) {
	certPEM, privPEM := generateTestCertificatePEM(t)

	// Clean certificate should pass
	if err := certificate.CheckNoPrivateKey(certPEM); err != nil {
		t.Errorf("expected clean cert to pass, got: %v", err)
	}

	// Private key MUST be rejected
	if err := certificate.CheckNoPrivateKey(privPEM); err != certificate.ErrPrivateKeyDetected {
		t.Errorf("expected ErrPrivateKeyDetected, got: %v", err)
	}

	// Mixed certificate + private key must also be rejected
	mixed := append(certPEM, privPEM...)
	if err := certificate.CheckNoPrivateKey(mixed); err != certificate.ErrPrivateKeyDetected {
		t.Errorf("expected mixed bundle to be rejected, got: %v", err)
	}
}

func TestParsePEMCertificates(t *testing.T) {
	certPEM, _ := generateTestCertificatePEM(t)

	parsed, err := certificate.ParsePEMCertificates(certPEM)
	if err != nil {
		t.Fatalf("unexpected error parsing cert: %v", err)
	}

	if len(parsed) != 1 {
		t.Fatalf("expected 1 parsed cert, got %d", len(parsed))
	}

	c := parsed[0]
	if c.PublicKeyAlgorithm != "RSA" {
		t.Errorf("expected PublicKeyAlgorithm=RSA, got %s", c.PublicKeyAlgorithm)
	}
	if c.PublicKeyBits != 2048 {
		t.Errorf("expected PublicKeyBits=2048, got %d", c.PublicKeyBits)
	}
	if c.SHA256Fingerprint == "" {
		t.Error("expected non-empty SHA256Fingerprint")
	}
	if !c.IsSelfSigned {
		t.Error("expected test cert to be self-signed")
	}
}
