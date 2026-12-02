package classical_test

import (
	"bytes"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/crypto/classical"
)

func TestClassicalKEMAndAEADRoundTrip(t *testing.T) {
	schemes := []string{"ECDH-X25519", "ECDH-P256", "ECDH-P384"}

	for _, name := range schemes {
		adapter, err := classical.NewECDHKEM(name)
		if err != nil {
			t.Fatalf("failed to create %s: %v", name, err)
		}

		pub, priv, err := adapter.GenerateKeyPair()
		if err != nil {
			t.Fatalf("%s GenerateKeyPair failed: %v", name, err)
		}

		ct, ss1, err := adapter.Encapsulate(pub)
		if err != nil {
			t.Fatalf("%s Encapsulate failed: %v", name, err)
		}

		ss2, err := adapter.Decapsulate(priv, ct)
		if err != nil {
			t.Fatalf("%s Decapsulate failed: %v", name, err)
		}

		if !bytes.Equal(ss1, ss2) {
			t.Errorf("%s shared secrets do not match", name)
		}

		// Test HKDF + AES-256-GCM wrap/unwrap
		msg := []byte("Q-Migrate classical ECDH AEAD test payload")
		sealed, err := classical.WrapWithHKDFAES256GCM(ss1, msg)
		if err != nil {
			t.Fatalf("AEAD wrap failed: %v", err)
		}

		decrypted, err := classical.UnwrapWithHKDFAES256GCM(ss2, sealed)
		if err != nil {
			t.Fatalf("AEAD unwrap failed: %v", err)
		}
		if !bytes.Equal(msg, decrypted) {
			t.Errorf("AEAD decrypted payload mismatch")
		}

		// Tamper with AEAD ciphertext -> must fail authentication
		tampered := make([]byte, len(sealed))
		copy(tampered, sealed)
		tampered[len(tampered)-1] ^= 0xff
		if _, err := classical.UnwrapWithHKDFAES256GCM(ss2, tampered); err == nil {
			t.Errorf("%s expected tampered AEAD unwrap to fail", name)
		}
	}
}

func TestClassicalSignatures(t *testing.T) {
	schemes := []string{"RSA-2048-PSS", "ECDSA-P256", "ECDSA-P384", "Ed25519"}
	msg := []byte("Verify me authentically")
	tampered := []byte("Verify me authentically!")

	for _, name := range schemes {
		adapter, err := classical.NewClassicalSignature(name)
		if err != nil {
			t.Fatalf("failed to create %s: %v", name, err)
		}

		pub, priv, err := adapter.GenerateKeyPair()
		if err != nil {
			t.Fatalf("%s keygen failed: %v", name, err)
		}

		sig, err := adapter.Sign(priv, msg)
		if err != nil {
			t.Fatalf("%s sign failed: %v", name, err)
		}

		if !adapter.Verify(pub, msg, sig) {
			t.Errorf("%s valid signature verification failed", name)
		}

		if adapter.Verify(pub, tampered, sig) {
			t.Errorf("%s expected tampered message verification to fail", name)
		}
	}
}
