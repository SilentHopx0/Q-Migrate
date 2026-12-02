package pqc_test

import (
	"bytes"
	"testing"

	qcrypto "github.com/SilentHopx0/q-migrate/backend/internal/crypto"
	"github.com/SilentHopx0/q-migrate/backend/internal/crypto/pqc"
)

func TestCIRCLKEMRoundTrips(t *testing.T) {
	schemes := []string{
		"ML-KEM-512",
		"ML-KEM-768",
		"ML-KEM-1024",
		"X25519MLKEM768",
	}

	for _, name := range schemes {
		adapter, err := pqc.NewCIRCLKEM(name)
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
			t.Errorf("%s shared secret mismatch", name)
		}

		sizes := adapter.Sizes()
		if len(ct) != sizes.CiphertextBytes {
			t.Errorf("%s ciphertext length=%d != spec=%d", name, len(ct), sizes.CiphertextBytes)
		}
		if len(ss1) != sizes.SharedSecretBytes {
			t.Errorf("%s shared secret length=%d != spec=%d", name, len(ss1), sizes.SharedSecretBytes)
		}
	}
}

func TestCIRCLAndDualHybridSignatures(t *testing.T) {
	var adapters []qcrypto.SignatureAdapter

	for _, name := range []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"} {
		a, err := pqc.NewCIRCLSignature(name)
		if err != nil {
			t.Fatalf("failed to create %s: %v", name, err)
		}
		adapters = append(adapters, a)
	}

	dual, err := pqc.NewDualHybridSignature()
	if err != nil {
		t.Fatalf("failed to create dual hybrid signature: %v", err)
	}
	adapters = append(adapters, dual)

	msg := []byte("NIST FIPS 204 ML-DSA integrity message")
	tampered := []byte("NIST FIPS 204 ML-DSA tampered message")

	for _, a := range adapters {
		pub, priv, err := a.GenerateKeyPair()
		if err != nil {
			t.Fatalf("%s GenerateKeyPair failed: %v", a.Name(), err)
		}

		sig, err := a.Sign(priv, msg)
		if err != nil {
			t.Fatalf("%s Sign failed: %v", a.Name(), err)
		}

		if !a.Verify(pub, msg, sig) {
			t.Errorf("%s failed verification on valid message", a.Name())
		}

		if a.Verify(pub, tampered, sig) {
			t.Errorf("%s failed to reject tampered message", a.Name())
		}

		// Corrupt signature bytes directly
		corruptSig := make([]byte, len(sig))
		copy(corruptSig, sig)
		corruptSig[len(corruptSig)-1] ^= 0xff
		if a.Verify(pub, msg, corruptSig) {
			t.Errorf("%s failed to reject corrupted signature", a.Name())
		}
	}
}
