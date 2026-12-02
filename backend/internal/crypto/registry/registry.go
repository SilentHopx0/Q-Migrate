package registry

import (
	"fmt"

	qcrypto "github.com/SilentHopx0/q-migrate/backend/internal/crypto"
	"github.com/SilentHopx0/q-migrate/backend/internal/crypto/classical"
	"github.com/SilentHopx0/q-migrate/backend/internal/crypto/pqc"
)

// ResolveKEM returns a KEMAdapter for classical ECDH, NIST ML-KEM, or CIRCL Hybrid KEM schemes.
func ResolveKEM(scheme string) (qcrypto.KEMAdapter, error) {
	switch scheme {
	case "ECDH-X25519", "ECDH-P256", "ECDH-P384":
		return classical.NewECDHKEM(scheme)
	default:
		adapter, err := pqc.NewCIRCLKEM(scheme)
		if err != nil {
			return nil, fmt.Errorf("unknown KEM scheme '%s': %w", scheme, err)
		}
		return adapter, nil
	}
}

// ResolveSignature returns a SignatureAdapter for classical, ML-DSA, or dual-signature hybrid schemes.
func ResolveSignature(scheme string) (qcrypto.SignatureAdapter, error) {
	switch scheme {
	case "RSA-2048-PSS", "RSA-3072-PSS", "ECDSA-P256", "ECDSA-P384", "Ed25519":
		return classical.NewClassicalSignature(scheme)
	case "Ed25519+ML-DSA-65":
		return pqc.NewDualHybridSignature()
	default:
		adapter, err := pqc.NewCIRCLSignature(scheme)
		if err != nil {
			return nil, fmt.Errorf("unknown signature scheme '%s': %w", scheme, err)
		}
		return adapter, nil
	}
}
