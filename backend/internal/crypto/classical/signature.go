package classical

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"fmt"

	qcrypto "github.com/SilentHopx0/q-migrate/backend/internal/crypto"
)

type classicalSigKind int

const (
	sigRSAPSS classicalSigKind = iota
	sigECDSA
	sigEd25519
)

// ClassicalSignatureAdapter wraps Go stdlib RSA-PSS, ECDSA, and Ed25519 behind SignatureAdapter.
type ClassicalSignatureAdapter struct {
	name  string
	kind  classicalSigKind
	bits  int
	curve elliptic.Curve
	sizes qcrypto.KeySizes
}

// NewClassicalSignature creates a classical signature adapter matching capabilities IDs.
func NewClassicalSignature(name string) (*ClassicalSignatureAdapter, error) {
	switch name {
	case "RSA-2048-PSS":
		return &ClassicalSignatureAdapter{
			name: name,
			kind: sigRSAPSS,
			bits: 2048,
			sizes: qcrypto.KeySizes{
				PublicKeyBytes:      294, // DER PKIX SubjectPublicKeyInfo length for RSA-2048
				PrivateKeySpecBytes: 1192,
				SignatureBytes:      256,
			},
		}, nil
	case "RSA-3072-PSS":
		return &ClassicalSignatureAdapter{
			name: name,
			kind: sigRSAPSS,
			bits: 3072,
			sizes: qcrypto.KeySizes{
				PublicKeyBytes:      422,
				PrivateKeySpecBytes: 1768,
				SignatureBytes:      384,
			},
		}, nil
	case "ECDSA-P256":
		return &ClassicalSignatureAdapter{
			name:  name,
			kind:  sigECDSA,
			curve: elliptic.P256(),
			sizes: qcrypto.KeySizes{
				PublicKeyBytes:      65, // Uncompressed X9.62 point (91 DER)
				PrivateKeySpecBytes: 32,
				SignatureBytes:      71, // Typical ASN.1 DER ECDSA P-256 signature size
			},
		}, nil
	case "ECDSA-P384":
		return &ClassicalSignatureAdapter{
			name:  name,
			kind:  sigECDSA,
			curve: elliptic.P384(),
			sizes: qcrypto.KeySizes{
				PublicKeyBytes:      97,
				PrivateKeySpecBytes: 48,
				SignatureBytes:      103,
			},
		}, nil
	case "Ed25519":
		return &ClassicalSignatureAdapter{
			name: name,
			kind: sigEd25519,
			sizes: qcrypto.KeySizes{
				PublicKeyBytes:      ed25519.PublicKeySize,
				PrivateKeySpecBytes: ed25519.PrivateKeySize,
				SignatureBytes:      ed25519.SignatureSize,
			},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported classical signature scheme: %s", name)
	}
}

func (a *ClassicalSignatureAdapter) Name() string           { return a.name }
func (a *ClassicalSignatureAdapter) Classification() string { return "classical" }
func (a *ClassicalSignatureAdapter) Mode() string           { return "classical_signature" }
func (a *ClassicalSignatureAdapter) Sizes() qcrypto.KeySizes {
	return a.sizes
}

func (a *ClassicalSignatureAdapter) GenerateKeyPair() (any, any, error) {
	switch a.kind {
	case sigRSAPSS:
		priv, err := rsa.GenerateKey(rand.Reader, a.bits)
		if err != nil {
			return nil, nil, err
		}
		return &priv.PublicKey, priv, nil
	case sigECDSA:
		priv, err := ecdsa.GenerateKey(a.curve, rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return &priv.PublicKey, priv, nil
	case sigEd25519:
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, nil, err
		}
		return pub, priv, nil
	default:
		return nil, nil, fmt.Errorf("unknown signature kind")
	}
}

func (a *ClassicalSignatureAdapter) Sign(priv any, message []byte) ([]byte, error) {
	switch a.kind {
	case sigRSAPSS:
		key, ok := priv.(*rsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("invalid RSA private key")
		}
		digest := sha256.Sum256(message)
		return rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest[:], &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
		})

	case sigECDSA:
		key, ok := priv.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("invalid ECDSA private key")
		}
		var digest []byte
		if a.curve == elliptic.P384() {
			sum := sha512.Sum384(message)
			digest = sum[:]
		} else {
			sum := sha256.Sum256(message)
			digest = sum[:]
		}
		return ecdsa.SignASN1(rand.Reader, key, digest)

	case sigEd25519:
		key, ok := priv.(ed25519.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("invalid Ed25519 private key")
		}
		return ed25519.Sign(key, message), nil

	default:
		return nil, fmt.Errorf("unknown signature kind")
	}
}

func (a *ClassicalSignatureAdapter) Verify(pub any, message []byte, sig []byte) bool {
	switch a.kind {
	case sigRSAPSS:
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return false
		}
		digest := sha256.Sum256(message)
		err := rsa.VerifyPSS(key, crypto.SHA256, digest[:], sig, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash,
		})
		return err == nil

	case sigECDSA:
		key, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		var digest []byte
		if a.curve == elliptic.P384() {
			sum := sha512.Sum384(message)
			digest = sum[:]
		} else {
			sum := sha256.Sum256(message)
			digest = sum[:]
		}
		return ecdsa.VerifyASN1(key, digest, sig)

	case sigEd25519:
		key, ok := pub.(ed25519.PublicKey)
		if !ok {
			return false
		}
		return ed25519.Verify(key, message, sig)

	default:
		return false
	}
}
