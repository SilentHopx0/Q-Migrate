package classical

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	qcrypto "github.com/SilentHopx0/q-migrate/backend/internal/crypto"
)

const (
	aeadSaltBytes  = 16
	aeadNonceBytes = 12
	aeadHKDFInfo   = "q-migrate-kem-dem-aead-v1"
)

// ECDHKEMAdapter wraps Go stdlib crypto/ecdh behind the KEMAdapter interface
// using ephemeral Diffie-Hellman key agreement (ephemeral peer public key acts as ciphertext).
type ECDHKEMAdapter struct {
	name  string
	curve ecdh.Curve
	sizes qcrypto.KeySizes
}

// NewECDHKEM creates a classical ECDH adapter ("ECDH-X25519", "ECDH-P256", or "ECDH-P384").
func NewECDHKEM(name string) (*ECDHKEMAdapter, error) {
	switch name {
	case "ECDH-X25519":
		return &ECDHKEMAdapter{
			name:  name,
			curve: ecdh.X25519(),
			sizes: qcrypto.KeySizes{PublicKeyBytes: 32, PrivateKeySpecBytes: 32, CiphertextBytes: 32, SharedSecretBytes: 32},
		}, nil
	case "ECDH-P256":
		return &ECDHKEMAdapter{
			name:  name,
			curve: ecdh.P256(),
			sizes: qcrypto.KeySizes{PublicKeyBytes: 65, PrivateKeySpecBytes: 32, CiphertextBytes: 65, SharedSecretBytes: 32},
		}, nil
	case "ECDH-P384":
		return &ECDHKEMAdapter{
			name:  name,
			curve: ecdh.P384(),
			sizes: qcrypto.KeySizes{PublicKeyBytes: 97, PrivateKeySpecBytes: 48, CiphertextBytes: 97, SharedSecretBytes: 48},
		}, nil
	default:
		return nil, fmt.Errorf("unsupported classical KEM scheme: %s", name)
	}
}

func (a *ECDHKEMAdapter) Name() string           { return a.name }
func (a *ECDHKEMAdapter) Classification() string { return "classical" }
func (a *ECDHKEMAdapter) Mode() string           { return "classical_kem" }
func (a *ECDHKEMAdapter) Sizes() qcrypto.KeySizes {
	return a.sizes
}

func (a *ECDHKEMAdapter) GenerateKeyPair() (any, any, error) {
	priv, err := a.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return priv.PublicKey(), priv, nil
}

func (a *ECDHKEMAdapter) Encapsulate(pub any) ([]byte, []byte, error) {
	recipientPub, ok := pub.(*ecdh.PublicKey)
	if !ok || recipientPub == nil {
		return nil, nil, errors.New("invalid ECDH public key")
	}

	ephemPriv, err := a.curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	shared, err := ephemPriv.ECDH(recipientPub)
	if err != nil {
		return nil, nil, err
	}

	return ephemPriv.PublicKey().Bytes(), shared, nil
}

func (a *ECDHKEMAdapter) Decapsulate(priv any, ct []byte) ([]byte, error) {
	recipientPriv, ok := priv.(*ecdh.PrivateKey)
	if !ok || recipientPriv == nil {
		return nil, errors.New("invalid ECDH private key")
	}

	ephemPub, err := a.curve.NewPublicKey(ct)
	if err != nil {
		return nil, err
	}

	return recipientPriv.ECDH(ephemPub)
}

// WrapWithHKDFAES256GCM derives a 256-bit key using HKDF-SHA256 from sharedSecret and encrypts
// plaintext using AES-256-GCM with a fresh random 16-byte salt and 96-bit nonce.
// Output format: [salt (16B) || nonce (12B) || ciphertext+tag].
func WrapWithHKDFAES256GCM(sharedSecret, plaintext []byte) ([]byte, error) {
	if len(sharedSecret) == 0 {
		return nil, errors.New("shared secret cannot be empty")
	}

	salt := make([]byte, aeadSaltBytes)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, fmt.Errorf("failed to generate HKDF salt: %w", err)
	}

	key, err := hkdf.Key(sha256.New, sharedSecret, salt, aeadHKDFInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("HKDF key derivation failed: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aeadNonceBytes)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate AEAD nonce: %w", err)
	}

	sealed := gcm.Seal(nil, nonce, plaintext, nil)
	out := make([]byte, 0, aeadSaltBytes+aeadNonceBytes+len(sealed))
	out = append(out, salt...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// UnwrapWithHKDFAES256GCM derives the AES-256 key from sharedSecret + embedded salt and decrypts the sealed payload.
func UnwrapWithHKDFAES256GCM(sharedSecret, sealed []byte) ([]byte, error) {
	if len(sealed) < aeadSaltBytes+aeadNonceBytes+16 {
		return nil, errors.New("malformed AEAD payload: too short")
	}

	salt := sealed[:aeadSaltBytes]
	nonce := sealed[aeadSaltBytes : aeadSaltBytes+aeadNonceBytes]
	ct := sealed[aeadSaltBytes+aeadNonceBytes:]

	key, err := hkdf.Key(sha256.New, sharedSecret, salt, aeadHKDFInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("HKDF key derivation failed: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return nil, fmt.Errorf("AEAD decryption/authentication failed: %w", err)
	}
	return plaintext, nil
}
