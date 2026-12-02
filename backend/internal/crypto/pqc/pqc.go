package pqc

import (
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	qcrypto "github.com/SilentHopx0/q-migrate/backend/internal/crypto"
	"github.com/SilentHopx0/q-migrate/backend/internal/crypto/classical"
	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/hybrid"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	kemschemes "github.com/cloudflare/circl/kem/schemes"
	"github.com/cloudflare/circl/sign"
	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	signschemes "github.com/cloudflare/circl/sign/schemes"
)

// CIRCLKEMAdapter wraps any Cloudflare CIRCL kem.Scheme behind KEMAdapter.
type CIRCLKEMAdapter struct {
	name           string
	classification string
	mode           string
	scheme         kem.Scheme
}

// NewCIRCLKEM resolves a post-quantum or hybrid KEM scheme backed by Cloudflare CIRCL.
func NewCIRCLKEM(name string) (*CIRCLKEMAdapter, error) {
	var scheme kem.Scheme
	classification := "pqc"
	mode := "pqc_kem"

	switch name {
	case "ML-KEM-512":
		scheme = mlkem512.Scheme()
	case "ML-KEM-768":
		scheme = mlkem768.Scheme()
	case "ML-KEM-1024":
		scheme = mlkem1024.Scheme()
	case "X25519MLKEM768":
		scheme = hybrid.X25519MLKEM768()
		classification = "hybrid"
		mode = "hybrid_kem"
	case "Kyber768X25519":
		scheme = hybrid.Kyber768X25519()
		classification = "hybrid"
		mode = "hybrid_kem"
	case "Kyber512X25519":
		scheme = hybrid.Kyber512X25519()
		classification = "hybrid"
		mode = "hybrid_kem"
	case "P256Kyber768Draft00":
		scheme = hybrid.P256Kyber768Draft00()
		classification = "hybrid"
		mode = "hybrid_kem"
	default:
		scheme = kemschemes.ByName(name)
		if scheme == nil {
			return nil, fmt.Errorf("unsupported PQC/hybrid KEM scheme: %s", name)
		}
		upper := strings.ToUpper(name)
		if strings.Contains(upper, "X25519") || strings.Contains(upper, "X448") || strings.Contains(upper, "P256") {
			classification = "hybrid"
			mode = "hybrid_kem"
		}
	}

	return &CIRCLKEMAdapter{
		name:           name,
		classification: classification,
		mode:           mode,
		scheme:         scheme,
	}, nil
}

func (a *CIRCLKEMAdapter) Name() string           { return a.name }
func (a *CIRCLKEMAdapter) Classification() string { return a.classification }
func (a *CIRCLKEMAdapter) Mode() string           { return a.mode }
func (a *CIRCLKEMAdapter) Sizes() qcrypto.KeySizes {
	return qcrypto.KeySizes{
		PublicKeyBytes:      a.scheme.PublicKeySize(),
		PrivateKeySpecBytes: a.scheme.PrivateKeySize(),
		CiphertextBytes:     a.scheme.CiphertextSize(),
		SharedSecretBytes:   a.scheme.SharedKeySize(),
	}
}

func (a *CIRCLKEMAdapter) GenerateKeyPair() (any, any, error) {
	return a.scheme.GenerateKeyPair()
}

func (a *CIRCLKEMAdapter) Encapsulate(pub any) ([]byte, []byte, error) {
	pk, ok := pub.(kem.PublicKey)
	if !ok || pk == nil {
		return nil, nil, errors.New("invalid CIRCL KEM public key")
	}
	return a.scheme.Encapsulate(pk)
}

func (a *CIRCLKEMAdapter) Decapsulate(priv any, ct []byte) ([]byte, error) {
	sk, ok := priv.(kem.PrivateKey)
	if !ok || sk == nil {
		return nil, errors.New("invalid CIRCL KEM private key")
	}
	return a.scheme.Decapsulate(sk, ct)
}

// CIRCLSignatureAdapter wraps any Cloudflare CIRCL sign.Scheme behind SignatureAdapter.
type CIRCLSignatureAdapter struct {
	name   string
	scheme sign.Scheme
}

// NewCIRCLSignature resolves a NIST FIPS 204 ML-DSA (or supported CIRCL) signature scheme.
func NewCIRCLSignature(name string) (*CIRCLSignatureAdapter, error) {
	var scheme sign.Scheme
	switch name {
	case "ML-DSA-44":
		scheme = mldsa44.Scheme()
	case "ML-DSA-65":
		scheme = mldsa65.Scheme()
	case "ML-DSA-87":
		scheme = mldsa87.Scheme()
	default:
		scheme = signschemes.ByName(name)
		if scheme == nil {
			return nil, fmt.Errorf("unsupported PQC signature scheme: %s", name)
		}
	}

	return &CIRCLSignatureAdapter{
		name:   name,
		scheme: scheme,
	}, nil
}

func (a *CIRCLSignatureAdapter) Name() string           { return a.name }
func (a *CIRCLSignatureAdapter) Classification() string { return "pqc" }
func (a *CIRCLKEMAdapter) SchemeName() string           { return a.scheme.Name() }
func (a *CIRCLSignatureAdapter) Mode() string           { return "pqc_signature" }
func (a *CIRCLSignatureAdapter) Sizes() qcrypto.KeySizes {
	return qcrypto.KeySizes{
		PublicKeyBytes:      a.scheme.PublicKeySize(),
		PrivateKeySpecBytes: a.scheme.PrivateKeySize(),
		SignatureBytes:      a.scheme.SignatureSize(),
	}
}

func (a *CIRCLSignatureAdapter) GenerateKeyPair() (any, any, error) {
	return a.scheme.GenerateKey()
}

func (a *CIRCLSignatureAdapter) Sign(priv any, message []byte) ([]byte, error) {
	sk, ok := priv.(sign.PrivateKey)
	if !ok || sk == nil {
		return nil, errors.New("invalid CIRCL private key")
	}
	return a.scheme.Sign(sk, message, nil), nil
}

func (a *CIRCLSignatureAdapter) Verify(pub any, message []byte, sig []byte) bool {
	pk, ok := pub.(sign.PublicKey)
	if !ok || pk == nil {
		return false
	}
	return a.scheme.Verify(pk, message, sig, nil)
}

// DualHybridSignatureAdapter implements controlled Ed25519 + ML-DSA-65 dual-signature mode
// for isolated lab simulation (never claims X.509/TLS standard PKI interoperability).
type DualHybridSignatureAdapter struct {
	classical *classical.ClassicalSignatureAdapter
	pqc       *CIRCLSignatureAdapter
}

type dualPubKey struct {
	Classical any
	PQC       any
}

type dualPrivKey struct {
	Classical any
	PQC       any
}

// NewDualHybridSignature creates the controlled dual-signature Ed25519+ML-DSA-65 adapter.
func NewDualHybridSignature() (*DualHybridSignatureAdapter, error) {
	ed, err := classical.NewClassicalSignature("Ed25519")
	if err != nil {
		return nil, err
	}
	mldsa, err := NewCIRCLSignature("ML-DSA-65")
	if err != nil {
		return nil, err
	}
	return &DualHybridSignatureAdapter{
		classical: ed,
		pqc:       mldsa,
	}, nil
}

func (a *DualHybridSignatureAdapter) Name() string           { return "Ed25519+ML-DSA-65" }
func (a *DualHybridSignatureAdapter) Classification() string { return "hybrid" }
func (a *DualHybridSignatureAdapter) Mode() string           { return "hybrid_signature" }
func (a *DualHybridSignatureAdapter) Sizes() qcrypto.KeySizes {
	cSizes := a.classical.Sizes()
	pSizes := a.pqc.Sizes()
	return qcrypto.KeySizes{
		PublicKeyBytes:      cSizes.PublicKeyBytes + pSizes.PublicKeyBytes,
		PrivateKeySpecBytes: cSizes.PrivateKeySpecBytes + pSizes.PrivateKeySpecBytes,
		SignatureBytes:      cSizes.SignatureBytes + pSizes.SignatureBytes + 2, // +2B length header for container framing
	}
}

func (a *DualHybridSignatureAdapter) GenerateKeyPair() (any, any, error) {
	cPub, cPriv, err := a.classical.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	pPub, pPriv, err := a.pqc.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	return &dualPubKey{Classical: cPub, PQC: pPub}, &dualPrivKey{Classical: cPriv, PQC: pPriv}, nil
}

func (a *DualHybridSignatureAdapter) Sign(priv any, message []byte) ([]byte, error) {
	k, ok := priv.(*dualPrivKey)
	if !ok || k == nil {
		return nil, errors.New("invalid dual-signature private key")
	}
	cSig, err := a.classical.Sign(k.Classical, message)
	if err != nil {
		return nil, err
	}
	pSig, err := a.pqc.Sign(k.PQC, message)
	if err != nil {
		return nil, err
	}

	// Length-prefixed encoding: [uint16 len(cSig) || cSig || pSig]
	out := make([]byte, 2+len(cSig)+len(pSig))
	binary.BigEndian.PutUint16(out[:2], uint16(len(cSig)))
	copy(out[2:], cSig)
	copy(out[2+len(cSig):], pSig)
	return out, nil
}

func (a *DualHybridSignatureAdapter) Verify(pub any, message []byte, sig []byte) bool {
	k, ok := pub.(*dualPubKey)
	if !ok || k == nil || len(sig) < 2+ed25519.SignatureSize {
		return false
	}
	cLen := int(binary.BigEndian.Uint16(sig[:2]))
	if cLen <= 0 || 2+cLen >= len(sig) {
		return false
	}
	cSig := sig[2 : 2+cLen]
	pSig := sig[2+cLen:]

	return a.classical.Verify(k.Classical, message, cSig) && a.pqc.Verify(k.PQC, message, pSig)
}
