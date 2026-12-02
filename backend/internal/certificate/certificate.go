package certificate

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"time"
)

var (
	// ErrPrivateKeyDetected is returned when uploaded data contains private key material.
	ErrPrivateKeyDetected = errors.New("private key material detected: Q-Migrate strictly forbids importing or storing private keys")
	// ErrNoCertificatesFound is returned when input contains no valid certificate blocks.
	ErrNoCertificatesFound = errors.New("no valid X.509 certificate found in provided content")
)

var privateKeyIndicators = []string{
	"BEGIN PRIVATE KEY",
	"BEGIN RSA PRIVATE KEY",
	"BEGIN EC PRIVATE KEY",
	"BEGIN DSA PRIVATE KEY",
	"BEGIN ENCRYPTED PRIVATE KEY",
	"BEGIN OPENSSH PRIVATE KEY",
}

// ParsedCertificate represents public metadata extracted from an X.509 certificate.
type ParsedCertificate struct {
	ChainPosition      int       `json:"chain_position"`
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	SerialNumber       string    `json:"serial_number"`
	SHA256Fingerprint  string    `json:"sha256_fingerprint"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	PublicKeyBits      int       `json:"public_key_bits"`
	PublicKeyCurve     string    `json:"public_key_curve,omitempty"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	IsCA               bool      `json:"is_ca"`
	IsSelfSigned       bool      `json:"is_self_signed"`
}

// CheckNoPrivateKey scans raw bytes for PEM private key headers and rejects if found.
func CheckNoPrivateKey(data []byte) error {
	upper := strings.ToUpper(string(data))
	for _, indicator := range privateKeyIndicators {
		if strings.Contains(upper, indicator) {
			return ErrPrivateKeyDetected
		}
	}
	return nil
}

// ParsePEMCertificates parses one or more PEM certificate blocks into ParsedCertificate structs.
func ParsePEMCertificates(pemData []byte) ([]*ParsedCertificate, error) {
	if err := CheckNoPrivateKey(pemData); err != nil {
		return nil, err
	}

	var results []*ParsedCertificate
	rest := pemData
	chainPos := 0

	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}

		if block.Type == "CERTIFICATE" || strings.HasSuffix(block.Type, "CERTIFICATE") {
			cert, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse certificate block %d: %w", chainPos, err)
			}
			results = append(results, FromX509(cert, chainPos))
			chainPos++
		}
	}

	if len(results) == 0 {
		return nil, ErrNoCertificatesFound
	}

	return results, nil
}

// FromX509 converts a standard *x509.Certificate to a ParsedCertificate.
func FromX509(cert *x509.Certificate, chainPosition int) *ParsedCertificate {
	fp := sha256.Sum256(cert.Raw)
	fpHex := strings.ToUpper(hex.EncodeToString(fp[:]))

	isSelfSigned := bytes.Equal(cert.RawSubject, cert.RawIssuer)

	pubKeyAlgo := cert.PublicKeyAlgorithm.String()
	pubKeyBits := 0
	pubKeyCurve := ""

	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		pubKeyBits = pub.N.BitLen()
	case *ecdsa.PublicKey:
		if pub.Curve != nil {
			pubKeyBits = pub.Curve.Params().BitSize
			pubKeyCurve = pub.Curve.Params().Name
		}
	case ed25519.PublicKey:
		pubKeyBits = 256
		pubKeyCurve = "Ed25519"
	}

	return &ParsedCertificate{
		ChainPosition:      chainPosition,
		Subject:            cert.Subject.String(),
		Issuer:             cert.Issuer.String(),
		SerialNumber:       cert.SerialNumber.String(),
		SHA256Fingerprint:  fpHex,
		PublicKeyAlgorithm: pubKeyAlgo,
		PublicKeyBits:      pubKeyBits,
		PublicKeyCurve:     pubKeyCurve,
		SignatureAlgorithm: cert.SignatureAlgorithm.String(),
		NotBefore:          cert.NotBefore.UTC(),
		NotAfter:           cert.NotAfter.UTC(),
		IsCA:               cert.IsCA,
		IsSelfSigned:       isSelfSigned,
	}
}
