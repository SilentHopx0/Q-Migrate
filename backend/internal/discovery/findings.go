package discovery

import (
	"strings"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/certificate"
	"github.com/google/uuid"
)

// CryptoFinding represents an identified cryptographic algorithm normalized across discovery sources.
type CryptoFinding struct {
	ID                   string `json:"id"`
	AssetID              string `json:"asset_id"`
	SourceTable          string `json:"source_table"`
	SourceRecordID       string `json:"source_record_id"`
	ComponentRole        string `json:"component_role"`
	AlgorithmName        string `json:"algorithm_name"`
	AlgorithmFamily      string `json:"algorithm_family"`
	KeySizeBits          int    `json:"key_size_bits"`
	Classification       string `json:"classification"`        // classical, pqc, hybrid, unknown
	QuantumVulnerability string `json:"quantum_vulnerability"` // broken_by_shor, weakened_by_grover, quantum_adequate_symmetric, hybrid_transitional, quantum_resistant, deprecated_classical
	HNDLRelevant         bool   `json:"hndl_relevant"`
	CreatedAt            string `json:"created_at"`
}

// ExtractTLSFindings normalizes a TLS observation and its certificate chain into distinct CryptoFindings.
func ExtractTLSFindings(assetID, observationID string, obs *TLSObservation) []*CryptoFinding {
	now := time.Now().UTC().Format(time.RFC3339)
	var findings []*CryptoFinding

	// 1. TLS Key Exchange (Immediate HNDL relevance)
	kexAlgo := obs.KeyExchangeAlgorithm
	kexGroup := obs.KeyExchangeGroup
	kexFullName := kexAlgo
	if kexGroup != "" && kexGroup != "Unknown" {
		kexFullName = kexAlgo + " (" + kexGroup + ")"
	}

	kexClass, kexVuln, kexHNDL := classifyKEX(kexFullName)
	findings = append(findings, &CryptoFinding{
		ID:                   uuid.New().String(),
		AssetID:              assetID,
		SourceTable:          "tls_observations",
		SourceRecordID:       observationID,
		ComponentRole:        "tls_key_exchange",
		AlgorithmName:        kexFullName,
		AlgorithmFamily:      extractFamily(kexAlgo),
		KeySizeBits:          0,
		Classification:       kexClass,
		QuantumVulnerability: kexVuln,
		HNDLRelevant:         kexHNDL,
		CreatedAt:            now,
	})

	// 2. TLS Symmetric Cipher
	cipherName := obs.CipherSuite
	symClass, symVuln := classifySymmetricCipher(cipherName)
	findings = append(findings, &CryptoFinding{
		ID:                   uuid.New().String(),
		AssetID:              assetID,
		SourceTable:          "tls_observations",
		SourceRecordID:       observationID,
		ComponentRole:        "tls_symmetric_cipher",
		AlgorithmName:        cipherName,
		AlgorithmFamily:      extractFamily(cipherName),
		KeySizeBits:          extractKeySizeFromCipher(cipherName),
		Classification:       symClass,
		QuantumVulnerability: symVuln,
		HNDLRelevant:         false,
		CreatedAt:            now,
	})

	// 3. Certificates (Separating Public Key vs. Signature Algorithm)
	for _, cert := range obs.Certificates {
		certFindings := ExtractCertificateFindings(assetID, cert.SerialNumber, cert)
		findings = append(findings, certFindings...)
	}

	return findings
}

// ExtractCertificateFindings produces separate findings for certificate public key and signature algorithm.
func ExtractCertificateFindings(assetID, certRecordID string, cert *certificate.ParsedCertificate) []*CryptoFinding {
	now := time.Now().UTC().Format(time.RFC3339)
	var findings []*CryptoFinding

	// Certificate Subject Public Key (Identity Authentication)
	pubKeyClass, pubKeyVuln := classifyAsymmetric(cert.PublicKeyAlgorithm, cert.PublicKeyBits)
	findings = append(findings, &CryptoFinding{
		ID:                   uuid.New().String(),
		AssetID:              assetID,
		SourceTable:          "certificates",
		SourceRecordID:       certRecordID,
		ComponentRole:        "certificate_pubkey",
		AlgorithmName:        cert.PublicKeyAlgorithm,
		AlgorithmFamily:      cert.PublicKeyAlgorithm,
		KeySizeBits:          cert.PublicKeyBits,
		Classification:       pubKeyClass,
		QuantumVulnerability: pubKeyVuln,
		HNDLRelevant:         false, // Authentication does not retroactively decrypt past traffic
		CreatedAt:            now,
	})

	// Certificate Signature Algorithm (CA Trust Chain)
	sigClass, sigVuln := classifyAsymmetric(cert.SignatureAlgorithm, cert.PublicKeyBits)
	findings = append(findings, &CryptoFinding{
		ID:                   uuid.New().String(),
		AssetID:              assetID,
		SourceTable:          "certificates",
		SourceRecordID:       certRecordID,
		ComponentRole:        "certificate_signature",
		AlgorithmName:        cert.SignatureAlgorithm,
		AlgorithmFamily:      extractFamily(cert.SignatureAlgorithm),
		KeySizeBits:          cert.PublicKeyBits,
		Classification:       sigClass,
		QuantumVulnerability: sigVuln,
		HNDLRelevant:         false,
		CreatedAt:            now,
	})

	return findings
}

// ExtractSSHFindings normalizes OpenSSH directives into CryptoFindings.
func ExtractSSHFindings(assetID, sshRecordID string, obs *SSHObservation) []*CryptoFinding {
	now := time.Now().UTC().Format(time.RFC3339)
	var findings []*CryptoFinding

	for _, kex := range obs.KexAlgorithms {
		kexClass, kexVuln, kexHNDL := classifyKEX(kex)
		findings = append(findings, &CryptoFinding{
			ID:                   uuid.New().String(),
			AssetID:              assetID,
			SourceTable:          "ssh_observations",
			SourceRecordID:       sshRecordID,
			ComponentRole:        "ssh_kex",
			AlgorithmName:        kex,
			AlgorithmFamily:      extractFamily(kex),
			KeySizeBits:          0,
			Classification:       kexClass,
			QuantumVulnerability: kexVuln,
			HNDLRelevant:         kexHNDL,
			CreatedAt:            now,
		})
	}

	for _, hostKey := range obs.HostKeyAlgorithms {
		hkClass, hkVuln := classifyAsymmetric(hostKey, 0)
		findings = append(findings, &CryptoFinding{
			ID:                   uuid.New().String(),
			AssetID:              assetID,
			SourceTable:          "ssh_observations",
			SourceRecordID:       sshRecordID,
			ComponentRole:        "ssh_host_key",
			AlgorithmName:        hostKey,
			AlgorithmFamily:      extractFamily(hostKey),
			KeySizeBits:          0,
			Classification:       hkClass,
			QuantumVulnerability: hkVuln,
			HNDLRelevant:         false,
			CreatedAt:            now,
		})
	}

	for _, cipher := range obs.Ciphers {
		symClass, symVuln := classifySymmetricCipher(cipher)
		findings = append(findings, &CryptoFinding{
			ID:                   uuid.New().String(),
			AssetID:              assetID,
			SourceTable:          "ssh_observations",
			SourceRecordID:       sshRecordID,
			ComponentRole:        "ssh_cipher",
			AlgorithmName:        cipher,
			AlgorithmFamily:      extractFamily(cipher),
			KeySizeBits:          extractKeySizeFromCipher(cipher),
			Classification:       symClass,
			QuantumVulnerability: symVuln,
			HNDLRelevant:         false,
			CreatedAt:            now,
		})
	}

	return findings
}

func classifyKEX(name string) (classification string, vulnerability string, hndl bool) {
	upper := strings.ToUpper(name)

	// Pure PQC key encapsulation (no classical prefix)
	if (upper == "ML-KEM-512" || upper == "ML-KEM-768" || upper == "ML-KEM-1024" || upper == "PQC KEM (ML-KEM-1024)") &&
		!strings.Contains(upper, "X25519") && !strings.Contains(upper, "P256") && !strings.Contains(upper, "P384") {
		return "pqc", "quantum_resistant", false
	}

	// Hybrid post-quantum key exchange
	if strings.Contains(upper, "MLKEM") || strings.Contains(upper, "ML-KEM") || strings.Contains(upper, "SNTRUP") || strings.Contains(upper, "KYBER") {
		return "hybrid", "hybrid_transitional", false
	}

	// Classical key exchange
	if strings.Contains(upper, "ECDHE") || strings.Contains(upper, "X25519") || strings.Contains(upper, "P-256") || strings.Contains(upper, "P256") || strings.Contains(upper, "DHE") || strings.Contains(upper, "RSA") {
		return "classical", "broken_by_shor", true
	}

	return "classical", "broken_by_shor", true
}

func classifyAsymmetric(name string, bits int) (classification string, vulnerability string) {
	upper := strings.ToUpper(name)

	// Post-quantum signature schemes
	if strings.Contains(upper, "ML-DSA") || strings.Contains(upper, "DILITHIUM") || strings.Contains(upper, "SLH-DSA") || strings.Contains(upper, "FALCON") {
		return "pqc", "quantum_resistant"
	}

	// Cryptographically broken legacy hash functions
	if strings.Contains(upper, "SHA1") || strings.Contains(upper, "MD5") {
		return "classical", "deprecated_classical"
	}

	// RSA and DSA key length checks (< 2048 bits is classically deprecated)
	if strings.Contains(upper, "RSA") || (strings.Contains(upper, "DSA") && !strings.Contains(upper, "ECDSA")) {
		if bits > 0 && bits < 2048 {
			return "classical", "deprecated_classical"
		}
		return "classical", "broken_by_shor"
	}

	// Modern Elliptic Curves (ECDSA, Ed25519) - 256/384/521 bits are modern classical, broken by Shor
	if strings.Contains(upper, "ECDSA") || strings.Contains(upper, "ED25519") {
		if bits > 0 && bits < 224 {
			return "classical", "deprecated_classical"
		}
		return "classical", "broken_by_shor"
	}

	return "classical", "broken_by_shor"
}

func classifySymmetricCipher(name string) (classification string, vulnerability string) {
	upper := strings.ToUpper(name)

	if strings.Contains(upper, "CBC") || strings.Contains(upper, "RC4") || strings.Contains(upper, "3DES") || strings.Contains(upper, "DES") {
		return "classical", "deprecated_classical"
	}

	// Specifically match 128-bit AES ciphers first (before matching SHA256 in suite name)
	if strings.Contains(upper, "AES_128") || strings.Contains(upper, "AES128") || strings.Contains(upper, "128_GCM") || strings.Contains(upper, "128-GCM") || strings.Contains(upper, "128_CBC") || strings.Contains(upper, "128-CBC") || strings.Contains(upper, "128-SHA") {
		return "classical", "weakened_by_grover"
	}

	// 256-bit symmetric ciphers
	if strings.Contains(upper, "AES_256") || strings.Contains(upper, "AES256") || strings.Contains(upper, "256_GCM") || strings.Contains(upper, "256-GCM") || strings.Contains(upper, "CHACHA20") {
		return "classical", "quantum_adequate_symmetric"
	}

	// Fallback general matching
	if strings.Contains(upper, "128") {
		return "classical", "weakened_by_grover"
	}
	if strings.Contains(upper, "256") {
		return "classical", "quantum_adequate_symmetric"
	}

	return "classical", "weakened_by_grover"
}

func extractFamily(name string) string {
	upper := strings.ToUpper(name)
	switch {
	case strings.Contains(upper, "ML-KEM"):
		return "ML-KEM"
	case strings.Contains(upper, "ML-DSA"):
		return "ML-DSA"
	case strings.Contains(upper, "RSA"):
		return "RSA"
	case strings.Contains(upper, "ECDSA") || strings.Contains(upper, "P-256") || strings.Contains(upper, "P-384"):
		return "ECDSA"
	case strings.Contains(upper, "X25519") || strings.Contains(upper, "CURVE25519"):
		return "X25519"
	case strings.Contains(upper, "ED25519"):
		return "Ed25519"
	case strings.Contains(upper, "AES"):
		return "AES"
	case strings.Contains(upper, "CHACHA20"):
		return "ChaCha20"
	default:
		return "Standard"
	}
}

func extractKeySizeFromCipher(name string) int {
	upper := strings.ToUpper(name)
	if strings.Contains(upper, "AES_128") || strings.Contains(upper, "AES128") || strings.Contains(upper, "128_GCM") || strings.Contains(upper, "128-GCM") || strings.Contains(upper, "128_CBC") || strings.Contains(upper, "128-CBC") || strings.Contains(upper, "128-SHA") {
		return 128
	}
	if strings.Contains(upper, "AES_256") || strings.Contains(upper, "AES256") || strings.Contains(upper, "256_GCM") || strings.Contains(upper, "256-GCM") || strings.Contains(upper, "CHACHA20") {
		return 256
	}
	if strings.Contains(upper, "128") {
		return 128
	}
	if strings.Contains(upper, "256") {
		return 256
	}
	return 0
}
