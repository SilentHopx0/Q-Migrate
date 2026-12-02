package assessment

// Rule represents a formal cryptographic assessment rule against post-quantum threats.
type Rule struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Category    string `json:"category"`
	Severity    string `json:"severity"` // critical, high, medium, low, info
	Threat      string `json:"threat"`
	Explanation string `json:"explanation"`
	Remediation string `json:"remediation"`
}

const CatalogVersion = "v1.0.0"

// RuleCatalog returns the standard catalog of PQC migration rules.
var RuleCatalog = []Rule{
	{
		ID:          "RULE-KEX-001",
		Title:       "Classical-Only Key Exchange (HNDL Exposure)",
		Category:    "Key Exchange",
		Severity:    "critical",
		Threat:      "Harvest-Now, Decrypt-Later (Shor's Algorithm)",
		Explanation: "Encrypted sessions that negotiate purely classical Diffie-Hellman or ECDH (e.g. X25519 or P-256) can be captured by adversaries today and retroactively decrypted once a cryptanalytically relevant quantum computer (CRQC) becomes operational.",
		Remediation: "Enable hybrid post-quantum key exchange (such as X25519MLKEM768 for TLS 1.3 or sntrup761x25519 for OpenSSH) to protect in-transit confidentiality immediately.",
	},
	{
		ID:          "RULE-CERT-002",
		Title:       "Classical Public Key in Digital Certificate",
		Category:    "Digital Certificates",
		Severity:    "high",
		Threat:      "Identity Impersonation & Forgery (Shor's Algorithm)",
		Explanation: "Certificates relying on RSA or ECDSA public keys and signatures will be vulnerable to forgery once quantum computers arrive. While past recorded traffic is not decrypted by breaking authentication, real-time quantum adversaries will be able to impersonate your servers.",
		Remediation: "Adopt automated short-lived certificate rotation (ACME) to establish cryptographic agility, and prepare to transition to ML-DSA (FIPS 204) or hybrid certificates as CA ecosystems mature.",
	},
	{
		ID:          "RULE-SYM-003",
		Title:       "Sub-256-Bit Symmetric Cipher Suite",
		Category:    "Symmetric Encryption",
		Severity:    "medium",
		Threat:      "Brute-Force Key Search Halving (Grover's Algorithm)",
		Explanation: "Grover's quantum algorithm halves the effective security level of symmetric ciphers. A 128-bit key drops to ~64 bits of quantum security (within reach of future quantum hardware), whereas a 256-bit key remains secure at ~128 bits.",
		Remediation: "Configure services to prioritize 256-bit symmetric AEAD ciphers such as AES-256-GCM or ChaCha20-Poly1305 over AES-128 suites.",
	},
	{
		ID:          "RULE-SSH-004",
		Title:       "OpenSSH Post-Quantum KEX Priority",
		Category:    "SSH Configuration",
		Severity:    "medium",
		Threat:      "Harvest-Now, Decrypt-Later for Administrative Access",
		Explanation: "OpenSSH 9.0+ supports post-quantum hybrid key exchange (sntrup761x25519-sha512@openssh.com). If the server or client configuration does not place hybrid KEX at the top of KexAlgorithms, administrative sessions remain vulnerable to capture and future decryption.",
		Remediation: "Prepend 'sntrup761x25519-sha512@openssh.com' to KexAlgorithms in /etc/ssh/sshd_config and reload the SSH daemon.",
	},
	{
		ID:          "RULE-TLS-005",
		Title:       "Legacy TLS Protocol or Non-Forward-Secret Suite",
		Category:    "Protocol Standards",
		Severity:    "high",
		Threat:      "Protocol Degradation & Loss of Forward Secrecy",
		Explanation: "TLS versions older than 1.2 or static RSA key exchange suites lack Perfect Forward Secrecy (PFS). Compromise of the long-term private key allows instant decryption of all past sessions even without quantum computers.",
		Remediation: "Enforce TLS 1.3 as the default protocol (with TLS 1.2 as a minimum fallback), and disable all static RSA, 3DES, and CBC-mode cipher suites.",
	},
}

// GetRuleByID looks up a rule in the catalog.
func GetRuleByID(id string) *Rule {
	for _, r := range RuleCatalog {
		if r.ID == id {
			return &r
		}
	}
	return nil
}
