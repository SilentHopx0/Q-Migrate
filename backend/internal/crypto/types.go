package crypto

// KeySizes reports specification and runtime byte lengths without exposing any secret key material.
type KeySizes struct {
	PublicKeyBytes       int `json:"public_key_bytes"`
	PrivateKeySpecBytes  int `json:"private_key_spec_bytes"` // Integer spec size only; never key material
	CiphertextBytes      int `json:"ciphertext_bytes,omitempty"`
	SignatureBytes       int `json:"signature_bytes,omitempty"`
	SharedSecretBytes    int `json:"shared_secret_bytes,omitempty"`
}

// KEMAdapter defines a uniform ephemeral interface for Classical, PQC, and Hybrid KEMs.
type KEMAdapter interface {
	Name() string
	Classification() string // classical, pqc, hybrid
	Mode() string           // classical_kem, pqc_kem, hybrid_kem
	Sizes() KeySizes
	GenerateKeyPair() (pub any, priv any, err error)
	Encapsulate(pub any) (ct []byte, ss []byte, err error)
	Decapsulate(priv any, ct []byte) (ss []byte, err error)
}

// SignatureAdapter defines a uniform ephemeral interface for Classical, PQC, and Hybrid signatures.
type SignatureAdapter interface {
	Name() string
	Classification() string // classical, pqc, hybrid
	Mode() string           // classical_signature, pqc_signature, hybrid_signature
	Sizes() KeySizes
	GenerateKeyPair() (pub any, priv any, err error)
	Sign(priv any, message []byte) (sig []byte, err error)
	Verify(pub any, message []byte, sig []byte) bool
}
