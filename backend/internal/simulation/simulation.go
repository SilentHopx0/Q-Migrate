package simulation

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/crypto/classical"
	"github.com/SilentHopx0/q-migrate/backend/internal/crypto/registry"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/google/uuid"
)

// KEMRequest represents a request to run an in-memory KEM experiment.
type KEMRequest struct {
	Scheme                string `json:"scheme"`
	PayloadText           string `json:"payload_text"`
	EncryptPayloadAES256  bool   `json:"encrypt_payload_aes256_gcm"`
}

// KEMSizes holds public protocol byte footprints.
type KEMSizes struct {
	PublicKey      int `json:"public_key"`
	PrivateKeySpec int `json:"private_key_spec"`
	Ciphertext     int `json:"ciphertext"`
	SharedSecret   int `json:"shared_secret"`
	AEADCiphertext int `json:"aead_ciphertext,omitempty"`
}

// KEMTimings holds execution timings in microseconds.
type KEMTimings struct {
	Keygen      int64 `json:"keygen"`
	Encapsulate int64 `json:"encapsulate"`
	Decapsulate int64 `json:"decapsulate"`
	Total       int64 `json:"total"`
}

// KEMResponse reports verified in-memory KEM simulation metrics without secret key material.
type KEMResponse struct {
	SimulationID          string     `json:"simulation_id"`
	Mode                  string     `json:"mode"`
	Scheme                string     `json:"scheme"`
	Classification        string     `json:"classification"`
	SharedSecretMatched   bool       `json:"shared_secret_matched"`
	AEADRoundTripVerified bool       `json:"aead_round_trip_verified"`
	SizesBytes            KEMSizes   `json:"sizes_bytes"`
	TimingsUs             KEMTimings `json:"timings_us"`
	PrivateKeyPersisted   bool       `json:"private_key_persisted"`
	CreatedAt             string     `json:"created_at"`
}

// SignatureRequest represents a request to run an in-memory digital signature simulation.
type SignatureRequest struct {
	Scheme     string `json:"scheme"`
	Message    string `json:"message"`
	TamperTest bool   `json:"tamper_test"`
}

// SignatureSizes holds public protocol byte sizes.
type SignatureSizes struct {
	PublicKey      int `json:"public_key"`
	PrivateKeySpec int `json:"private_key_spec"`
	Signature      int `json:"signature"`
}

// SignatureTimings holds execution timings in microseconds.
type SignatureTimings struct {
	Keygen int64 `json:"keygen"`
	Sign   int64 `json:"sign"`
	Verify int64 `json:"verify"`
	Total  int64 `json:"total"`
}

// SignatureResponse reports verified in-memory digital signature metrics without secrets.
type SignatureResponse struct {
	SimulationID           string           `json:"simulation_id"`
	Mode                   string           `json:"mode"`
	Scheme                 string           `json:"scheme"`
	Classification         string           `json:"classification"`
	SignatureVerified      bool             `json:"signature_verified"`
	TamperRejected         bool             `json:"tamper_rejected"`
	SizesBytes             SignatureSizes   `json:"sizes_bytes"`
	TimingsUs              SignatureTimings `json:"timings_us"`
	InteroperabilityNotice string           `json:"interoperability_notice"`
	PrivateKeyPersisted    bool             `json:"private_key_persisted"`
	CreatedAt              string           `json:"created_at"`
}

// SimulationSummary represents a stored non-secret row from simulation_runs.
type SimulationSummary struct {
	ID                string `json:"id"`
	Mode              string `json:"mode"`
	SchemeName        string `json:"scheme_name"`
	Verified          bool   `json:"verified"`
	PublicKeyBytes    int    `json:"public_key_bytes"`
	CiphertextBytes   int    `json:"ciphertext_bytes"`
	SignatureBytes    int    `json:"signature_bytes"`
	SharedSecretBytes int    `json:"shared_secret_bytes"`
	TotalDurationUs   int64  `json:"total_duration_us"`
	MetadataJSON      string `json:"metadata_json"`
	CreatedAt         string `json:"created_at"`
}

// RunKEM executes an ephemeral in-memory Key Encapsulation roundtrip and records non-secret metrics.
func RunKEM(ctx context.Context, db *database.DB, req KEMRequest, maxPayloadBytes int64) (*KEMResponse, error) {
	if maxPayloadBytes > 0 && int64(len(req.PayloadText)) > maxPayloadBytes {
		return nil, fmt.Errorf("payload_text exceeds maximum limit of %d bytes", maxPayloadBytes)
	}

	adapter, err := registry.ResolveKEM(req.Scheme)
	if err != nil {
		return nil, err
	}

	totalStart := time.Now()

	t0 := time.Now()
	pub, priv, err := adapter.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("keygen failed: %w", err)
	}
	keygenUs := time.Since(t0).Microseconds()

	t1 := time.Now()
	ct, ssEnc, err := adapter.Encapsulate(pub)
	if err != nil {
		return nil, fmt.Errorf("encapsulate failed: %w", err)
	}
	encUs := time.Since(t1).Microseconds()

	t2 := time.Now()
	ssDec, err := adapter.Decapsulate(priv, ct)
	if err != nil {
		return nil, fmt.Errorf("decapsulate failed: %w", err)
	}
	decUs := time.Since(t2).Microseconds()

	matched := len(ssEnc) > 0 && subtle.ConstantTimeCompare(ssEnc, ssDec) == 1

	aeadVerified := false
	aeadCipherLen := 0
	if req.EncryptPayloadAES256 && matched {
		plaintext := []byte(req.PayloadText)
		sealed, err := classical.WrapWithHKDFAES256GCM(ssEnc, plaintext)
		if err != nil {
			return nil, fmt.Errorf("AEAD payload wrap failed: %w", err)
		}
		aeadCipherLen = len(sealed)

		unwrapped, err := classical.UnwrapWithHKDFAES256GCM(ssDec, sealed)
		if err != nil {
			return nil, fmt.Errorf("AEAD payload unwrap failed: %w", err)
		}
		aeadVerified = bytes.Equal(plaintext, unwrapped)
	}

	// Explicitly clear ephemeral shared secrets after verification
	clearBytes(ssEnc)
	clearBytes(ssDec)

	totalUs := time.Since(totalStart).Microseconds()
	specSizes := adapter.Sizes()
	simID := uuid.New().String()
	now := time.Now().UTC().Format(time.RFC3339)

	resp := &KEMResponse{
		SimulationID:          simID,
		Mode:                  adapter.Mode(),
		Scheme:                adapter.Name(),
		Classification:        adapter.Classification(),
		SharedSecretMatched:   matched,
		AEADRoundTripVerified: aeadVerified,
		SizesBytes: KEMSizes{
			PublicKey:      specSizes.PublicKeyBytes,
			PrivateKeySpec: specSizes.PrivateKeySpecBytes,
			Ciphertext:     len(ct),
			SharedSecret:   specSizes.SharedSecretBytes,
			AEADCiphertext: aeadCipherLen,
		},
		TimingsUs: KEMTimings{
			Keygen:      keygenUs,
			Encapsulate: encUs,
			Decapsulate: decUs,
			Total:       totalUs,
		},
		PrivateKeyPersisted: false,
		CreatedAt:           now,
	}

	if db != nil {
		verified := matched && (!req.EncryptPayloadAES256 || aeadVerified)
		meta, _ := json.Marshal(map[string]any{
			"aead_enabled":             req.EncryptPayloadAES256,
			"aead_round_trip_verified": aeadVerified,
			"aead_ciphertext_bytes":    aeadCipherLen,
			"timings_us":               resp.TimingsUs,
		})
		if err := persistSimulationRun(ctx, db, SimulationSummary{
			ID:                simID,
			Mode:              resp.Mode,
			SchemeName:        resp.Scheme,
			Verified:          verified,
			PublicKeyBytes:    resp.SizesBytes.PublicKey,
			CiphertextBytes:   resp.SizesBytes.Ciphertext,
			SharedSecretBytes: resp.SizesBytes.SharedSecret,
			TotalDurationUs:   totalUs,
			MetadataJSON:      string(meta),
			CreatedAt:         now,
		}); err != nil {
			return nil, fmt.Errorf("failed to persist simulation metrics: %w", err)
		}
	}

	return resp, nil
}

// RunSignature executes an ephemeral in-memory signature roundtrip with optional tamper check.
func RunSignature(ctx context.Context, db *database.DB, req SignatureRequest, maxPayloadBytes int64) (*SignatureResponse, error) {
	if maxPayloadBytes > 0 && int64(len(req.Message)) > maxPayloadBytes {
		return nil, fmt.Errorf("message exceeds maximum limit of %d bytes", maxPayloadBytes)
	}

	adapter, err := registry.ResolveSignature(req.Scheme)
	if err != nil {
		return nil, err
	}

	msg := []byte(req.Message)
	if len(msg) == 0 {
		msg = []byte("Q-Migrate post-quantum artifact verification test")
	}

	totalStart := time.Now()

	t0 := time.Now()
	pub, priv, err := adapter.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("keygen failed: %w", err)
	}
	keygenUs := time.Since(t0).Microseconds()

	t1 := time.Now()
	sig, err := adapter.Sign(priv, msg)
	if err != nil {
		return nil, fmt.Errorf("sign failed: %w", err)
	}
	signUs := time.Since(t1).Microseconds()

	t2 := time.Now()
	verified := adapter.Verify(pub, msg, sig)
	verifyUs := time.Since(t2).Microseconds()

	tamperRejected := false
	if req.TamperTest {
		tampered := make([]byte, len(msg))
		copy(tampered, msg)
		tampered[0] ^= 0x01
		tamperRejected = !adapter.Verify(pub, tampered, sig)
	}

	totalUs := time.Since(totalStart).Microseconds()
	specSizes := adapter.Sizes()
	simID := uuid.New().String()
	now := time.Now().UTC().Format(time.RFC3339)

	notice := "Controlled lab simulation only; does not imply standard X.509/TLS PKI interoperability."
	if adapter.Classification() == "hybrid" {
		notice = "Controlled dual-signature hybrid lab experiment (Ed25519 + ML-DSA-65); not a browser-recognized X.509 profile."
	}

	resp := &SignatureResponse{
		SimulationID:      simID,
		Mode:              adapter.Mode(),
		Scheme:            adapter.Name(),
		Classification:    adapter.Classification(),
		SignatureVerified: verified,
		TamperRejected:    tamperRejected,
		SizesBytes: SignatureSizes{
			PublicKey:      specSizes.PublicKeyBytes,
			PrivateKeySpec: specSizes.PrivateKeySpecBytes,
			Signature:      len(sig),
		},
		TimingsUs: SignatureTimings{
			Keygen: keygenUs,
			Sign:   signUs,
			Verify: verifyUs,
			Total:  totalUs,
		},
		InteroperabilityNotice: notice,
		PrivateKeyPersisted:    false,
		CreatedAt:              now,
	}

	if db != nil {
		overallOK := verified && (!req.TamperTest || tamperRejected)
		meta, _ := json.Marshal(map[string]any{
			"tamper_tested":   req.TamperTest,
			"tamper_rejected": tamperRejected,
			"timings_us":      resp.TimingsUs,
		})
		if err := persistSimulationRun(ctx, db, SimulationSummary{
			ID:              simID,
			Mode:            resp.Mode,
			SchemeName:      resp.Scheme,
			Verified:        overallOK,
			PublicKeyBytes:  resp.SizesBytes.PublicKey,
			SignatureBytes:  resp.SizesBytes.Signature,
			TotalDurationUs: totalUs,
			MetadataJSON:    string(meta),
			CreatedAt:       now,
		}); err != nil {
			return nil, fmt.Errorf("failed to persist simulation metrics: %w", err)
		}
	}

	return resp, nil
}

// ListSimulations returns recent non-secret simulation run metrics.
func ListSimulations(ctx context.Context, db *database.DB, limit int) ([]SimulationSummary, error) {
	if limit <= 0 || limit > 100 {
		limit = 25
	}

	rows, err := db.SQL.QueryContext(ctx, `
		SELECT id, mode, scheme_name, verified, public_key_bytes, ciphertext_bytes,
		       signature_bytes, shared_secret_bytes, total_duration_us, metadata_json, created_at
		FROM simulation_runs
		ORDER BY created_at DESC
		LIMIT ?
	`, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to list simulation runs: %w", err)
	}
	defer rows.Close()

	runs := make([]SimulationSummary, 0)
	for rows.Next() {
		var s SimulationSummary
		var verInt int
		if err := rows.Scan(
			&s.ID, &s.Mode, &s.SchemeName, &verInt, &s.PublicKeyBytes, &s.CiphertextBytes,
			&s.SignatureBytes, &s.SharedSecretBytes, &s.TotalDurationUs, &s.MetadataJSON, &s.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan simulation row: %w", err)
		}
		s.Verified = (verInt == 1)
		runs = append(runs, s)
	}
	return runs, nil
}

func persistSimulationRun(ctx context.Context, db *database.DB, s SimulationSummary) error {
	verInt := 0
	if s.Verified {
		verInt = 1
	}
	_, err := db.SQL.ExecContext(ctx, `
		INSERT INTO simulation_runs (
			id, mode, scheme_name, verified, public_key_bytes, ciphertext_bytes,
			signature_bytes, shared_secret_bytes, total_duration_us, metadata_json, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, s.ID, s.Mode, s.SchemeName, verInt, s.PublicKeyBytes, s.CiphertextBytes,
		s.SignatureBytes, s.SharedSecretBytes, s.TotalDurationUs, s.MetadataJSON, s.CreatedAt)
	return err
}

func clearBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
