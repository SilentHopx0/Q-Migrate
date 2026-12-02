package simulation_test

import (
	"context"
	"strings"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/SilentHopx0/q-migrate/backend/internal/simulation"
)

func TestSimulationKEMAndZeroKeyPersistence(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate failed: %v", err)
	}

	secretMarker := "Q-Migrate secret lab payload that must not leak into DB"
	resp, err := simulation.RunKEM(ctx, db, simulation.KEMRequest{
		Scheme:               "X25519MLKEM768",
		PayloadText:          secretMarker,
		EncryptPayloadAES256: true,
	}, 1048576)
	if err != nil {
		t.Fatalf("RunKEM failed: %v", err)
	}

	if !resp.SharedSecretMatched || !resp.AEADRoundTripVerified {
		t.Errorf("expected KEM + AEAD roundtrip to verify, got %+v", resp)
	}
	if resp.PrivateKeyPersisted {
		t.Errorf("expected PrivateKeyPersisted=false")
	}
	if resp.SizesBytes.PublicKey == 0 || resp.SizesBytes.Ciphertext == 0 || resp.SizesBytes.AEADCiphertext == 0 {
		t.Errorf("expected non-zero protocol byte sizes, got %+v", resp.SizesBytes)
	}

	runs, err := simulation.ListSimulations(ctx, db, 10)
	if err != nil {
		t.Fatalf("ListSimulations failed: %v", err)
	}
	if len(runs) != 1 {
		t.Fatalf("expected 1 stored simulation run, got %d", len(runs))
	}
	if strings.Contains(runs[0].MetadataJSON, secretMarker) {
		t.Errorf("DB metadata must never store plaintext payload")
	}
}

func TestSimulationSignatureAndTamperTest(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate failed: %v", err)
	}

	for _, scheme := range []string{"ML-DSA-65", "Ed25519+ML-DSA-65", "RSA-2048-PSS"} {
		resp, err := simulation.RunSignature(ctx, db, simulation.SignatureRequest{
			Scheme:     scheme,
			Message:    "Check PQC integrity",
			TamperTest: true,
		}, 1048576)
		if err != nil {
			t.Fatalf("RunSignature(%s) failed: %v", scheme, err)
		}
		if !resp.SignatureVerified || !resp.TamperRejected {
			t.Errorf("%s expected verified & tamper rejected, got %+v", scheme, resp)
		}
		if resp.PrivateKeyPersisted {
			t.Errorf("%s expected PrivateKeyPersisted=false", scheme)
		}
	}
}
