package benchmark_test

import (
	"context"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/benchmark"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

func TestBenchmarkRunKEMAndSignature(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate failed: %v", err)
	}

	// KEM suite
	kemSuite, err := benchmark.RunSuite(ctx, db, benchmark.RunRequest{
		Name:       "KEM Latency Baseline",
		Category:   "kem",
		Algorithms: []string{"ECDH-X25519", "ML-KEM-768", "X25519MLKEM768"},
		Iterations: 10,
	}, 5000)
	if err != nil {
		t.Fatalf("RunSuite(kem) failed: %v", err)
	}
	if len(kemSuite.Results) != 3 {
		t.Fatalf("expected 3 KEM benchmark results, got %d", len(kemSuite.Results))
	}
	for _, r := range kemSuite.Results {
		if r.PublicKeyBytes == 0 || r.CiphertextBytes == 0 || r.KeygenAvgUs < 0 {
			t.Errorf("invalid benchmark stats for %s: %+v", r.AlgorithmName, r)
		}
	}

	// Signature suite
	sigSuite, err := benchmark.RunSuite(ctx, db, benchmark.RunRequest{
		Name:       "Signature Latency Baseline",
		Category:   "signature",
		Algorithms: []string{"Ed25519", "ML-DSA-65", "Ed25519+ML-DSA-65"},
		Iterations: 5,
	}, 5000)
	if err != nil {
		t.Fatalf("RunSuite(signature) failed: %v", err)
	}
	if len(sigSuite.Results) != 3 {
		t.Fatalf("expected 3 signature benchmark results, got %d", len(sigSuite.Results))
	}

	// Retrieve list and detail
	suites, err := benchmark.ListSuites(ctx, db)
	if err != nil || len(suites) != 2 {
		t.Fatalf("expected 2 listed suites, got %d (err=%v)", len(suites), err)
	}

	loaded, err := benchmark.GetSuite(ctx, db, kemSuite.ID)
	if err != nil || len(loaded.Results) != 3 {
		t.Fatalf("expected loaded KEM suite with 3 results, got %+v (err=%v)", loaded, err)
	}
}
