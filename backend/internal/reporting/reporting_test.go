package reporting_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/benchmark"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/SilentHopx0/q-migrate/backend/internal/reporting"
)

func TestReportGenerationMarkdownJSONAndRedaction(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("open db failed: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("migrate failed: %v", err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	_, err = db.SQL.ExecContext(ctx, `
		INSERT INTO assets (id, name, asset_type, target, authorized_confirmed, created_at, updated_at)
		VALUES ('a-secret', 'Internal Secret Host', 'tls_endpoint', 'secret-gateway.internal.corp:443', 1, ?, ?)
	`, now, now)
	if err != nil {
		t.Fatalf("insert asset failed: %v", err)
	}

	_, err = db.SQL.ExecContext(ctx, `
		INSERT INTO crypto_findings (
			id, asset_id, source_table, source_record_id, component_role,
			algorithm_name, algorithm_family, key_size_bits, classification,
			quantum_vulnerability, hndl_relevant, created_at
		) VALUES ('f-1', 'a-secret', 'tls_observations', 'obs-1', 'tls_key_exchange', 'ECDHE (X25519)', 'X25519', 256, 'classical', 'broken_by_shor', 1, ?)
	`, now)
	if err != nil {
		t.Fatalf("insert finding failed: %v", err)
	}

	_, err = benchmark.RunSuite(ctx, db, benchmark.RunRequest{
		Name:       "Report Bench",
		Category:   "kem",
		Algorithms: []string{"ECDH-X25519", "ML-KEM-768"},
		Iterations: 5,
	}, 5000)
	if err != nil {
		t.Fatalf("benchmark failed: %v", err)
	}

	// 1. Markdown report WITH hostname redaction
	mdRep, err := reporting.Generate(ctx, db, reporting.GenerateRequest{
		Title:           "Redacted Executive Report",
		Format:          "markdown",
		RedactHostnames: true,
	})
	if err != nil {
		t.Fatalf("markdown report failed: %v", err)
	}
	if strings.Contains(mdRep.Content, "secret-gateway.internal.corp") || strings.Contains(mdRep.Content, "Internal Secret Host") {
		t.Errorf("redacted report must not contain raw hostname or asset label")
	}
	if !strings.Contains(mdRep.Content, "[REDACTED-ASSET-01]") || !strings.Contains(mdRep.Content, "ML-KEM-768") {
		t.Errorf("redacted report missing expected placeholders or benchmark tables")
	}

	// 2. JSON report WITHOUT redaction
	jsonRep, err := reporting.Generate(ctx, db, reporting.GenerateRequest{
		Title:           "Full JSON Report",
		Format:          "json",
		RedactHostnames: false,
	})
	if err != nil {
		t.Fatalf("json report failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(jsonRep.Content), &parsed); err != nil {
		t.Fatalf("generated JSON report is invalid JSON: %v", err)
	}

	list, err := reporting.ListReports(ctx, db)
	if err != nil || len(list) != 2 {
		t.Fatalf("expected 2 reports listed, got %d (err=%v)", len(list), err)
	}
}
