package analysis_test

import (
	"context"
	"testing"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/analysis"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

func TestInventorySummaryAndFindingsFilter(t *testing.T) {
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}
	defer db.Close()

	ctx := context.Background()
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("failed to migrate db: %v", err)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	_, err = db.SQL.ExecContext(ctx, `
		INSERT INTO assets (id, name, asset_type, target, authorized_confirmed, created_at, updated_at)
		VALUES ('a1', 'Gateway', 'tls_endpoint', '127.0.0.1:8443', 1, ?, ?)
	`, now, now)
	if err != nil {
		t.Fatalf("insert asset failed: %v", err)
	}

	_, err = db.SQL.ExecContext(ctx, `
		INSERT INTO tls_observations (
			id, asset_id, host, port, sni, tls_version, cipher_suite,
			key_exchange_algorithm, key_exchange_group, alpn_protocol, chain_verified, observed_at
		) VALUES ('obs1', 'a1', '127.0.0.1', 8443, 'lab.local', 'TLS 1.3', 'TLS_AES_256_GCM_SHA384', 'Hybrid KEM', 'X25519MLKEM768', '', 0, ?)
	`, now)
	if err != nil {
		t.Fatalf("insert tls observation failed: %v", err)
	}

	findings, err := analysis.ReanalyzeAsset(ctx, db, "a1")
	if err != nil {
		t.Fatalf("reanalyze failed: %v", err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings from TLS observation without certs, got %d", len(findings))
	}

	// Verify hybrid KEX was tagged properly
	list, err := analysis.ListFindings(ctx, db, analysis.FindingsFilter{
		Classification: "hybrid",
	})
	if err != nil {
		t.Fatalf("list findings failed: %v", err)
	}
	if len(list) != 1 || list[0].HNDLRelevant {
		t.Errorf("expected 1 non-HNDL hybrid finding, got %+v", list)
	}

	summary, err := analysis.SummarizeInventory(ctx, db)
	if err != nil {
		t.Fatalf("summarize failed: %v", err)
	}
	if summary.TotalAssets != 1 || summary.TotalFindings != 2 {
		t.Errorf("unexpected summary counts: %+v", summary)
	}
}
