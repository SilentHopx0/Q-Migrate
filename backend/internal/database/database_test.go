package database_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

func TestDatabaseLifecycleAndMigration(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Open in-memory SQLite database
	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}
	defer db.Close()

	if err := db.Ping(ctx); err != nil {
		t.Fatalf("failed to ping database: %v", err)
	}

	// Apply migrations
	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("failed to apply migrations: %v", err)
	}

	// Verify tables exist
	tables := []string{
		"assets",
		"tls_observations",
		"certificates",
		"ssh_observations",
		"crypto_findings",
		"readiness_assessments",
		"assessment_rule_hits",
		"simulation_runs",
		"benchmark_suites",
		"benchmark_results",
		"reports",
		"audit_logs",
	}

	for _, tbl := range tables {
		var count int
		query := "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?;"
		if err := db.SQL.QueryRowContext(ctx, query, tbl).Scan(&count); err != nil {
			t.Errorf("failed to check table %s: %v", tbl, err)
		} else if count != 1 {
			t.Errorf("expected table %s to exist, count=%d", tbl, count)
		}
	}
}

func TestDatabaseWithTx(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open in-memory db: %v", err)
	}
	defer db.Close()

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("failed to apply migrations: %v", err)
	}

	// Test successful transaction
	err = db.WithTx(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC().Format(time.RFC3339)
		_, err := tx.ExecContext(ctx, `
			INSERT INTO assets (id, name, asset_type, target, authorized_confirmed, created_at, updated_at)
			VALUES ('ast_test1', 'Test Asset', 'tls_endpoint', 'localhost:443', 1, ?, ?)
		`, now, now)
		return err
	})
	if err != nil {
		t.Fatalf("WithTx failed: %v", err)
	}

	var assetCount int
	if err := db.SQL.QueryRowContext(ctx, "SELECT count(*) FROM assets WHERE id='ast_test1'").Scan(&assetCount); err != nil {
		t.Fatalf("failed to query asset: %v", err)
	}
	if assetCount != 1 {
		t.Errorf("expected assetCount=1, got %d", assetCount)
	}
}
