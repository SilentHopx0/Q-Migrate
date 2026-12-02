package audit_test

import (
	"context"
	"testing"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

func TestAuditLogger(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	db, err := database.Open(":memory:")
	if err != nil {
		t.Fatalf("failed to open database: %v", err)
	}
	defer db.Close()

	if err := db.Migrate(ctx); err != nil {
		t.Fatalf("failed to apply migrations: %v", err)
	}

	logger := audit.NewLogger(db)

	// Log an event
	err = logger.Log(ctx, "discovery_tls", "127.0.0.1:8443", "inspect", "success", map[string]any{
		"tls_version": "TLS 1.3",
	})
	if err != nil {
		t.Fatalf("failed to log event: %v", err)
	}

	// Query recent events
	entries, err := logger.QueryRecent(ctx, 10)
	if err != nil {
		t.Fatalf("failed to query recent logs: %v", err)
	}

	if len(entries) != 1 {
		t.Fatalf("expected 1 audit entry, got %d", len(entries))
	}

	e := entries[0]
	if e.EventType != "discovery_tls" {
		t.Errorf("expected event_type=discovery_tls, got %s", e.EventType)
	}
	if e.TargetResource != "127.0.0.1:8443" {
		t.Errorf("expected target_resource=127.0.0.1:8443, got %s", e.TargetResource)
	}
	if e.Outcome != "success" {
		t.Errorf("expected outcome=success, got %s", e.Outcome)
	}
}
