package audit

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/google/uuid"
)

// Entry represents an operational audit record in SQLite.
type Entry struct {
	ID             string    `json:"id"`
	EventType      string    `json:"event_type"`
	TargetResource string    `json:"target_resource"`
	Action         string    `json:"action"`
	Outcome        string    `json:"outcome"`
	DetailsJSON    string    `json:"details_json"`
	CreatedAt      time.Time `json:"created_at"`
}

// Logger persists structured audit events to SQLite.
type Logger struct {
	db *database.DB
}

// NewLogger creates a new audit Logger.
func NewLogger(db *database.DB) *Logger {
	return &Logger{db: db}
}

// Log records an operational event to the audit_logs table.
func (l *Logger) Log(ctx context.Context, eventType, targetResource, action, outcome string, details any) error {
	id := uuid.New().String()
	now := time.Now().UTC().Format(time.RFC3339)

	var detailsJSON string
	if details != nil {
		b, err := json.Marshal(details)
		if err == nil {
			detailsJSON = string(b)
		} else {
			fallback, _ := json.Marshal(map[string]string{
				"error":  "failed to serialize details",
				"detail": err.Error(),
			})
			detailsJSON = string(fallback)
		}
	} else {
		detailsJSON = "{}"
	}

	query := `
		INSERT INTO audit_logs (id, event_type, target_resource, action, outcome, details_json, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?)
	`

	_, err := l.db.SQL.ExecContext(ctx, query, id, eventType, targetResource, action, outcome, detailsJSON, now)
	if err != nil {
		return fmt.Errorf("failed to write audit log: %w", err)
	}

	return nil
}

// QueryRecent retrieves recent audit logs up to limit.
func (l *Logger) QueryRecent(ctx context.Context, limit int) ([]Entry, error) {
	if limit <= 0 || limit > 100 {
		limit = 50
	}

	query := `
		SELECT id, event_type, target_resource, action, outcome, details_json, created_at
		FROM audit_logs
		ORDER BY created_at DESC
		LIMIT ?
	`

	rows, err := l.db.SQL.QueryContext(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("failed to query audit logs: %w", err)
	}
	defer rows.Close()

	var entries []Entry
	for rows.Next() {
		var e Entry
		var createdStr string
		if err := rows.Scan(&e.ID, &e.EventType, &e.TargetResource, &e.Action, &e.Outcome, &e.DetailsJSON, &createdStr); err != nil {
			return nil, fmt.Errorf("failed to scan audit log row: %w", err)
		}
		if t, err := time.Parse(time.RFC3339, createdStr); err == nil {
			e.CreatedAt = t
		}
		entries = append(entries, e)
	}

	if entries == nil {
		entries = []Entry{}
	}
	return entries, nil
}

// QueryFiltered retrieves operational audit logs filtered by optional eventType and outcome.
func (l *Logger) QueryFiltered(ctx context.Context, eventType, outcome string, limit int) ([]Entry, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}

	var clauses []string
	var args []any
	if eventType != "" {
		clauses = append(clauses, "event_type = ?")
		args = append(args, eventType)
	}
	if outcome != "" {
		clauses = append(clauses, "outcome = ?")
		args = append(args, outcome)
	}

	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = "WHERE " + strings.Join(clauses, " AND ")
	}
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT id, event_type, target_resource, action, outcome, details_json, created_at
		FROM audit_logs
		%s
		ORDER BY created_at DESC
		LIMIT ?
	`, whereSQL)

	rows, err := l.db.SQL.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query audit logs: %w", err)
	}
	defer rows.Close()

	entries := make([]Entry, 0)
	for rows.Next() {
		var e Entry
		var createdStr string
		if err := rows.Scan(&e.ID, &e.EventType, &e.TargetResource, &e.Action, &e.Outcome, &e.DetailsJSON, &createdStr); err != nil {
			return nil, fmt.Errorf("failed to scan audit log row: %w", err)
		}
		if t, err := time.Parse(time.RFC3339, createdStr); err == nil {
			e.CreatedAt = t
		}
		entries = append(entries, e)
	}
	return entries, nil
}
