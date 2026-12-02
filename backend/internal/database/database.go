package database

import (
	"context"
	"database/sql"
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

//go:embed migrations/001_initial_schema.sql
var initialSchemaSQL string

// DB wraps *sql.DB and provides lifecycle and helper methods.
type DB struct {
	SQL *sql.DB
}

// Open creates or connects to a local SQLite database at dbPath and configures WAL mode.
func Open(dbPath string) (*DB, error) {
	if dbPath != ":memory:" {
		dir := filepath.Dir(dbPath)
		if dir != "." && dir != "" {
			if err := os.MkdirAll(dir, 0700); err != nil {
				return nil, fmt.Errorf("failed to create database directory %s: %w", dir, err)
			}
		}
	}

	dsn := fmt.Sprintf("%s?_pragma=foreign_keys(1)&_pragma=busy_timeout(5000)", dbPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("failed to open sqlite database at %s: %w", dbPath, err)
	}

	// Set connection pool limits appropriate for local embedded SQLite
	db.SetMaxOpenConns(1) // Single writer safe for SQLite WAL mode
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(time.Hour)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("failed to ping sqlite database: %w", err)
	}

	// Enforce WAL journal mode if not in-memory
	if dbPath != ":memory:" {
		if _, err := db.ExecContext(ctx, "PRAGMA journal_mode = WAL;"); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("failed to set PRAGMA journal_mode=WAL: %w", err)
		}
	}

	return &DB{SQL: db}, nil
}

// Migrate executes embedded schema migrations to bring database up to date.
func (d *DB) Migrate(ctx context.Context) error {
	// Execute initial schema
	if _, err := d.SQL.ExecContext(ctx, initialSchemaSQL); err != nil {
		return fmt.Errorf("failed to apply initial schema migration: %w", err)
	}
	// Backward-compatible column additions if database already existed
	_, _ = d.SQL.ExecContext(ctx, "ALTER TABLE readiness_assessments ADD COLUMN readiness_score INTEGER NOT NULL DEFAULT 0;")
	return nil
}

// Ping checks if the database is accessible.
func (d *DB) Ping(ctx context.Context) error {
	return d.SQL.PingContext(ctx)
}

// Close closes the underlying database connection.
func (d *DB) Close() error {
	return d.SQL.Close()
}

// WithTx executes the provided callback within an explicit SQLite transaction.
func (d *DB) WithTx(ctx context.Context, fn func(tx *sql.Tx) error) error {
	tx, err := d.SQL.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("failed to begin transaction: %w", err)
	}

	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("failed to commit transaction: %w", err)
	}

	return nil
}
