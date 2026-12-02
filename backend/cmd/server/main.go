package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/api"
	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

func main() {
	log.Println("[INFO] Starting Q-Migrate Backend Server...")

	// 1. Load typed configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatalf("[FATAL] Failed to load configuration: %v", err)
	}

	if err := cfg.Validate(); err != nil {
		log.Fatalf("[FATAL] Invalid configuration: %v", err)
	}

	// 2. Initialize local SQLite database
	log.Printf("[INFO] Connecting to SQLite database at %s...", cfg.DBPath)
	db, err := database.Open(cfg.DBPath)
	if err != nil {
		log.Fatalf("[FATAL] Failed to initialize database: %v", err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			log.Printf("[WARN] Error closing database: %v", err)
		}
	}()

	// 3. Apply schema migrations
	ctxMigrate, cancelMigrate := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelMigrate()

	log.Println("[INFO] Running schema migrations...")
	if err := db.Migrate(ctxMigrate); err != nil {
		log.Fatalf("[FATAL] Failed to apply database migrations: %v", err)
	}
	log.Println("[INFO] Database migrations applied successfully.")

	// 4. Initialize audit logger
	auditLogger := audit.NewLogger(db)
	ctxAudit, cancelAudit := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancelAudit()
	_ = auditLogger.Log(ctxAudit, "system_startup", "backend", "boot", "success", map[string]any{
		"bind_host": cfg.BindHost,
		"port":      cfg.Port,
		"env":       cfg.Env,
	})

	// 5. Mount API router
	deps := api.ServerDependencies{
		Config: cfg,
		DB:     db,
		Audit:  auditLogger,
	}
	handler := api.NewRouter(deps)

	server := &http.Server{
		Addr:              cfg.Address(),
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      120 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	// 6. Graceful shutdown coordination
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)

	go func() {
		log.Printf("[INFO] Q-Migrate API server listening on http://%s", cfg.Address())
		if err := server.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[FATAL] HTTP server failed: %v", err)
		}
	}()

	<-stop
	log.Println("[INFO] Shutdown signal received, shutting down gracefully...")

	shutdownCtx, cancelShutdown := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancelShutdown()

	if err := server.Shutdown(shutdownCtx); err != nil {
		log.Printf("[ERROR] Server forced to shutdown: %v", err)
	}

	log.Println("[INFO] Server stopped gracefully.")
}
