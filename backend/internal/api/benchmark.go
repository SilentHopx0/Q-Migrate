package api

import (
	"database/sql"
	"errors"
	"encoding/json"
	"net/http"

	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/benchmark"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

// HandleBenchmarkRun runs a multi-iteration benchmark suite and persists the results.
func HandleBenchmarkRun(cfg *config.Config, db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		var req benchmark.RunRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			RespondError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed or oversized request payload", nil)
			return
		}

		maxIters := 5000
		maxAlgos := benchmark.DefaultMaxAlgorithms
		if cfg != nil {
			if cfg.BenchmarkMaxIterations > 0 {
				maxIters = cfg.BenchmarkMaxIterations
			}
			if cfg.BenchmarkMaxAlgorithms > 0 {
				maxAlgos = cfg.BenchmarkMaxAlgorithms
			}
		}
		if len(req.Algorithms) > maxAlgos {
			RespondError(w, http.StatusBadRequest, "BENCHMARK_ERROR", "Too many algorithms requested in a single suite", map[string]int{
				"max_algorithms": maxAlgos,
			})
			return
		}

		suite, err := benchmark.RunSuite(r.Context(), db, req, maxIters)
		if err != nil {
			RespondError(w, http.StatusBadRequest, "BENCHMARK_ERROR", err.Error(), nil)
			return
		}

		_ = auditLogger.Log(r.Context(), "benchmark_run", suite.Name, "execute", "success", map[string]any{
			"suite_id":   suite.ID,
			"category":   suite.Category,
			"iterations": suite.Iterations,
			"algorithms": len(suite.Results),
		})

		RespondJSON(w, http.StatusCreated, suite)
	}
}

// HandleBenchmarksList lists stored benchmark suites.
func HandleBenchmarksList(db *database.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		suites, err := benchmark.ListSuites(r.Context(), db)
		if err != nil {
			RespondInternalError(w, "DB_ERROR", "Failed to load benchmark suites", err)
			return
		}

		RespondJSON(w, http.StatusOK, suites)
	}
}

// HandleBenchmarkByID retrieves or deletes a specific benchmark suite with its algorithm comparisons.
func HandleBenchmarkByID(db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if id == "" {
			RespondError(w, http.StatusBadRequest, "INVALID_PATH", "Benchmark suite ID is required", nil)
			return
		}

		switch r.Method {
		case http.MethodGet:
			suite, err := benchmark.GetSuite(r.Context(), db, id)
			if errors.Is(err, sql.ErrNoRows) {
				RespondError(w, http.StatusNotFound, "NOT_FOUND", "Benchmark suite not found", map[string]string{"id": id})
				return
			} else if err != nil {
				RespondInternalError(w, "DB_ERROR", "Failed to load benchmark suite", err)
				return
			}
			RespondJSON(w, http.StatusOK, suite)

		case http.MethodDelete:
			res, err := db.SQL.ExecContext(r.Context(), "DELETE FROM benchmark_suites WHERE id = ?", id)
			if err != nil {
				RespondInternalError(w, "DB_ERROR", "Failed to delete benchmark suite", err)
				return
			}
			rows, _ := res.RowsAffected()
			if rows == 0 {
				RespondError(w, http.StatusNotFound, "NOT_FOUND", "Benchmark suite not found", map[string]string{"id": id})
				return
			}
			_ = auditLogger.Log(r.Context(), "benchmark_delete", id, "delete", "success", nil)
			RespondJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})

		default:
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}
