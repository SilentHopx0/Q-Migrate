package api

import (
	"context"
	"net/http"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

// HealthResponse represents health status information.
type HealthResponse struct {
	Status   string `json:"status"`
	Service  string `json:"service"`
	Database string `json:"database"`
	Mode     string `json:"mode"`
}

// HandleHealth checks application and database liveness.
func HandleHealth(db *database.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()

		dbStatus := "connected"
		if err := db.Ping(ctx); err != nil {
			dbStatus = "unreachable"
			RespondError(w, http.StatusServiceUnavailable, "DATABASE_UNAVAILABLE", "Database connection check failed", map[string]string{
				"database": err.Error(),
			})
			return
		}

		res := HealthResponse{
			Status:   "ok",
			Service:  "q-migrate-backend",
			Database: dbStatus,
			Mode:     "local-first",
		}

		RespondJSON(w, http.StatusOK, res)
	}
}
