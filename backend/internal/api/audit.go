package api

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
)

// HandleAuditLogs retrieves recent operational audit events from SQLite.
func HandleAuditLogs(auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		q := r.URL.Query()
		eventType := strings.TrimSpace(q.Get("event_type"))
		outcome := strings.TrimSpace(q.Get("outcome"))
		limit := 50
		if lStr := q.Get("limit"); lStr != "" {
			if parsed, err := strconv.Atoi(lStr); err == nil && parsed > 0 {
				limit = parsed
			}
		}

		entries, err := auditLogger.QueryFiltered(r.Context(), eventType, outcome, limit)
		if err != nil {
			RespondError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
			return
		}

		RespondJSON(w, http.StatusOK, entries)
	}
}
