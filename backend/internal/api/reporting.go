package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/SilentHopx0/q-migrate/backend/internal/reporting"
)

// HandleReportsGenerate creates a Markdown or JSON report combining inventory, assessments, and benchmarks.
func HandleReportsGenerate(db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		var req reporting.GenerateRequest
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				RespondError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed or oversized request payload", nil)
				return
			}
		}

		rep, err := reporting.Generate(r.Context(), db, req)
		if err != nil {
			RespondError(w, http.StatusBadRequest, "REPORT_ERROR", err.Error(), nil)
			return
		}

		_ = auditLogger.Log(r.Context(), "report_generate", rep.Title, "generate", "success", map[string]any{
			"report_id":        rep.ID,
			"format":           rep.Format,
			"redact_hostnames": req.RedactHostnames,
		})

		RespondJSON(w, http.StatusCreated, rep)
	}
}

// HandleReportsList returns stored reports metadata.
func HandleReportsList(db *database.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		reports, err := reporting.ListReports(r.Context(), db)
		if err != nil {
			RespondInternalError(w, "DB_ERROR", "Failed to list reports", err)
			return
		}

		RespondJSON(w, http.StatusOK, reports)
	}
}

// HandleReportByID retrieves or deletes a stored report by ID.
func HandleReportByID(db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		if id == "" {
			RespondError(w, http.StatusBadRequest, "INVALID_PATH", "Report ID is required", nil)
			return
		}

		switch r.Method {
		case http.MethodGet:
			rep, err := reporting.GetReport(r.Context(), db, id)
			if errors.Is(err, sql.ErrNoRows) {
				RespondError(w, http.StatusNotFound, "NOT_FOUND", "Report not found", map[string]string{"id": id})
				return
			} else if err != nil {
				RespondInternalError(w, "DB_ERROR", "Failed to load report", err)
				return
			}
			RespondJSON(w, http.StatusOK, rep)

		case http.MethodDelete:
			err := reporting.DeleteReport(r.Context(), db, id)
			if errors.Is(err, sql.ErrNoRows) {
				RespondError(w, http.StatusNotFound, "NOT_FOUND", "Report not found", map[string]string{"id": id})
				return
			} else if err != nil {
				RespondInternalError(w, "DB_ERROR", "Failed to delete report", err)
				return
			}
			_ = auditLogger.Log(r.Context(), "report_delete", id, "delete", "success", nil)
			RespondJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})

		default:
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}

// HandleReportExport streams the generated report as a downloadable .md or .json attachment.
func HandleReportExport(db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		id := r.PathValue("id")
		if id == "" {
			RespondError(w, http.StatusBadRequest, "INVALID_PATH", "Report ID is required", nil)
			return
		}

		rep, err := reporting.GetReport(r.Context(), db, id)
		if errors.Is(err, sql.ErrNoRows) {
			RespondError(w, http.StatusNotFound, "NOT_FOUND", "Report not found", map[string]string{"id": id})
			return
		} else if err != nil {
			RespondInternalError(w, "DB_ERROR", "Failed to export report", err)
			return
		}

		_ = auditLogger.Log(r.Context(), "report_export", rep.ID, "export", "success", map[string]any{
			"format": rep.Format,
		})

		ext := "md"
		contentType := "text/markdown; charset=utf-8"
		if rep.Format == "json" {
			ext = "json"
			contentType = "application/json; charset=utf-8"
		}

		idPrefix := rep.ID
		if len(idPrefix) > 8 {
			idPrefix = idPrefix[:8]
		}
		safeSlug := strings.ToLower(strings.ReplaceAll(idPrefix, "-", ""))
		filename := fmt.Sprintf("qmigrate-report-%s.%s", safeSlug, ext)

		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(rep.Content))
	}
}
