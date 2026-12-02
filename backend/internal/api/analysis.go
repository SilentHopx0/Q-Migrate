package api

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"

	"github.com/SilentHopx0/q-migrate/backend/internal/analysis"
	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

// HandleFindings lists normalized cryptographic findings across assets with optional filtering.
func HandleFindings(db *database.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		q := r.URL.Query()
		filter := analysis.FindingsFilter{
			AssetID:              strings.TrimSpace(q.Get("asset_id")),
			ComponentRole:        strings.TrimSpace(q.Get("component_role")),
			Classification:       strings.TrimSpace(q.Get("classification")),
			QuantumVulnerability: strings.TrimSpace(q.Get("quantum_vulnerability")),
		}

		if hndlStr := strings.TrimSpace(q.Get("hndl_relevant")); hndlStr != "" {
			val := strings.EqualFold(hndlStr, "true") || hndlStr == "1"
			filter.HNDLRelevant = &val
		}

		findings, err := analysis.ListFindings(r.Context(), db, filter)
		if err != nil {
			RespondError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
			return
		}

		RespondJSON(w, http.StatusOK, findings)
	}
}

// HandleInventorySummary returns aggregated counts and risk distribution metrics for dashboards.
func HandleInventorySummary(db *database.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		summary, err := analysis.SummarizeInventory(r.Context(), db)
		if err != nil {
			RespondError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
			return
		}

		RespondJSON(w, http.StatusOK, summary)
	}
}

// HandleAssetAnalyze re-runs cryptographic normalization & classification for an existing asset.
func HandleAssetAnalyze(db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		id := r.PathValue("id")
		if id == "" {
			RespondError(w, http.StatusBadRequest, "INVALID_PATH", "Asset ID is required", nil)
			return
		}

		findings, err := analysis.ReanalyzeAsset(r.Context(), db, id)
		if errors.Is(err, sql.ErrNoRows) {
			RespondError(w, http.StatusNotFound, "NOT_FOUND", "Asset not found", map[string]string{"id": id})
			return
		} else if err != nil {
			RespondError(w, http.StatusInternalServerError, "ANALYSIS_ERROR", err.Error(), nil)
			return
		}

		_ = auditLogger.Log(r.Context(), "asset_analyze", id, "reanalyze", "success", map[string]any{
			"findings_count": len(findings),
		})

		RespondJSON(w, http.StatusOK, map[string]any{
			"asset_id":       id,
			"findings_count": len(findings),
			"findings":       findings,
		})
	}
}
