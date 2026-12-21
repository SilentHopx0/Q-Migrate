package api

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/SilentHopx0/q-migrate/backend/internal/simulation"
)

// HandleSimulationKEM runs an in-memory KEM (and optional AEAD wrap) simulation.
func HandleSimulationKEM(cfg *config.Config, db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		maxPayload := int64(1048576)
		if cfg != nil && cfg.SimulationMaxPayloadBytes > 0 {
			maxPayload = cfg.SimulationMaxPayloadBytes
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxPayload+64*1024)

		var req simulation.KEMRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			RespondError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed or oversized request payload", nil)
			return
		}

		if req.Scheme == "" {
			RespondError(w, http.StatusBadRequest, "VALIDATION_ERROR", "KEM scheme is required", map[string]string{
				"field": "scheme",
			})
			return
		}

		res, err := simulation.RunKEM(r.Context(), db, req, maxPayload)
		if err != nil {
			RespondError(w, http.StatusBadRequest, "SIMULATION_ERROR", err.Error(), nil)
			return
		}

		_ = auditLogger.Log(r.Context(), "simulation_kem", req.Scheme, "execute", "success", map[string]any{
			"simulation_id":            res.SimulationID,
			"mode":                     res.Mode,
			"shared_secret_matched":    res.SharedSecretMatched,
			"aead_round_trip_verified": res.AEADRoundTripVerified,
			"private_key_persisted":    false,
		})

		RespondJSON(w, http.StatusOK, res)
	}
}

// HandleSimulationSignature runs an in-memory digital signature simulation with optional tamper verification.
func HandleSimulationSignature(cfg *config.Config, db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		maxPayload := int64(1048576)
		if cfg != nil && cfg.SimulationMaxPayloadBytes > 0 {
			maxPayload = cfg.SimulationMaxPayloadBytes
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxPayload+64*1024)

		var req simulation.SignatureRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			RespondError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed or oversized request payload", nil)
			return
		}

		if req.Scheme == "" {
			RespondError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Signature scheme is required", map[string]string{
				"field": "scheme",
			})
			return
		}

		res, err := simulation.RunSignature(r.Context(), db, req, maxPayload)
		if err != nil {
			RespondError(w, http.StatusBadRequest, "SIMULATION_ERROR", err.Error(), nil)
			return
		}

		_ = auditLogger.Log(r.Context(), "simulation_signature", req.Scheme, "execute", "success", map[string]any{
			"simulation_id":         res.SimulationID,
			"mode":                  res.Mode,
			"signature_verified":    res.SignatureVerified,
			"tamper_rejected":       res.TamperRejected,
			"private_key_persisted": false,
		})

		RespondJSON(w, http.StatusOK, res)
	}
}

// HandleSimulationsList retrieves recent simulation run metrics.
func HandleSimulationsList(db *database.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		limit := 25
		if lStr := r.URL.Query().Get("limit"); lStr != "" {
			if parsed, err := strconv.Atoi(lStr); err == nil && parsed > 0 {
				limit = parsed
			}
		}

		runs, err := simulation.ListSimulations(r.Context(), db, limit)
		if err != nil {
			RespondInternalError(w, "DB_ERROR", "Failed to load simulation history", err)
			return
		}

		RespondJSON(w, http.StatusOK, runs)
	}
}
