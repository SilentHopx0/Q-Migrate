package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/assessment"
	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/SilentHopx0/q-migrate/backend/internal/discovery"
)

// AssessmentRunRequest payload for triggering an evaluation.
type AssessmentRunRequest struct {
	AssetID string `json:"asset_id,omitempty"`
}

// GlobalAssessmentSummary represents an inventory-wide readiness summary.
type GlobalAssessmentSummary struct {
	TotalAssetsAssessed  int                           `json:"total_assets_assessed"`
	GlobalReadinessScore int                           `json:"global_readiness_score"`
	CriticalRiskAssets   int                           `json:"critical_risk_assets"`
	TransitionalAssets   int                           `json:"transitional_assets"`
	PQCReadyAssets       int                           `json:"pqc_ready_assets"`
	RuleCatalogVersion   string                        `json:"rule_catalog_version"`
	EvaluatedAt          string                        `json:"evaluated_at"`
	Results              []*assessment.AssessmentResult `json:"results"`
}

// HandleAssessmentRules returns the formal post-quantum migration rule catalog.
func HandleAssessmentRules() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		RespondJSON(w, http.StatusOK, map[string]any{
			"catalog_version": assessment.CatalogVersion,
			"rules":           assessment.RuleCatalog,
		})
	}
}

// HandleAssessmentRun executes rules against one or all assets, saving outcomes to the database.
func HandleAssessmentRun(db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		var req AssessmentRunRequest
		if r.Body != nil {
			r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
			_ = json.NewDecoder(r.Body).Decode(&req)
		}

		// 1. Fetch target assets
		var assetIDs []string
		if req.AssetID != "" {
			assetIDs = append(assetIDs, req.AssetID)
		} else {
			rows, err := db.SQL.QueryContext(r.Context(), "SELECT id FROM assets ORDER BY created_at DESC")
			if err != nil {
				RespondInternalError(w, "DB_ERROR", "Failed to load assets for assessment", err)
				return
			}
			defer rows.Close()
			for rows.Next() {
				var id string
				if err := rows.Scan(&id); err == nil {
					assetIDs = append(assetIDs, id)
				}
			}
		}

		if len(assetIDs) == 0 {
			RespondJSON(w, http.StatusOK, &GlobalAssessmentSummary{
				TotalAssetsAssessed:  0,
				GlobalReadinessScore: 0,
				RuleCatalogVersion:   assessment.CatalogVersion,
				EvaluatedAt:          time.Now().UTC().Format(time.RFC3339),
				Results:              []*assessment.AssessmentResult{},
			})
			return
		}

		var results []*assessment.AssessmentResult
		totalScore := 0
		criticalAssets := 0
		transitionalAssets := 0
		pqcAssets := 0

		now := time.Now().UTC().Format(time.RFC3339)

		for _, aid := range assetIDs {
			// Query asset info
			var name, aType, target string
			err := db.SQL.QueryRowContext(r.Context(), "SELECT name, asset_type, target FROM assets WHERE id = ?", aid).
				Scan(&name, &aType, &target)
			if err != nil {
				continue
			}

			// Query findings
			fRows, err := db.SQL.QueryContext(r.Context(), `
				SELECT id, component_role, algorithm_name, algorithm_family, key_size_bits,
				       classification, quantum_vulnerability, hndl_relevant, created_at
				FROM crypto_findings WHERE asset_id = ?
			`, aid)
			var findings []*discovery.CryptoFinding
			if err == nil && fRows != nil {
				for fRows.Next() {
					var f discovery.CryptoFinding
					var hndlInt int
					if err := fRows.Scan(&f.ID, &f.ComponentRole, &f.AlgorithmName, &f.AlgorithmFamily,
						&f.KeySizeBits, &f.Classification, &f.QuantumVulnerability, &hndlInt, &f.CreatedAt); err == nil {
						f.AssetID = aid
						f.HNDLRelevant = (hndlInt == 1)
						findings = append(findings, &f)
					}
				}
				fRows.Close()
			}

			// Query TLS observation if any
			var tlsObs *discovery.TLSObservation
			var tlsHost, tlsVer, cipher, kexAlgo, kexGroup, alpn string
			var tlsPort int
			err = db.SQL.QueryRowContext(r.Context(), `
				SELECT host, port, tls_version, cipher_suite, key_exchange_algorithm, key_exchange_group, alpn_protocol
				FROM tls_observations WHERE asset_id = ? ORDER BY observed_at DESC LIMIT 1
			`, aid).Scan(&tlsHost, &tlsPort, &tlsVer, &cipher, &kexAlgo, &kexGroup, &alpn)
			if err == nil {
				tlsObs = &discovery.TLSObservation{
					Host:                 tlsHost,
					Port:                 tlsPort,
					TLSVersion:           tlsVer,
					CipherSuite:          cipher,
					KeyExchangeAlgorithm: kexAlgo,
					KeyExchangeGroup:     kexGroup,
					ALPNProtocol:         alpn,
				}
			}

			// Query SSH observation if any
			var sshObs *discovery.SSHObservation
			var cfgType, kexJSON, hkJSON, ciphersJSON, macsJSON string
			err = db.SQL.QueryRowContext(r.Context(), `
				SELECT config_type, kex_algorithms_json, host_key_algorithms_json, ciphers_json, macs_json
				FROM ssh_observations WHERE asset_id = ? ORDER BY observed_at DESC LIMIT 1
			`, aid).Scan(&cfgType, &kexJSON, &hkJSON, &ciphersJSON, &macsJSON)
			if err == nil {
				sshObs = &discovery.SSHObservation{
					ConfigType:               cfgType,
					KexAlgorithms:            []string{},
					HostKeyAlgorithms:        []string{},
					PubkeyAcceptedAlgorithms: []string{},
					Ciphers:                  []string{},
					MACs:                     []string{},
				}
				_ = json.Unmarshal([]byte(kexJSON), &sshObs.KexAlgorithms)
				_ = json.Unmarshal([]byte(hkJSON), &sshObs.HostKeyAlgorithms)
				_ = json.Unmarshal([]byte(ciphersJSON), &sshObs.Ciphers)
				_ = json.Unmarshal([]byte(macsJSON), &sshObs.MACs)
			}

			// Evaluate rules
			evalCtx := &assessment.AssessmentContext{
				AssetID:        aid,
				AssetName:      name,
				AssetType:      aType,
				Target:         target,
				Findings:       findings,
				TLSObservation: tlsObs,
				SSHObservation: sshObs,
			}

			res := assessment.Evaluate(evalCtx)

			// Persist evaluation to SQLite inside transaction
			err = db.WithTx(r.Context(), func(tx *sql.Tx) error {
				// Delete previous assessments for this asset
				_, err := tx.ExecContext(r.Context(), "DELETE FROM readiness_assessments WHERE asset_id = ?", aid)
				if err != nil {
					return err
				}

				// Insert new readiness_assessment
				_, err = tx.ExecContext(r.Context(), `
					INSERT INTO readiness_assessments (
						id, asset_id, readiness_tier, readiness_score, rule_catalog_version,
						critical_count, high_count, medium_count, low_count, pass_count, created_at
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				`, res.ID, res.AssetID, res.ReadinessTier, res.ReadinessScore, res.RuleCatalogVersion,
					res.CriticalCount, res.HighCount, res.MediumCount, res.LowCount, res.PassCount, res.CreatedAt)
				if err != nil {
					return err
				}

				// Insert rule hits
				for _, hit := range res.RuleHits {
					_, err = tx.ExecContext(r.Context(), `
						INSERT INTO assessment_rule_hits (
							id, assessment_id, finding_id, rule_id, rule_name,
							severity, status, rationale, recommendation
						) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
					`, hit.ID, hit.AssessmentID, hit.FindingID, hit.RuleID, hit.RuleName,
						hit.Severity, hit.Status, hit.Rationale, hit.Recommendation)
					if err != nil {
						return err
					}
				}

				return nil
			})

			if err != nil {
				RespondInternalError(w, "DB_ERROR", "Failed to save readiness assessment", err)
				return
			}

			totalScore += res.ReadinessScore
			switch res.ReadinessTier {
			case "high_hndl_exposure", "not_ready_legacy":
				criticalAssets++
			case "transitional_hybrid_ready":
				transitionalAssets++
			case "pqc_ready":
				pqcAssets++
			}

			results = append(results, res)
		}

		globalScore := 0
		if len(results) > 0 {
			globalScore = int(math.Round(float64(totalScore) / float64(len(results))))
		}

		_ = auditLogger.Log(r.Context(), "assessment_run", "inventory", "evaluate", "success", map[string]any{
			"assets_assessed": len(results),
			"global_score":    globalScore,
		})

		RespondJSON(w, http.StatusOK, &GlobalAssessmentSummary{
			TotalAssetsAssessed:  len(results),
			GlobalReadinessScore: globalScore,
			CriticalRiskAssets:   criticalAssets,
			TransitionalAssets:   transitionalAssets,
			PQCReadyAssets:       pqcAssets,
			RuleCatalogVersion:   assessment.CatalogVersion,
			EvaluatedAt:          now,
			Results:              results,
		})
	}
}

// HandleAssessmentsList retrieves past assessment summaries.
func HandleAssessmentsList(db *database.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		query := `
			SELECT ra.id, ra.asset_id, a.name, a.asset_type, a.target,
			       ra.readiness_tier, ra.readiness_score, ra.rule_catalog_version,
			       ra.critical_count, ra.high_count, ra.medium_count, ra.low_count, ra.pass_count, ra.created_at
			FROM readiness_assessments ra
			JOIN assets a ON a.id = ra.asset_id
			ORDER BY ra.created_at DESC
		`

		rows, err := db.SQL.QueryContext(r.Context(), query)
		if err != nil {
			RespondInternalError(w, "DB_ERROR", "Failed to list readiness assessments", err)
			return
		}
		defer rows.Close()

		var assessments []map[string]any
		for rows.Next() {
			var id, aid, name, aType, target, tier, version, createdAt string
			var crit, high, med, low, pass, score int
			if err := rows.Scan(&id, &aid, &name, &aType, &target, &tier, &score, &version, &crit, &high, &med, &low, &pass, &createdAt); err == nil {
				assessments = append(assessments, map[string]any{
					"id":                   id,
					"asset_id":             aid,
					"asset_name":           name,
					"asset_type":           aType,
					"target":               target,
					"readiness_tier":       tier,
					"readiness_score":      score,
					"rule_catalog_version": version,
					"critical_count":       crit,
					"high_count":           high,
					"medium_count":         med,
					"low_count":            low,
					"pass_count":           pass,
					"created_at":           createdAt,
				})
			}
		}

		if assessments == nil {
			assessments = []map[string]any{}
		}

		RespondJSON(w, http.StatusOK, assessments)
	}
}

// HandleAssessmentByID retrieves a single assessment run with its full rule hits.
func HandleAssessmentByID(db *database.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 4 {
			RespondError(w, http.StatusBadRequest, "INVALID_PATH", "Assessment ID is required", nil)
			return
		}
		id := parts[3]

		var aid, name, aType, target, tier, version, createdAt string
		var crit, high, med, low, pass, score int

		err := db.SQL.QueryRowContext(r.Context(), `
			SELECT ra.id, ra.asset_id, a.name, a.asset_type, a.target,
			       ra.readiness_tier, ra.readiness_score, ra.rule_catalog_version,
			       ra.critical_count, ra.high_count, ra.medium_count, ra.low_count, ra.pass_count, ra.created_at
			FROM readiness_assessments ra
			JOIN assets a ON a.id = ra.asset_id
			WHERE ra.id = ?
		`, id).Scan(&id, &aid, &name, &aType, &target, &tier, &score, &version, &crit, &high, &med, &low, &pass, &createdAt)

		if errors.Is(err, sql.ErrNoRows) {
			RespondError(w, http.StatusNotFound, "NOT_FOUND", "Assessment not found", map[string]string{"id": id})
			return
		} else if err != nil {
			RespondInternalError(w, "DB_ERROR", "Failed to load readiness assessment", err)
			return
		}

		// Query rule hits
		hitRows, err := db.SQL.QueryContext(r.Context(), `
			SELECT id, finding_id, rule_id, rule_name, severity, status, rationale, recommendation
			FROM assessment_rule_hits WHERE assessment_id = ? ORDER BY severity ASC
		`, id)

		var hits []*assessment.RuleHit
		if err == nil && hitRows != nil {
			defer hitRows.Close()
			for hitRows.Next() {
				var hid, rid, rname, sev, stat, rat, rec string
				var fid sql.NullString
				if err := hitRows.Scan(&hid, &fid, &rid, &rname, &sev, &stat, &rat, &rec); err == nil {
					var fidPtr *string
					if fid.Valid {
						fidPtr = &fid.String
					}
					hits = append(hits, &assessment.RuleHit{
						ID:             hid,
						AssessmentID:   id,
						FindingID:      fidPtr,
						RuleID:         rid,
						RuleName:       rname,
						Severity:       sev,
						Status:         stat,
						Rationale:      rat,
						Recommendation: rec,
					})
				}
			}
		}

		if hits == nil {
			hits = []*assessment.RuleHit{}
		}

		res := &assessment.AssessmentResult{
			ID:                 id,
			AssetID:            aid,
			AssetName:          name,
			AssetType:          aType,
			Target:             target,
			ReadinessTier:      tier,
			ReadinessScore:     score,
			RuleCatalogVersion: version,
			CriticalCount:      crit,
			HighCount:          high,
			MediumCount:        med,
			LowCount:           low,
			PassCount:          pass,
			RuleHits:           hits,
			CreatedAt:          createdAt,
		}

		RespondJSON(w, http.StatusOK, res)
	}
}
