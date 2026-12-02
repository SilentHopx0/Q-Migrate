package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

// AssetSummary represents high-level asset information.
type AssetSummary struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	AssetType           string `json:"asset_type"`
	Target              string `json:"target"`
	AuthorizedConfirmed bool   `json:"authorized_confirmed"`
	AuthorizationNote   string `json:"authorization_note,omitempty"`
	CertificatesCount   int    `json:"certificates_count"`
	FindingsCount       int    `json:"findings_count"`
	CreatedAt           string `json:"created_at"`
	UpdatedAt           string `json:"updated_at"`
}

// HandleAssets lists stored assets.
func HandleAssets(db *database.DB) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		query := `
			SELECT 
				a.id, a.name, a.asset_type, a.target, a.authorized_confirmed, a.authorization_note, a.created_at, a.updated_at,
				(SELECT count(*) FROM certificates c WHERE c.asset_id = a.id) as cert_count,
				(SELECT count(*) FROM crypto_findings f WHERE f.asset_id = a.id) as finding_count
			FROM assets a
			ORDER BY a.created_at DESC
		`

		rows, err := db.SQL.QueryContext(r.Context(), query)
		if err != nil {
			RespondError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
			return
		}
		defer rows.Close()

		var assets []AssetSummary
		for rows.Next() {
			var a AssetSummary
			var authInt int
			if err := rows.Scan(
				&a.ID, &a.Name, &a.AssetType, &a.Target, &authInt, &a.AuthorizationNote,
				&a.CreatedAt, &a.UpdatedAt, &a.CertificatesCount, &a.FindingsCount,
			); err != nil {
				RespondError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
				return
			}
			a.AuthorizedConfirmed = (authInt == 1)
			assets = append(assets, a)
		}

		if assets == nil {
			assets = []AssetSummary{}
		}

		RespondJSON(w, http.StatusOK, assets)
	}
}

// HandleAssetByID retrieves single asset detail or deletes it.
func HandleAssetByID(db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Extract {id} from URL /api/v1/assets/{id}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) < 4 {
			RespondError(w, http.StatusBadRequest, "INVALID_PATH", "Asset ID is required", nil)
			return
		}
		id := parts[3]

		switch r.Method {
		case http.MethodGet:
			// Query asset metadata
			var a AssetSummary
			var authInt int
			err := db.SQL.QueryRowContext(r.Context(), `
				SELECT id, name, asset_type, target, authorized_confirmed, authorization_note, created_at, updated_at
				FROM assets WHERE id = ?
			`, id).Scan(&a.ID, &a.Name, &a.AssetType, &a.Target, &authInt, &a.AuthorizationNote, &a.CreatedAt, &a.UpdatedAt)
			if errors.Is(err, sql.ErrNoRows) {
				RespondError(w, http.StatusNotFound, "NOT_FOUND", "Asset not found", map[string]string{"id": id})
				return
			} else if err != nil {
				RespondError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
				return
			}
			a.AuthorizedConfirmed = (authInt == 1)

			// Query associated certificates
			certRows, _ := db.SQL.QueryContext(r.Context(), `
				SELECT chain_position, subject, issuer, serial_number, sha256_fingerprint,
				       public_key_algorithm, public_key_bits, public_key_curve, signature_algorithm,
				       not_before, not_after, is_ca, is_self_signed
				FROM certificates WHERE asset_id = ? ORDER BY chain_position ASC
			`, id)
			certs := make([]map[string]any, 0)
			if certRows != nil {
				defer certRows.Close()
				for certRows.Next() {
					var pos, bits, isCA, isSelfSigned int
					var subj, iss, serial, fp, pkAlgo, pkCurve, sigAlgo, notBefore, notAfter string
					if err := certRows.Scan(&pos, &subj, &iss, &serial, &fp, &pkAlgo, &bits, &pkCurve, &sigAlgo, &notBefore, &notAfter, &isCA, &isSelfSigned); err == nil {
						certs = append(certs, map[string]any{
							"chain_position":       pos,
							"subject":              subj,
							"issuer":               iss,
							"serial_number":        serial,
							"sha256_fingerprint":   fp,
							"public_key_algorithm": pkAlgo,
							"public_key_bits":      bits,
							"public_key_curve":     pkCurve,
							"signature_algorithm":  sigAlgo,
							"not_before":           notBefore,
							"not_after":            notAfter,
							"is_ca":                (isCA == 1),
							"is_self_signed":       (isSelfSigned == 1),
						})
					}
				}
			}

			// Query associated findings
			findingRows, _ := db.SQL.QueryContext(r.Context(), `
				SELECT id, component_role, algorithm_name, algorithm_family, key_size_bits,
				       classification, quantum_vulnerability, hndl_relevant, created_at
				FROM crypto_findings WHERE asset_id = ?
			`, id)
			findings := make([]map[string]any, 0)
			if findingRows != nil {
				defer findingRows.Close()
				for findingRows.Next() {
					var fid, role, algo, fam, class, vuln, created string
					var bits, hndl int
					if err := findingRows.Scan(&fid, &role, &algo, &fam, &bits, &class, &vuln, &hndl, &created); err == nil {
						findings = append(findings, map[string]any{
							"id":                    fid,
							"component_role":        role,
							"algorithm_name":        algo,
							"algorithm_family":      fam,
							"key_size_bits":         bits,
							"classification":        class,
							"quantum_vulnerability": vuln,
							"hndl_relevant":         (hndl == 1),
							"created_at":            created,
						})
					}
				}
			}

			// Query associated SSH observation if asset is an SSH config
			var sshObs map[string]any
			if a.AssetType == "ssh_config" {
				var cfgType, kexJSON, hkJSON, ciphersJSON, macsJSON, obsAt string
				err := db.SQL.QueryRowContext(r.Context(), `
					SELECT config_type, kex_algorithms_json, host_key_algorithms_json, ciphers_json, macs_json, observed_at
					FROM ssh_observations WHERE asset_id = ? ORDER BY observed_at DESC LIMIT 1
				`, id).Scan(&cfgType, &kexJSON, &hkJSON, &ciphersJSON, &macsJSON, &obsAt)
				if err == nil {
					kex := make([]string, 0)
					hk := make([]string, 0)
					ciphers := make([]string, 0)
					macs := make([]string, 0)
					_ = json.Unmarshal([]byte(kexJSON), &kex)
					_ = json.Unmarshal([]byte(hkJSON), &hk)
					_ = json.Unmarshal([]byte(ciphersJSON), &ciphers)
					_ = json.Unmarshal([]byte(macsJSON), &macs)
					if kex == nil {
						kex = make([]string, 0)
					}
					if hk == nil {
						hk = make([]string, 0)
					}
					if ciphers == nil {
						ciphers = make([]string, 0)
					}
					if macs == nil {
						macs = make([]string, 0)
					}
					sshObs = map[string]any{
						"config_type":         cfgType,
						"kex_algorithms":      kex,
						"host_key_algorithms": hk,
						"ciphers":             ciphers,
						"macs":                macs,
						"observed_at":         obsAt,
					}
				}
			}

			// Query associated TLS observation if asset is a TLS endpoint
			var tlsObs map[string]any
			if a.AssetType == "tls_endpoint" {
				var host, sni, tlsVer, cipherSuite, kexAlgo, kexGroup, alpn, obsAt string
				var port, chainVer int
				var verErr sql.NullString
				err := db.SQL.QueryRowContext(r.Context(), `
					SELECT host, port, sni, tls_version, cipher_suite, key_exchange_algorithm,
					       key_exchange_group, alpn_protocol, chain_verified, verification_error, observed_at
					FROM tls_observations WHERE asset_id = ? ORDER BY observed_at DESC LIMIT 1
				`, id).Scan(&host, &port, &sni, &tlsVer, &cipherSuite, &kexAlgo, &kexGroup, &alpn, &chainVer, &verErr, &obsAt)
				if err == nil {
					tlsObs = map[string]any{
						"host":                   host,
						"port":                   port,
						"sni":                    sni,
						"tls_version":            tlsVer,
						"cipher_suite":           cipherSuite,
						"key_exchange_algorithm": kexAlgo,
						"key_exchange_group":     kexGroup,
						"alpn_protocol":          alpn,
						"chain_verified":         (chainVer == 1),
						"observed_at":            obsAt,
					}
					if verErr.Valid {
						tlsObs["verification_error"] = verErr.String
					}
				}
			}

			res := map[string]any{
				"asset":        a,
				"certificates": certs,
				"findings":     findings,
			}
			if sshObs != nil {
				res["ssh_observation"] = sshObs
			}
			if tlsObs != nil {
				res["tls_observation"] = tlsObs
			}

			RespondJSON(w, http.StatusOK, res)

		case http.MethodDelete:
			// SQLite foreign keys are ON and CASCADE deletes observations, certs, findings
			res, err := db.SQL.ExecContext(r.Context(), "DELETE FROM assets WHERE id = ?", id)
			if err != nil {
				RespondError(w, http.StatusInternalServerError, "DB_ERROR", err.Error(), nil)
				return
			}
			rowsAffected, _ := res.RowsAffected()
			if rowsAffected == 0 {
				RespondError(w, http.StatusNotFound, "NOT_FOUND", "Asset not found", map[string]string{"id": id})
				return
			}

			_ = auditLogger.Log(r.Context(), "asset_delete", id, "delete", "success", nil)
			RespondJSON(w, http.StatusOK, map[string]any{
				"deleted": true,
				"id":      id,
			})

		default:
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
		}
	}
}
