package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/certificate"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/SilentHopx0/q-migrate/backend/internal/discovery"
	"github.com/google/uuid"
)

// TLSDiscoveryRequest payload
type TLSDiscoveryRequest struct {
	Name                string `json:"name"`
	Host                string `json:"host"`
	Port                int    `json:"port"`
	SNI                 string `json:"sni"`
	VerifyTLSChain      bool   `json:"verify_tls_chain"`
	AuthorizedConfirmed bool   `json:"authorized_confirmed"`
	AuthorizationNote   string `json:"authorization_note"`
}

// CertificateDiscoveryRequest payload
type CertificateDiscoveryRequest struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

// SSHDiscoveryRequest payload
type SSHDiscoveryRequest struct {
	Name       string `json:"name"`
	ConfigType string `json:"config_type"`
	Content    string `json:"content"`
}

// HandleDiscoveryTLS handles authorized TLS endpoint inspection.
func HandleDiscoveryTLS(cfg *config.Config, db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	inspector := discovery.NewTLSInspector(cfg)

	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		var req TLSDiscoveryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			RespondError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed or oversized request payload", nil)
			return
		}

		// Enforce mandatory authorization confirmation guardrail
		if !req.AuthorizedConfirmed {
			RespondError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Explicit authorization confirmation is required before probing a TLS endpoint.", map[string]string{
				"field": "authorized_confirmed",
			})
			return
		}

		req.Host = strings.TrimSpace(req.Host)
		req.SNI = strings.TrimSpace(req.SNI)
		req.Name = strings.TrimSpace(req.Name)
		req.AuthorizationNote = strings.TrimSpace(req.AuthorizationNote)

		if req.Host == "" {
			RespondError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Host is required", map[string]string{
				"field": "host",
			})
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), time.Duration(cfg.TLSProbeTimeoutSeconds+3)*time.Second)
		defer cancel()

		obs, err := inspector.InspectEndpoint(ctx, req.Host, req.Port, req.SNI, req.VerifyTLSChain)
		if err != nil {
			var valErr *discovery.ValidationError
			var blockedErr *discovery.TargetBlockedError
			status := http.StatusBadGateway
			code := "TLS_PROBE_FAILED"
			outcome := "error"
			switch {
			case errors.As(err, &valErr):
				status = http.StatusBadRequest
				code = "VALIDATION_ERROR"
				outcome = "rejected"
			case errors.As(err, &blockedErr):
				status = http.StatusForbidden
				code = "TARGET_BLOCKED"
				outcome = "rejected"
			}
			_ = auditLogger.Log(ctx, "discovery_tls", fmt.Sprintf("%s:%d", req.Host, req.Port), "inspect", outcome, map[string]string{
				"error": err.Error(),
			})
			RespondError(w, status, code, err.Error(), nil)
			return
		}

		// Persist asset, observation, certificates, and findings
		assetID := uuid.New().String()
		obsID := uuid.New().String()
		now := time.Now().UTC().Format(time.RFC3339)
		target := fmt.Sprintf("%s:%d", obs.Host, obs.Port)
		assetName := req.Name
		if assetName == "" {
			assetName = target
		}

		findings := discovery.ExtractTLSFindings(assetID, obsID, obs)

		err = db.WithTx(ctx, func(tx *sql.Tx) error {
			// 1. Insert Asset
			_, err := tx.ExecContext(ctx, `
				INSERT INTO assets (id, name, asset_type, target, authorized_confirmed, authorization_note, created_at, updated_at)
				VALUES (?, ?, 'tls_endpoint', ?, 1, ?, ?, ?)
			`, assetID, assetName, target, req.AuthorizationNote, now, now)
			if err != nil {
				return err
			}

			// 2. Insert TLS Observation
			chainVerifiedInt := 0
			if obs.ChainVerified {
				chainVerifiedInt = 1
			}
			_, err = tx.ExecContext(ctx, `
				INSERT INTO tls_observations (
					id, asset_id, host, port, sni, tls_version, cipher_suite,
					key_exchange_algorithm, key_exchange_group, alpn_protocol,
					chain_verified, verification_error, observed_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			`, obsID, assetID, obs.Host, obs.Port, obs.SNI, obs.TLSVersion, obs.CipherSuite,
				obs.KeyExchangeAlgorithm, obs.KeyExchangeGroup, obs.ALPNProtocol,
				chainVerifiedInt, obs.VerificationError, now)
			if err != nil {
				return err
			}

			// 3. Insert Certificates
			for _, cert := range obs.Certificates {
				certID := uuid.New().String()
				isCA := 0
				if cert.IsCA {
					isCA = 1
				}
				isSelfSigned := 0
				if cert.IsSelfSigned {
					isSelfSigned = 1
				}
				_, err = tx.ExecContext(ctx, `
					INSERT INTO certificates (
						id, asset_id, tls_observation_id, chain_position, subject, issuer,
						serial_number, sha256_fingerprint, public_key_algorithm, public_key_bits,
						public_key_curve, signature_algorithm, not_before, not_after, is_ca, is_self_signed, created_at
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				`, certID, assetID, obsID, cert.ChainPosition, cert.Subject, cert.Issuer,
					cert.SerialNumber, cert.SHA256Fingerprint, cert.PublicKeyAlgorithm, cert.PublicKeyBits,
					cert.PublicKeyCurve, cert.SignatureAlgorithm, cert.NotBefore.Format(time.RFC3339),
					cert.NotAfter.Format(time.RFC3339), isCA, isSelfSigned, now)
				if err != nil {
					return err
				}
			}

			// 4. Insert Crypto Findings
			for _, f := range findings {
				hndlInt := 0
				if f.HNDLRelevant {
					hndlInt = 1
				}
				_, err = tx.ExecContext(ctx, `
					INSERT INTO crypto_findings (
						id, asset_id, source_table, source_record_id, component_role,
						algorithm_name, algorithm_family, key_size_bits, classification,
						quantum_vulnerability, hndl_relevant, created_at
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				`, f.ID, f.AssetID, f.SourceTable, f.SourceRecordID, f.ComponentRole,
					f.AlgorithmName, f.AlgorithmFamily, f.KeySizeBits, f.Classification,
					f.QuantumVulnerability, hndlInt, f.CreatedAt)
				if err != nil {
					return err
				}
			}

			return nil
		})

		if err != nil {
			RespondInternalError(w, "DB_ERROR", "Failed to persist discovery record", err)
			return
		}

		_ = auditLogger.Log(ctx, "discovery_tls", target, "inspect", "success", map[string]any{
			"asset_id":       assetID,
			"tls_version":    obs.TLSVersion,
			"cipher_suite":   obs.CipherSuite,
			"findings_count": len(findings),
		})

		RespondJSON(w, http.StatusCreated, map[string]any{
			"asset": map[string]any{
				"id":         assetID,
				"name":       assetName,
				"asset_type": "tls_endpoint",
				"target":     target,
				"created_at": now,
			},
			"tls_observation": obs,
			"findings_count":  len(findings),
		})
	}
}

// HandleDiscoveryCertificate handles certificate upload and parsing.
func HandleDiscoveryCertificate(cfg *config.Config, db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		if cfg != nil && cfg.MaxCertUploadBytes > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, cfg.MaxCertUploadBytes)
		}

		var req CertificateDiscoveryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			RespondError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed or oversized request payload", nil)
			return
		}

		if req.Content == "" {
			RespondError(w, http.StatusBadRequest, "VALIDATION_ERROR", "Certificate content cannot be empty", nil)
			return
		}

		// Enforce Private-Key Rejection Guard
		if err := certificate.CheckNoPrivateKey([]byte(req.Content)); err != nil {
			_ = auditLogger.Log(r.Context(), "discovery_cert", req.Name, "import", "rejected", map[string]string{
				"reason": "private_key_detected",
			})
			RespondError(w, http.StatusBadRequest, "PRIVATE_KEY_REJECTED", "Private key detected: Q-Migrate strictly forbids importing or storing private keys.", nil)
			return
		}

		parsedCerts, err := certificate.ParsePEMCertificates([]byte(req.Content))
		if err != nil {
			RespondError(w, http.StatusBadRequest, "CERT_PARSE_FAILED", err.Error(), nil)
			return
		}

		assetID := uuid.New().String()
		now := time.Now().UTC().Format(time.RFC3339)
		name := req.Name
		if name == "" {
			name = parsedCerts[0].Subject
		}

		var allFindings []*discovery.CryptoFinding
		for _, cert := range parsedCerts {
			f := discovery.ExtractCertificateFindings(assetID, cert.SerialNumber, cert)
			allFindings = append(allFindings, f...)
		}

		err = db.WithTx(r.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(r.Context(), `
				INSERT INTO assets (id, name, asset_type, target, authorized_confirmed, created_at, updated_at)
				VALUES (?, ?, 'x509_certificate', ?, 1, ?, ?)
			`, assetID, name, name, now, now)
			if err != nil {
				return err
			}

			for _, cert := range parsedCerts {
				certID := uuid.New().String()
				isCA := 0
				if cert.IsCA {
					isCA = 1
				}
				isSelfSigned := 0
				if cert.IsSelfSigned {
					isSelfSigned = 1
				}
				_, err = tx.ExecContext(r.Context(), `
					INSERT INTO certificates (
						id, asset_id, chain_position, subject, issuer, serial_number,
						sha256_fingerprint, public_key_algorithm, public_key_bits, public_key_curve,
						signature_algorithm, not_before, not_after, is_ca, is_self_signed, created_at
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				`, certID, assetID, cert.ChainPosition, cert.Subject, cert.Issuer,
					cert.SerialNumber, cert.SHA256Fingerprint, cert.PublicKeyAlgorithm, cert.PublicKeyBits,
					cert.PublicKeyCurve, cert.SignatureAlgorithm, cert.NotBefore.Format(time.RFC3339),
					cert.NotAfter.Format(time.RFC3339), isCA, isSelfSigned, now)
				if err != nil {
					return err
				}
			}

			for _, f := range allFindings {
				_, err = tx.ExecContext(r.Context(), `
					INSERT INTO crypto_findings (
						id, asset_id, source_table, source_record_id, component_role,
						algorithm_name, algorithm_family, key_size_bits, classification,
						quantum_vulnerability, hndl_relevant, created_at
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
				`, f.ID, f.AssetID, f.SourceTable, f.SourceRecordID, f.ComponentRole,
					f.AlgorithmName, f.AlgorithmFamily, f.KeySizeBits, f.Classification,
					f.QuantumVulnerability, f.CreatedAt)
				if err != nil {
					return err
				}
			}

			return nil
		})

		if err != nil {
			RespondInternalError(w, "DB_ERROR", "Failed to persist certificate record", err)
			return
		}

		_ = auditLogger.Log(r.Context(), "discovery_cert", name, "import", "success", map[string]any{
			"asset_id":       assetID,
			"cert_count":     len(parsedCerts),
			"findings_count": len(allFindings),
		})

		RespondJSON(w, http.StatusCreated, map[string]any{
			"asset": map[string]any{
				"id":         assetID,
				"name":       name,
				"asset_type": "x509_certificate",
				"created_at": now,
			},
			"certificates":   parsedCerts,
			"findings_count": len(allFindings),
		})
	}
}

// HandleDiscoverySSH handles offline OpenSSH configuration directive parsing.
func HandleDiscoverySSH(cfg *config.Config, db *database.DB, auditLogger *audit.Logger) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			RespondError(w, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "Method not allowed", nil)
			return
		}

		if cfg != nil && cfg.MaxSSHConfigBytes > 0 {
			r.Body = http.MaxBytesReader(w, r.Body, cfg.MaxSSHConfigBytes)
		}

		var req SSHDiscoveryRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			RespondError(w, http.StatusBadRequest, "INVALID_JSON", "Malformed or oversized request payload", nil)
			return
		}

		if req.Content == "" {
			RespondError(w, http.StatusBadRequest, "VALIDATION_ERROR", "SSH configuration content cannot be empty", nil)
			return
		}

		// Check for private keys in SSH config upload as well
		if err := certificate.CheckNoPrivateKey([]byte(req.Content)); err != nil {
			RespondError(w, http.StatusBadRequest, "PRIVATE_KEY_REJECTED", "Private key detected: Q-Migrate strictly forbids importing or storing private keys.", nil)
			return
		}

		obs := discovery.ParseSSHConfig(req.Content, req.ConfigType)

		assetID := uuid.New().String()
		obsID := uuid.New().String()
		now := time.Now().UTC().Format(time.RFC3339)
		name := req.Name
		if name == "" {
			name = "SSH Configuration (" + obs.ConfigType + ")"
		}

		findings := discovery.ExtractSSHFindings(assetID, obsID, obs)

		err := db.WithTx(r.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(r.Context(), `
				INSERT INTO assets (id, name, asset_type, target, authorized_confirmed, created_at, updated_at)
				VALUES (?, ?, 'ssh_config', ?, 1, ?, ?)
			`, assetID, name, name, now, now)
			if err != nil {
				return err
			}

			_, err = tx.ExecContext(r.Context(), `
				INSERT INTO ssh_observations (
					id, asset_id, config_type, kex_algorithms_json,
					host_key_algorithms_json, ciphers_json, macs_json, observed_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
			`, obsID, assetID, obs.ConfigType, obs.KexAlgorithmsJSON(),
				obs.HostKeyAlgorithmsJSON(), obs.CiphersJSON(), obs.MACsJSON(), now)
			if err != nil {
				return err
			}

			for _, f := range findings {
				hndlInt := 0
				if f.HNDLRelevant {
					hndlInt = 1
				}
				_, err = tx.ExecContext(r.Context(), `
					INSERT INTO crypto_findings (
						id, asset_id, source_table, source_record_id, component_role,
						algorithm_name, algorithm_family, key_size_bits, classification,
						quantum_vulnerability, hndl_relevant, created_at
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				`, f.ID, f.AssetID, f.SourceTable, f.SourceRecordID, f.ComponentRole,
					f.AlgorithmName, f.AlgorithmFamily, f.KeySizeBits, f.Classification,
					f.QuantumVulnerability, hndlInt, f.CreatedAt)
				if err != nil {
					return err
				}
			}

			return nil
		})

		if err != nil {
			RespondInternalError(w, "DB_ERROR", "Failed to persist SSH observation", err)
			return
		}

		_ = auditLogger.Log(r.Context(), "discovery_ssh", name, "import", "success", map[string]any{
			"asset_id":       assetID,
			"findings_count": len(findings),
		})

		RespondJSON(w, http.StatusCreated, map[string]any{
			"asset": map[string]any{
				"id":         assetID,
				"name":       name,
				"asset_type": "ssh_config",
				"created_at": now,
			},
			"ssh_observation": obs,
			"findings_count":  len(findings),
		})
	}
}
