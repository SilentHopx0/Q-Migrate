package analysis

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/certificate"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/SilentHopx0/q-migrate/backend/internal/discovery"
)

// FindingsFilter defines query constraints for normalized cryptographic findings.
type FindingsFilter struct {
	AssetID              string
	ComponentRole        string
	Classification       string
	QuantumVulnerability string
	HNDLRelevant         *bool
}

// FindingRecord represents a finding along with its parent asset metadata.
type FindingRecord struct {
	ID                   string `json:"id"`
	AssetID              string `json:"asset_id"`
	AssetName            string `json:"asset_name"`
	AssetType            string `json:"asset_type"`
	Target               string `json:"target"`
	SourceTable          string `json:"source_table"`
	SourceRecordID       string `json:"source_record_id"`
	ComponentRole        string `json:"component_role"`
	AlgorithmName        string `json:"algorithm_name"`
	AlgorithmFamily      string `json:"algorithm_family"`
	KeySizeBits          int    `json:"key_size_bits"`
	Classification       string `json:"classification"`
	QuantumVulnerability string `json:"quantum_vulnerability"`
	HNDLRelevant         bool   `json:"hndl_relevant"`
	CreatedAt            string `json:"created_at"`
}

// CountItem represents a labeled aggregate count for charts and summaries.
type CountItem struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

// InventorySummary holds aggregated cryptographic inventory statistics for dashboards and reporting.
type InventorySummary struct {
	TotalAssets              int         `json:"total_assets"`
	TotalCertificates        int         `json:"total_certificates"`
	TotalFindings            int         `json:"total_findings"`
	HNDLExposedCount         int         `json:"hndl_exposed_count"`
	HNDLExposedAssetsCount   int         `json:"hndl_exposed_assets_count"`
	AssessedAssetsCount      int         `json:"assessed_assets_count"`
	AverageReadinessScore    int         `json:"average_readiness_score"`
	SimulationRunsCount      int         `json:"simulation_runs_count"`
	BenchmarkSuitesCount     int         `json:"benchmark_suites_count"`
	ReportsCount             int         `json:"reports_count"`
	AssetsByType             []CountItem `json:"assets_by_type"`
	FindingsByClassification []CountItem `json:"findings_by_classification"`
	FindingsByVulnerability  []CountItem `json:"findings_by_vulnerability"`
	FindingsByRole           []CountItem `json:"findings_by_role"`
}

// ListFindings returns normalized findings filtered by optional query criteria.
func ListFindings(ctx context.Context, db *database.DB, filter FindingsFilter) ([]FindingRecord, error) {
	var clauses []string
	var args []any

	if filter.AssetID != "" {
		clauses = append(clauses, "f.asset_id = ?")
		args = append(args, filter.AssetID)
	}
	if filter.ComponentRole != "" {
		clauses = append(clauses, "f.component_role = ?")
		args = append(args, filter.ComponentRole)
	}
	if filter.Classification != "" {
		clauses = append(clauses, "f.classification = ?")
		args = append(args, filter.Classification)
	}
	if filter.QuantumVulnerability != "" {
		clauses = append(clauses, "f.quantum_vulnerability = ?")
		args = append(args, filter.QuantumVulnerability)
	}
	if filter.HNDLRelevant != nil {
		if *filter.HNDLRelevant {
			clauses = append(clauses, "f.hndl_relevant = 1")
		} else {
			clauses = append(clauses, "f.hndl_relevant = 0")
		}
	}

	whereSQL := ""
	if len(clauses) > 0 {
		whereSQL = "WHERE " + strings.Join(clauses, " AND ")
	}

	query := fmt.Sprintf(`
		SELECT f.id, f.asset_id, a.name, a.asset_type, a.target,
		       f.source_table, f.source_record_id, f.component_role,
		       f.algorithm_name, f.algorithm_family, f.key_size_bits,
		       f.classification, f.quantum_vulnerability, f.hndl_relevant, f.created_at
		FROM crypto_findings f
		JOIN assets a ON a.id = f.asset_id
		%s
		ORDER BY f.hndl_relevant DESC, f.created_at DESC
	`, whereSQL)

	rows, err := db.SQL.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("failed to query findings: %w", err)
	}
	defer rows.Close()

	records := make([]FindingRecord, 0)
	for rows.Next() {
		var r FindingRecord
		var hndlInt int
		if err := rows.Scan(
			&r.ID, &r.AssetID, &r.AssetName, &r.AssetType, &r.Target,
			&r.SourceTable, &r.SourceRecordID, &r.ComponentRole,
			&r.AlgorithmName, &r.AlgorithmFamily, &r.KeySizeBits,
			&r.Classification, &r.QuantumVulnerability, &hndlInt, &r.CreatedAt,
		); err != nil {
			return nil, fmt.Errorf("failed to scan finding row: %w", err)
		}
		r.HNDLRelevant = (hndlInt == 1)
		records = append(records, r)
	}

	return records, nil
}

// SummarizeInventory computes aggregate inventory, risk, and activity metrics.
func SummarizeInventory(ctx context.Context, db *database.DB) (*InventorySummary, error) {
	summary := &InventorySummary{
		AssetsByType:             []CountItem{},
		FindingsByClassification: []CountItem{},
		FindingsByVulnerability:  []CountItem{},
		FindingsByRole:           []CountItem{},
	}

	_ = db.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM assets").Scan(&summary.TotalAssets)
	_ = db.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM certificates").Scan(&summary.TotalCertificates)
	_ = db.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM crypto_findings").Scan(&summary.TotalFindings)
	_ = db.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM crypto_findings WHERE hndl_relevant = 1").Scan(&summary.HNDLExposedCount)
	_ = db.SQL.QueryRowContext(ctx, "SELECT COUNT(DISTINCT asset_id) FROM crypto_findings WHERE hndl_relevant = 1").Scan(&summary.HNDLExposedAssetsCount)
	_ = db.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM simulation_runs").Scan(&summary.SimulationRunsCount)
	_ = db.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM benchmark_suites").Scan(&summary.BenchmarkSuitesCount)
	_ = db.SQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM reports").Scan(&summary.ReportsCount)

	var assessedCount int
	var avgScore sql.NullFloat64
	_ = db.SQL.QueryRowContext(ctx, "SELECT COUNT(*), AVG(readiness_score) FROM readiness_assessments").Scan(&assessedCount, &avgScore)
	summary.AssessedAssetsCount = assessedCount
	if avgScore.Valid {
		summary.AverageReadinessScore = int(math.Round(avgScore.Float64))
	}

	var err error
	if summary.AssetsByType, err = queryGroupedCounts(ctx, db, "SELECT asset_type, COUNT(*) FROM assets GROUP BY asset_type ORDER BY COUNT(*) DESC"); err != nil {
		return nil, err
	}
	if summary.FindingsByClassification, err = queryGroupedCounts(ctx, db, "SELECT classification, COUNT(*) FROM crypto_findings GROUP BY classification ORDER BY COUNT(*) DESC"); err != nil {
		return nil, err
	}
	if summary.FindingsByVulnerability, err = queryGroupedCounts(ctx, db, "SELECT quantum_vulnerability, COUNT(*) FROM crypto_findings GROUP BY quantum_vulnerability ORDER BY COUNT(*) DESC"); err != nil {
		return nil, err
	}
	if summary.FindingsByRole, err = queryGroupedCounts(ctx, db, "SELECT component_role, COUNT(*) FROM crypto_findings GROUP BY component_role ORDER BY COUNT(*) DESC"); err != nil {
		return nil, err
	}

	return summary, nil
}

func queryGroupedCounts(ctx context.Context, db *database.DB, query string) ([]CountItem, error) {
	rows, err := db.SQL.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	items := make([]CountItem, 0)
	for rows.Next() {
		var item CountItem
		if err := rows.Scan(&item.Name, &item.Count); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, nil
}

// ReanalyzeAsset re-runs normalization & classification rules over stored observations for an asset.
func ReanalyzeAsset(ctx context.Context, db *database.DB, assetID string) ([]*discovery.CryptoFinding, error) {
	var assetType string
	err := db.SQL.QueryRowContext(ctx, "SELECT asset_type FROM assets WHERE id = ?", assetID).Scan(&assetType)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	} else if err != nil {
		return nil, err
	}

	var newFindings []*discovery.CryptoFinding

	switch assetType {
	case "tls_endpoint":
		var obsID, host, sni, tlsVer, cipher, kexAlgo, kexGroup, alpn string
		var port, chainVer int
		var verErr sql.NullString
		err := db.SQL.QueryRowContext(ctx, `
			SELECT id, host, port, sni, tls_version, cipher_suite, key_exchange_algorithm, key_exchange_group, alpn_protocol, chain_verified, verification_error
			FROM tls_observations WHERE asset_id = ? ORDER BY observed_at DESC LIMIT 1
		`, assetID).Scan(&obsID, &host, &port, &sni, &tlsVer, &cipher, &kexAlgo, &kexGroup, &alpn, &chainVer, &verErr)
		if err == nil {
			certs, err := loadCertificatesForAsset(ctx, db, assetID)
			if err != nil {
				return nil, err
			}
			obs := &discovery.TLSObservation{
				Host:                 host,
				Port:                 port,
				SNI:                  sni,
				TLSVersion:           tlsVer,
				CipherSuite:          cipher,
				KeyExchangeAlgorithm: kexAlgo,
				KeyExchangeGroup:     kexGroup,
				ALPNProtocol:         alpn,
				ChainVerified:        chainVer == 1,
				VerificationError:    verErr.String,
				Certificates:         certs,
			}
			newFindings = discovery.ExtractTLSFindings(assetID, obsID, obs)
		}

	case "x509_certificate":
		certs, err := loadCertificatesForAsset(ctx, db, assetID)
		if err != nil {
			return nil, err
		}
		for _, cert := range certs {
			newFindings = append(newFindings, discovery.ExtractCertificateFindings(assetID, cert.SerialNumber, cert)...)
		}

	case "ssh_config":
		var obsID, cfgType, kexJSON, hkJSON, ciphersJSON, macsJSON string
		err := db.SQL.QueryRowContext(ctx, `
			SELECT id, config_type, kex_algorithms_json, host_key_algorithms_json, ciphers_json, macs_json
			FROM ssh_observations WHERE asset_id = ? ORDER BY observed_at DESC LIMIT 1
		`, assetID).Scan(&obsID, &cfgType, &kexJSON, &hkJSON, &ciphersJSON, &macsJSON)
		if err == nil {
			obs := &discovery.SSHObservation{ConfigType: cfgType}
			_ = json.Unmarshal([]byte(kexJSON), &obs.KexAlgorithms)
			_ = json.Unmarshal([]byte(hkJSON), &obs.HostKeyAlgorithms)
			_ = json.Unmarshal([]byte(ciphersJSON), &obs.Ciphers)
			_ = json.Unmarshal([]byte(macsJSON), &obs.MACs)
			newFindings = discovery.ExtractSSHFindings(assetID, obsID, obs)
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	err = db.WithTx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "DELETE FROM crypto_findings WHERE asset_id = ?", assetID); err != nil {
			return err
		}
		for _, f := range newFindings {
			hndlInt := 0
			if f.HNDLRelevant {
				hndlInt = 1
			}
			_, err := tx.ExecContext(ctx, `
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
		_, err := tx.ExecContext(ctx, "UPDATE assets SET updated_at = ? WHERE id = ?", now, assetID)
		return err
	})
	if err != nil {
		return nil, err
	}

	if newFindings == nil {
		newFindings = []*discovery.CryptoFinding{}
	}
	return newFindings, nil
}

func loadCertificatesForAsset(ctx context.Context, db *database.DB, assetID string) ([]*certificate.ParsedCertificate, error) {
	rows, err := db.SQL.QueryContext(ctx, `
		SELECT chain_position, subject, issuer, serial_number, sha256_fingerprint,
		       public_key_algorithm, public_key_bits, public_key_curve, signature_algorithm,
		       not_before, not_after, is_ca, is_self_signed
		FROM certificates WHERE asset_id = ? ORDER BY chain_position ASC
	`, assetID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var certs []*certificate.ParsedCertificate
	for rows.Next() {
		var c certificate.ParsedCertificate
		var nbStr, naStr string
		var isCA, isSelfSigned int
		if err := rows.Scan(
			&c.ChainPosition, &c.Subject, &c.Issuer, &c.SerialNumber, &c.SHA256Fingerprint,
			&c.PublicKeyAlgorithm, &c.PublicKeyBits, &c.PublicKeyCurve, &c.SignatureAlgorithm,
			&nbStr, &naStr, &isCA, &isSelfSigned,
		); err != nil {
			return nil, err
		}
		c.NotBefore, _ = time.Parse(time.RFC3339, nbStr)
		c.NotAfter, _ = time.Parse(time.RFC3339, naStr)
		c.IsCA = (isCA == 1)
		c.IsSelfSigned = (isSelfSigned == 1)
		certs = append(certs, &c)
	}
	return certs, nil
}
