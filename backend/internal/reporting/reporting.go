package reporting

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/analysis"
	"github.com/SilentHopx0/q-migrate/backend/internal/assessment"
	"github.com/SilentHopx0/q-migrate/backend/internal/benchmark"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/google/uuid"
)

const ScopeNotice = "PoC Scope Notice: Discovery reflects surface-visible cryptographic configurations (TLS handshakes, public X.509 certificates, and OpenSSH configuration directives) only. Internal application cryptography is not inspected. Simulation and benchmark operations use ephemeral in-memory keys via Cloudflare CIRCL and the Go standard library; zero private keys are stored."

// GenerateRequest configures a structured Q-Migrate readiness report.
type GenerateRequest struct {
	Title             string   `json:"title"`
	Format            string   `json:"format"` // markdown, json
	AssetIDs          []string `json:"asset_ids"`
	AssessmentIDs     []string `json:"assessment_ids"`
	BenchmarkSuiteIDs []string `json:"benchmark_suite_ids"`
	RedactHostnames   bool     `json:"redact_hostnames"`
}

// Report represents a generated report stored locally in SQLite.
type Report struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	Format    string `json:"format"`
	ScopeJSON string `json:"scope_json"`
	Content   string `json:"content,omitempty"`
	CreatedAt string `json:"created_at"`
}

type reportAssetSection struct {
	ID         string                       `json:"id"`
	Name       string                       `json:"name"`
	AssetType  string                       `json:"asset_type"`
	Target     string                       `json:"target"`
	Findings   []analysis.FindingRecord     `json:"findings"`
	Assessment *assessment.AssessmentResult `json:"assessment,omitempty"`
}

type jsonReportPayload struct {
	Title             string                     `json:"title"`
	GeneratedAt       string                     `json:"generated_at"`
	HostnamesRedacted bool                       `json:"hostnames_redacted"`
	ScopeNotice       string                     `json:"scope_notice"`
	Summary           *analysis.InventorySummary `json:"inventory_summary"`
	Assets            []reportAssetSection       `json:"assets"`
	BenchmarkSuites   []benchmark.Suite          `json:"benchmark_suites"`
}

// Generate creates and persists a Markdown or JSON readiness & benchmark report.
func Generate(ctx context.Context, db *database.DB, req GenerateRequest) (*Report, error) {
	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format == "" {
		format = "markdown"
	}
	if format != "markdown" && format != "json" {
		return nil, fmt.Errorf("unsupported report format '%s': must be markdown or json", format)
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "Q-Migrate Post-Quantum Readiness & Migration Report"
	}

	now := time.Now().UTC().Format(time.RFC3339)

	summary, err := analysis.SummarizeInventory(ctx, db)
	if err != nil {
		return nil, err
	}

	assetSections, err := loadAssetSections(ctx, db, req.AssetIDs, req.AssessmentIDs, req.RedactHostnames)
	if err != nil {
		return nil, err
	}

	suites, err := loadBenchmarkSuites(ctx, db, req.BenchmarkSuiteIDs)
	if err != nil {
		return nil, err
	}

	payload := jsonReportPayload{
		Title:             title,
		GeneratedAt:       now,
		HostnamesRedacted: req.RedactHostnames,
		ScopeNotice:       ScopeNotice,
		Summary:           summary,
		Assets:            assetSections,
		BenchmarkSuites:   suites,
	}

	var content string
	if format == "json" {
		b, err := json.MarshalIndent(payload, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("failed to serialize JSON report: %w", err)
		}
		content = string(b)
	} else {
		content = renderMarkdown(payload)
	}

	scopeMeta, _ := json.Marshal(map[string]any{
		"asset_ids":           req.AssetIDs,
		"assessment_ids":      req.AssessmentIDs,
		"benchmark_suite_ids": req.BenchmarkSuiteIDs,
		"redact_hostnames":    req.RedactHostnames,
		"assets_included":     len(assetSections),
		"suites_included":     len(suites),
	})

	report := &Report{
		ID:        uuid.New().String(),
		Title:     title,
		Format:    format,
		ScopeJSON: string(scopeMeta),
		Content:   content,
		CreatedAt: now,
	}

	_, err = db.SQL.ExecContext(ctx, `
		INSERT INTO reports (id, title, format, scope_json, content, created_at)
		VALUES (?, ?, ?, ?, ?, ?)
	`, report.ID, report.Title, report.Format, report.ScopeJSON, report.Content, report.CreatedAt)
	if err != nil {
		return nil, fmt.Errorf("failed to persist report: %w", err)
	}

	return report, nil
}

// ListReports returns stored report metadata ordered by newest first.
func ListReports(ctx context.Context, db *database.DB) ([]Report, error) {
	rows, err := db.SQL.QueryContext(ctx, `
		SELECT id, title, format, scope_json, created_at
		FROM reports
		ORDER BY created_at DESC
		LIMIT 50
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	reports := make([]Report, 0)
	for rows.Next() {
		var r Report
		if err := rows.Scan(&r.ID, &r.Title, &r.Format, &r.ScopeJSON, &r.CreatedAt); err != nil {
			return nil, err
		}
		reports = append(reports, r)
	}
	return reports, nil
}

// GetReport retrieves a single stored report including its full content.
func GetReport(ctx context.Context, db *database.DB, id string) (*Report, error) {
	var r Report
	err := db.SQL.QueryRowContext(ctx, `
		SELECT id, title, format, scope_json, content, created_at
		FROM reports WHERE id = ?
	`, id).Scan(&r.ID, &r.Title, &r.Format, &r.ScopeJSON, &r.Content, &r.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	} else if err != nil {
		return nil, err
	}
	return &r, nil
}

// DeleteReport deletes a stored report by ID.
func DeleteReport(ctx context.Context, db *database.DB, id string) error {
	res, err := db.SQL.ExecContext(ctx, "DELETE FROM reports WHERE id = ?", id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

func loadAssetSections(ctx context.Context, db *database.DB, assetIDs, assessmentIDs []string, redact bool) ([]reportAssetSection, error) {
	rows, err := db.SQL.QueryContext(ctx, "SELECT id, name, asset_type, target FROM assets ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	type assetMeta struct {
		ID, Name, Type, Target string
	}
	var selected []assetMeta
	for rows.Next() {
		var m assetMeta
		if err := rows.Scan(&m.ID, &m.Name, &m.Type, &m.Target); err != nil {
			return nil, err
		}
		if len(assetIDs) == 0 || slices.Contains(assetIDs, m.ID) {
			selected = append(selected, m)
		}
	}

	sections := make([]reportAssetSection, 0, len(selected))
	for idx, m := range selected {
		displayName := m.Name
		displayTarget := m.Target
		if redact {
			displayName = fmt.Sprintf("[REDACTED-ASSET-%02d]", idx+1)
			displayTarget = fmt.Sprintf("[REDACTED-TARGET-%02d]", idx+1)
		}

		findings, err := analysis.ListFindings(ctx, db, analysis.FindingsFilter{AssetID: m.ID})
		if err != nil {
			return nil, err
		}
		if redact {
			for i := range findings {
				findings[i].AssetName = displayName
				findings[i].Target = displayTarget
			}
		}

		asm, _ := loadLatestAssessmentForAsset(ctx, db, m.ID, assessmentIDs)
		if asm != nil && redact {
			asm.AssetName = displayName
			asm.Target = displayTarget
		}

		sections = append(sections, reportAssetSection{
			ID:         m.ID,
			Name:       displayName,
			AssetType:  m.Type,
			Target:     displayTarget,
			Findings:   findings,
			Assessment: asm,
		})
	}
	return sections, nil
}

func loadLatestAssessmentForAsset(ctx context.Context, db *database.DB, assetID string, filterAssessmentIDs []string) (*assessment.AssessmentResult, error) {
	var res assessment.AssessmentResult
	err := db.SQL.QueryRowContext(ctx, `
		SELECT ra.id, ra.asset_id, a.name, a.asset_type, a.target,
		       ra.readiness_tier, ra.readiness_score, ra.rule_catalog_version,
		       ra.critical_count, ra.high_count, ra.medium_count, ra.low_count, ra.pass_count, ra.created_at
		FROM readiness_assessments ra
		JOIN assets a ON a.id = ra.asset_id
		WHERE ra.asset_id = ?
		ORDER BY ra.created_at DESC
		LIMIT 1
	`, assetID).Scan(
		&res.ID, &res.AssetID, &res.AssetName, &res.AssetType, &res.Target,
		&res.ReadinessTier, &res.ReadinessScore, &res.RuleCatalogVersion,
		&res.CriticalCount, &res.HighCount, &res.MediumCount, &res.LowCount, &res.PassCount, &res.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if len(filterAssessmentIDs) > 0 && !slices.Contains(filterAssessmentIDs, res.ID) {
		return nil, nil
	}

	hitRows, err := db.SQL.QueryContext(ctx, `
		SELECT id, finding_id, rule_id, rule_name, severity, status, rationale, recommendation
		FROM assessment_rule_hits WHERE assessment_id = ? ORDER BY severity ASC
	`, res.ID)
	if err == nil && hitRows != nil {
		defer hitRows.Close()
		for hitRows.Next() {
			var h assessment.RuleHit
			var fid sql.NullString
			if err := hitRows.Scan(&h.ID, &fid, &h.RuleID, &h.RuleName, &h.Severity, &h.Status, &h.Rationale, &h.Recommendation); err == nil {
				if fid.Valid {
					s := fid.String
					h.FindingID = &s
				}
				h.AssessmentID = res.ID
				res.RuleHits = append(res.RuleHits, &h)
			}
		}
	}
	return &res, nil
}

func loadBenchmarkSuites(ctx context.Context, db *database.DB, suiteIDs []string) ([]benchmark.Suite, error) {
	allSuites, err := benchmark.ListSuites(ctx, db)
	if err != nil {
		return nil, err
	}

	var result []benchmark.Suite
	for _, s := range allSuites {
		if len(suiteIDs) == 0 || slices.Contains(suiteIDs, s.ID) {
			full, err := benchmark.GetSuite(ctx, db, s.ID)
			if err == nil {
				result = append(result, *full)
			}
		}
		if len(suiteIDs) == 0 && len(result) >= 3 {
			break // Keep default unfiltered report concise (up to 3 most recent suites)
		}
	}
	if result == nil {
		result = []benchmark.Suite{}
	}
	return result, nil
}

func sanitizeMarkdownInline(s string) string {
	r := strings.NewReplacer(
		"\r", " ",
		"\n", " ",
		"<", "&lt;",
		">", "&gt;",
		"|", "\\|",
		"`", "'",
	)
	return r.Replace(strings.TrimSpace(s))
}

func renderMarkdown(p jsonReportPayload) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# %s\n\n", sanitizeMarkdownInline(p.Title))
	fmt.Fprintf(&b, "- **Generated At (UTC):** `%s`\n", p.GeneratedAt)
	fmt.Fprintf(&b, "- **Hostnames Redacted:** `%v`\n", p.HostnamesRedacted)
	fmt.Fprintf(&b, "- **Privacy Guarantee:** Zero private keys persisted or exported\n\n")
	fmt.Fprintf(&b, "> **%s**\n\n", p.ScopeNotice)

	b.WriteString("---\n\n## 1. Executive Inventory Summary\n\n")
	if p.Summary != nil {
		fmt.Fprintf(&b, "| Metric | Value |\n| :--- | :--- |\n")
		fmt.Fprintf(&b, "| Total Cataloged Assets | %d |\n", p.Summary.TotalAssets)
		fmt.Fprintf(&b, "| Assessed Assets | %d |\n", p.Summary.AssessedAssetsCount)
		fmt.Fprintf(&b, "| Average PQC Readiness Score | **%d%%** |\n", p.Summary.AverageReadinessScore)
		fmt.Fprintf(&b, "| Total Cryptographic Findings | %d |\n", p.Summary.TotalFindings)
		fmt.Fprintf(&b, "| HNDL-Exposed Findings | %d (across %d assets) |\n", p.Summary.HNDLExposedCount, p.Summary.HNDLExposedAssetsCount)
		fmt.Fprintf(&b, "| Recorded Simulation Runs | %d |\n", p.Summary.SimulationRunsCount)
		fmt.Fprintf(&b, "| Recorded Benchmark Suites | %d |\n\n", p.Summary.BenchmarkSuitesCount)
	}

	b.WriteString("## 2. Asset Findings & Readiness Assessments\n\n")
	if len(p.Assets) == 0 {
		b.WriteString("_No cataloged assets were selected for this report._\n\n")
	} else {
		for _, a := range p.Assets {
			fmt.Fprintf(&b, "### %s (`%s` — `%s`)\n\n", sanitizeMarkdownInline(a.Name), sanitizeMarkdownInline(a.AssetType), sanitizeMarkdownInline(a.Target))
			if a.Assessment != nil {
				fmt.Fprintf(&b, "**Readiness Tier:** `%s` | **Readiness Score:** **%d%%** | **Rule Catalog:** `%s`\n\n",
					a.Assessment.ReadinessTier, a.Assessment.ReadinessScore, a.Assessment.RuleCatalogVersion)
			}

			if len(a.Findings) > 0 {
				b.WriteString("| Role | Algorithm | Family | Bits | Class | Quantum Vulnerability | HNDL |\n")
				b.WriteString("| :--- | :--- | :--- | :---: | :--- | :--- | :---: |\n")
				for _, f := range a.Findings {
					hndl := "No"
					if f.HNDLRelevant {
						hndl = "**YES**"
					}
					fmt.Fprintf(&b, "| `%s` | `%s` | %s | %d | %s | `%s` | %s |\n",
						sanitizeMarkdownInline(f.ComponentRole), sanitizeMarkdownInline(f.AlgorithmName), sanitizeMarkdownInline(f.AlgorithmFamily), f.KeySizeBits,
						sanitizeMarkdownInline(f.Classification), sanitizeMarkdownInline(f.QuantumVulnerability), hndl)
				}
				b.WriteString("\n")
			}

			if a.Assessment != nil && len(a.Assessment.RuleHits) > 0 {
				b.WriteString("#### Explainable Assessment Rule Hits\n\n")
				for _, hit := range a.Assessment.RuleHits {
					fmt.Fprintf(&b, "- **[%s] %s** (`%s` — `%s`)\n  - *Rationale:* %s\n  - *Recommendation:* %s\n",
						strings.ToUpper(hit.Status), sanitizeMarkdownInline(hit.RuleName), sanitizeMarkdownInline(hit.RuleID), sanitizeMarkdownInline(hit.Severity), sanitizeMarkdownInline(hit.Rationale), sanitizeMarkdownInline(hit.Recommendation))
				}
				b.WriteString("\n")
			}
		}
	}

	b.WriteString("## 3. Post-Quantum vs. Classical Performance Benchmarks\n\n")
	if len(p.BenchmarkSuites) == 0 {
		b.WriteString("_No benchmark suites recorded yet._\n\n")
	} else {
		for _, s := range p.BenchmarkSuites {
			fmt.Fprintf(&b, "### %s (`%s`, %d iterations)\n", sanitizeMarkdownInline(s.Name), sanitizeMarkdownInline(s.Category), s.Iterations)
			if s.HostInfo != "" {
				fmt.Fprintf(&b, "- *Host Environment:* `%s`\n\n", sanitizeMarkdownInline(s.HostInfo))
			}
			b.WriteString("| Algorithm | Class | KeyGen Avg (µs) | Op1 Avg (µs) | Op2 Avg (µs) | Public Key (B) | Ciphertext/Sig (B) |\n")
			b.WriteString("| :--- | :--- | ---: | ---: | ---: | ---: | ---: |\n")
			for _, r := range s.Results {
				wireSize := r.CiphertextBytes
				if r.OperationType == "signature" {
					wireSize = r.SignatureBytes
				}
				fmt.Fprintf(&b, "| `%s` | %s | %.2f | %.2f (%s) | %.2f (%s) | %d | %d |\n",
					sanitizeMarkdownInline(r.AlgorithmName), sanitizeMarkdownInline(r.Classification), r.KeygenAvgUs,
					r.Op1AvgUs, sanitizeMarkdownInline(r.Op1Name), r.Op2AvgUs, sanitizeMarkdownInline(r.Op2Name),
					r.PublicKeyBytes, wireSize)
			}
			b.WriteString("\n")
		}
	}

	return b.String()
}
