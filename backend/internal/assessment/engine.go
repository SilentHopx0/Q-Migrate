package assessment

import (
	"fmt"
	"strings"
	"time"

	"github.com/SilentHopx0/q-migrate/backend/internal/discovery"
	"github.com/google/uuid"
)

// AssessmentContext contains an asset and its normalized cryptographic findings for evaluation.
type AssessmentContext struct {
	AssetID         string
	AssetName       string
	AssetType       string
	Target          string
	Findings        []*discovery.CryptoFinding
	TLSObservation  *discovery.TLSObservation
	SSHObservation  *discovery.SSHObservation
}

// RuleHit represents a concrete evaluation outcome of a rule against an asset.
type RuleHit struct {
	ID             string  `json:"id"`
	AssessmentID   string  `json:"assessment_id"`
	FindingID      *string `json:"finding_id,omitempty"`
	RuleID         string  `json:"rule_id"`
	RuleName       string  `json:"rule_name"`
	Severity       string  `json:"severity"` // critical, high, medium, low, info
	Status         string  `json:"status"`   // failed, warning, passed
	Rationale      string  `json:"rationale"`
	Recommendation string  `json:"recommendation"`
}

// AssessmentResult contains the complete readiness score, tier, and rule hits for an asset.
type AssessmentResult struct {
	ID                 string     `json:"id"`
	AssetID            string     `json:"asset_id"`
	AssetName          string     `json:"asset_name"`
	AssetType          string     `json:"asset_type"`
	Target             string     `json:"target"`
	ReadinessTier      string     `json:"readiness_tier"` // not_ready_legacy, high_hndl_exposure, transitional_hybrid_ready, pqc_ready, insufficient_data
	ReadinessScore     int        `json:"readiness_score"` // 0-100
	RuleCatalogVersion string     `json:"rule_catalog_version"`
	CriticalCount      int        `json:"critical_count"`
	HighCount          int        `json:"high_count"`
	MediumCount        int        `json:"medium_count"`
	LowCount           int        `json:"low_count"`
	PassCount          int        `json:"pass_count"`
	RuleHits           []*RuleHit `json:"rule_hits"`
	CreatedAt          string     `json:"created_at"`
}

// Evaluate evaluates an asset context against all rules in the catalog.
func Evaluate(ctx *AssessmentContext) *AssessmentResult {
	assessmentID := uuid.New().String()
	now := time.Now().UTC().Format(time.RFC3339)

	res := &AssessmentResult{
		ID:                 assessmentID,
		AssetID:            ctx.AssetID,
		AssetName:          ctx.AssetName,
		AssetType:          ctx.AssetType,
		Target:             ctx.Target,
		RuleCatalogVersion: CatalogVersion,
		RuleHits:           []*RuleHit{},
		CreatedAt:          now,
	}

	if len(ctx.Findings) == 0 && ctx.TLSObservation == nil && ctx.SSHObservation == nil {
		res.ReadinessTier = "insufficient_data"
		res.ReadinessScore = 0
		return res
	}

	// 1. RULE-KEX-001: Classical-Only Key Exchange (HNDL Exposure)
	evalKEXRule(ctx, assessmentID, res)

	// 2. RULE-CERT-002: Classical Public Key / Certificate Signature
	evalCertRule(ctx, assessmentID, res)

	// 3. RULE-SYM-003: Sub-256-Bit Symmetric Cipher Suite
	evalSymmetricRule(ctx, assessmentID, res)

	// 4. RULE-SSH-004: OpenSSH Post-Quantum KEX Priority
	if ctx.AssetType == "ssh_config" || ctx.SSHObservation != nil {
		evalSSHRule(ctx, assessmentID, res)
	}

	// 5. RULE-TLS-005: Legacy TLS Protocol or Non-Forward-Secret Suite
	if ctx.AssetType == "tls_endpoint" || ctx.TLSObservation != nil {
		evalTLSRule(ctx, assessmentID, res)
	}

	// Compute score and counts
	score := 100
	hasHybridKEX := false
	hasPurePQC := false
	hasHNDLExposure := false
	hasLegacyDeprecated := false

	for _, hit := range res.RuleHits {
		switch hit.Severity {
		case "critical":
			if hit.Status == "failed" {
				res.CriticalCount++
				score -= 35
				hasHNDLExposure = true
			} else if hit.Status == "warning" {
				res.CriticalCount++
				score -= 15
			} else {
				res.PassCount++
			}
		case "high":
			if hit.Status == "failed" {
				res.HighCount++
				score -= 20
			} else if hit.Status == "warning" {
				res.HighCount++
				score -= 10
			} else {
				res.PassCount++
			}
		case "medium":
			if hit.Status == "failed" {
				res.MediumCount++
				score -= 10
			} else if hit.Status == "warning" {
				res.MediumCount++
				score -= 5
			} else {
				res.PassCount++
			}
		case "low":
			if hit.Status == "failed" {
				res.LowCount++
				score -= 5
			} else {
				res.PassCount++
			}
		case "info":
			if hit.Status == "passed" {
				res.PassCount++
			}
		}
	}

	// Check findings classification for tier calculation
	hasKEX := false
	for _, f := range ctx.Findings {
		if f.ComponentRole == "tls_key_exchange" || f.ComponentRole == "ssh_kex" {
			hasKEX = true
		}
		if f.Classification == "hybrid" || f.QuantumVulnerability == "hybrid_transitional" {
			hasHybridKEX = true
		}
		if f.Classification == "pqc" || f.QuantumVulnerability == "quantum_resistant" {
			hasPurePQC = true
		}
		if f.QuantumVulnerability == "deprecated_classical" {
			hasLegacyDeprecated = true
		}
	}

	// Clamp score
	if score < 5 {
		score = 5
	}
	if score > 100 {
		score = 100
	}
	res.ReadinessScore = score

	// Determine readiness tier
	switch {
	case hasLegacyDeprecated:
		res.ReadinessTier = "not_ready_legacy"
	case hasPurePQC && !hasHNDLExposure:
		res.ReadinessTier = "pqc_ready"
	case hasHybridKEX:
		res.ReadinessTier = "transitional_hybrid_ready"
	case hasHNDLExposure:
		res.ReadinessTier = "high_hndl_exposure"
	default:
		if !hasKEX {
			// Standalone certificates without key exchange do not suffer from HNDL
			res.ReadinessTier = "transitional_hybrid_ready"
		} else if res.CriticalCount > 0 {
			res.ReadinessTier = "high_hndl_exposure"
		} else {
			res.ReadinessTier = "transitional_hybrid_ready"
		}
	}

	return res
}

func evalKEXRule(ctx *AssessmentContext, assessmentID string, res *AssessmentResult) {
	rule := GetRuleByID("RULE-KEX-001")
	if rule == nil {
		return
	}

	var kexFindings []*discovery.CryptoFinding
	for _, f := range ctx.Findings {
		if f.ComponentRole == "tls_key_exchange" || f.ComponentRole == "ssh_kex" {
			kexFindings = append(kexFindings, f)
		}
	}

	if len(kexFindings) == 0 {
		return
	}

	hasHybrid := false
	hasClassical := false
	var classicalNames []string
	var hybridNames []string

	for _, kf := range kexFindings {
		if kf.Classification == "hybrid" || kf.QuantumVulnerability == "hybrid_transitional" {
			hasHybrid = true
			hybridNames = append(hybridNames, kf.AlgorithmName)
		} else {
			hasClassical = true
			classicalNames = append(classicalNames, kf.AlgorithmName)
		}
	}

	if hasHybrid && !hasClassical {
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			Status:         "passed",
			Rationale:      fmt.Sprintf("Key exchange uses post-quantum hybrid algorithm(s) (%s). Protected against future quantum decryption.", strings.Join(hybridNames, ", ")),
			Recommendation: "Continue monitoring standard NIST FIPS 203 ML-KEM deployments as implementations stabilize.",
		})
	} else if hasHybrid && hasClassical {
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       "medium",
			Status:         "warning",
			Rationale:      fmt.Sprintf("Hybrid key exchange (%s) is supported, but classical-only algorithms (%s) remain enabled. Clients choosing classical KEX remain vulnerable to HNDL.", strings.Join(hybridNames, ", "), strings.Join(classicalNames, ", ")),
			Recommendation: "Deprecate classical-only key exchange algorithms once all connecting clients support hybrid key exchange.",
		})
	} else {
		// Purely classical KEX
		var findingID *string
		if len(kexFindings) > 0 {
			fid := kexFindings[0].ID
			findingID = &fid
		}
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			FindingID:      findingID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			Status:         "failed",
			Rationale:      fmt.Sprintf("Key exchange relies entirely on classical discrete logarithm/elliptic curves (%s). Traffic is vulnerable to Harvest Now, Decrypt Later.", strings.Join(classicalNames, ", ")),
			Recommendation: rule.Remediation,
		})
	}
}

func evalCertRule(ctx *AssessmentContext, assessmentID string, res *AssessmentResult) {
	rule := GetRuleByID("RULE-CERT-002")
	if rule == nil {
		return
	}

	var authFindings []*discovery.CryptoFinding
	for _, f := range ctx.Findings {
		if f.ComponentRole == "certificate_pubkey" || f.ComponentRole == "certificate_signature" || f.ComponentRole == "ssh_host_key" {
			authFindings = append(authFindings, f)
		}
	}

	if len(authFindings) == 0 {
		return
	}

	hasClassicalAuth := false
	hasPQCAuth := false
	var classicalAlgos []string
	var pqcAlgos []string

	for _, af := range authFindings {
		if af.Classification == "pqc" || af.QuantumVulnerability == "quantum_resistant" {
			hasPQCAuth = true
			pqcAlgos = append(pqcAlgos, af.AlgorithmName)
		} else {
			hasClassicalAuth = true
			classicalAlgos = append(classicalAlgos, fmt.Sprintf("%s (%s)", af.AlgorithmName, af.ComponentRole))
		}
	}

	if hasPQCAuth && !hasClassicalAuth {
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			Status:         "passed",
			Rationale:      fmt.Sprintf("Digital authentication relies on post-quantum signature schemes (%s).", strings.Join(pqcAlgos, ", ")),
			Recommendation: "Keep signature libraries and roots updated with final NIST FIPS 204 guidelines.",
		})
	} else {
		var fid *string
		if len(authFindings) > 0 {
			f := authFindings[0].ID
			fid = &f
		}
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			FindingID:      fid,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			Status:         "failed",
			Rationale:      fmt.Sprintf("Identified classical public key or signature algorithms (%s). Vulnerable to real-time quantum forgery once quantum computers arrive.", strings.Join(classicalAlgos, "; ")),
			Recommendation: rule.Remediation,
		})
	}
}

func evalSymmetricRule(ctx *AssessmentContext, assessmentID string, res *AssessmentResult) {
	rule := GetRuleByID("RULE-SYM-003")
	if rule == nil {
		return
	}

	var symFindings []*discovery.CryptoFinding
	for _, f := range ctx.Findings {
		if f.ComponentRole == "tls_symmetric_cipher" || f.ComponentRole == "ssh_cipher" {
			symFindings = append(symFindings, f)
		}
	}

	if len(symFindings) == 0 {
		return
	}

	hasWeak := false
	var weakNames []string
	var strongNames []string

	for _, sf := range symFindings {
		if sf.KeySizeBits > 0 && sf.KeySizeBits < 256 {
			hasWeak = true
			weakNames = append(weakNames, fmt.Sprintf("%s (%d bits)", sf.AlgorithmName, sf.KeySizeBits))
		} else if sf.QuantumVulnerability == "weakened_by_grover" {
			hasWeak = true
			weakNames = append(weakNames, sf.AlgorithmName)
		} else {
			strongNames = append(strongNames, sf.AlgorithmName)
		}
	}

	if hasWeak {
		var fid *string
		if len(symFindings) > 0 {
			f := symFindings[0].ID
			fid = &f
		}
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			FindingID:      fid,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			Status:         "failed",
			Rationale:      fmt.Sprintf("Symmetric cipher uses sub-256-bit keys (%s). Grover's algorithm reduces effective security to ~64 bits.", strings.Join(weakNames, ", ")),
			Recommendation: rule.Remediation,
		})
	} else {
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			Status:         "passed",
			Rationale:      fmt.Sprintf("Symmetric ciphers use 256-bit keys (%s), retaining ~128 bits of quantum security under Grover's algorithm.", strings.Join(strongNames, ", ")),
			Recommendation: "Maintain 256-bit AEAD ciphers as the operational standard.",
		})
	}
}

func evalSSHRule(ctx *AssessmentContext, assessmentID string, res *AssessmentResult) {
	rule := GetRuleByID("RULE-SSH-004")
	if rule == nil || ctx.SSHObservation == nil {
		return
	}

	kexList := ctx.SSHObservation.KexAlgorithms
	if len(kexList) == 0 {
		return
	}

	firstKEX := strings.ToLower(kexList[0])
	hasHybridInList := false
	for _, k := range kexList {
		lower := strings.ToLower(k)
		if strings.Contains(lower, "sntrup761") || strings.Contains(lower, "mlkem") {
			hasHybridInList = true
			break
		}
	}

	if strings.Contains(firstKEX, "sntrup761") || strings.Contains(firstKEX, "mlkem") {
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			Status:         "passed",
			Rationale:      fmt.Sprintf("OpenSSH prioritizes post-quantum hybrid key exchange as top choice: '%s'.", kexList[0]),
			Recommendation: "Continue enforcing hybrid key exchange across all client and bastion hosts.",
		})
	} else if hasHybridInList {
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			Status:         "warning",
			Rationale:      fmt.Sprintf("Hybrid key exchange is present in KexAlgorithms, but classical algorithm '%s' is prioritized first.", kexList[0]),
			Recommendation: "Move 'sntrup761x25519-sha512@openssh.com' to the first position in KexAlgorithms.",
		})
	} else {
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       rule.Severity,
			Status:         "failed",
			Rationale:      "OpenSSH configuration does not contain any post-quantum hybrid key exchange algorithms.",
			Recommendation: rule.Remediation,
		})
	}
}

func evalTLSRule(ctx *AssessmentContext, assessmentID string, res *AssessmentResult) {
	rule := GetRuleByID("RULE-TLS-005")
	if rule == nil || ctx.TLSObservation == nil {
		return
	}

	version := ctx.TLSObservation.TLSVersion
	cipher := strings.ToUpper(ctx.TLSObservation.CipherSuite)

	isLegacyCipher := strings.Contains(cipher, "CBC") || strings.Contains(cipher, "3DES") || strings.Contains(cipher, "RC4")

	if version == "TLS 1.0" || version == "TLS 1.1" || isLegacyCipher {
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       "critical",
			Status:         "failed",
			Rationale:      fmt.Sprintf("Legacy protocol (%s) or non-forward-secret cipher (%s) in use.", version, ctx.TLSObservation.CipherSuite),
			Recommendation: rule.Remediation,
		})
	} else if version == "TLS 1.2" {
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       "low",
			Status:         "warning",
			Rationale:      "Server negotiates TLS 1.2. While secure with PFS, TLS 1.3 is recommended to support hybrid post-quantum key exchange groups.",
			Recommendation: "Upgrade web server and client configurations to negotiate TLS 1.3.",
		})
	} else {
		// TLS 1.3
		res.RuleHits = append(res.RuleHits, &RuleHit{
			ID:             uuid.New().String(),
			AssessmentID:   assessmentID,
			RuleID:         rule.ID,
			RuleName:       rule.Title,
			Severity:       "low",
			Status:         "passed",
			Rationale:      fmt.Sprintf("Modern TLS 1.3 protocol negotiated with PFS cipher suite: %s.", ctx.TLSObservation.CipherSuite),
			Recommendation: "Ready for hybrid post-quantum key exchange groups (X25519MLKEM768).",
		})
	}
}
