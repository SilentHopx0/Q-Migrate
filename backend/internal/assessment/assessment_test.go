package assessment_test

import (
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/assessment"
	"github.com/SilentHopx0/q-migrate/backend/internal/discovery"
)

func TestRuleCatalog(t *testing.T) {
	if len(assessment.RuleCatalog) < 5 {
		t.Fatalf("expected at least 5 rules in catalog, got %d", len(assessment.RuleCatalog))
	}

	rule := assessment.GetRuleByID("RULE-KEX-001")
	if rule == nil {
		t.Fatal("expected RULE-KEX-001 to exist in catalog")
	}
	if rule.Severity != "critical" {
		t.Errorf("expected RULE-KEX-001 severity=critical, got %s", rule.Severity)
	}

	nonExistent := assessment.GetRuleByID("RULE-FAKE-999")
	if nonExistent != nil {
		t.Errorf("expected nil for non-existent rule, got %v", nonExistent)
	}
}

func TestEvaluateClassicalTLSAsset(t *testing.T) {
	ctx := &assessment.AssessmentContext{
		AssetID:   "asset-tls-1",
		AssetName: "Production Web Gateway",
		AssetType: "tls_endpoint",
		Target:    "gateway.local:443",
		TLSObservation: &discovery.TLSObservation{
			TLSVersion:           "TLS 1.3",
			CipherSuite:          "TLS_AES_128_GCM_SHA256",
			KeyExchangeAlgorithm: "ECDHE",
			KeyExchangeGroup:     "X25519",
		},
		Findings: []*discovery.CryptoFinding{
			{
				ID:                   "f-kex",
				ComponentRole:        "tls_key_exchange",
				AlgorithmName:        "ECDHE (X25519)",
				Classification:       "classical",
				QuantumVulnerability: "broken_by_shor",
				HNDLRelevant:         true,
			},
			{
				ID:                   "f-sym",
				ComponentRole:        "tls_symmetric_cipher",
				AlgorithmName:        "TLS_AES_128_GCM_SHA256",
				KeySizeBits:          128,
				Classification:       "classical",
				QuantumVulnerability: "weakened_by_grover",
			},
			{
				ID:                   "f-pubkey",
				ComponentRole:        "certificate_pubkey",
				AlgorithmName:        "RSA",
				KeySizeBits:          2048,
				Classification:       "classical",
				QuantumVulnerability: "broken_by_shor",
			},
		},
	}

	res := assessment.Evaluate(ctx)

	if res.ReadinessTier != "high_hndl_exposure" {
		t.Errorf("expected readiness_tier=high_hndl_exposure, got %s", res.ReadinessTier)
	}
	if res.CriticalCount == 0 {
		t.Error("expected at least 1 critical hit (KEX)")
	}
	if res.ReadinessScore >= 80 {
		t.Errorf("expected score < 80 for classical asset, got %d", res.ReadinessScore)
	}
	if len(res.RuleHits) < 3 {
		t.Errorf("expected at least 3 rule hits, got %d", len(res.RuleHits))
	}
}

func TestEvaluateHybridSSHAsset(t *testing.T) {
	ctx := &assessment.AssessmentContext{
		AssetID:   "asset-ssh-1",
		AssetName: "Bastion SSH Server",
		AssetType: "ssh_config",
		Target:    "sshd_config",
		SSHObservation: &discovery.SSHObservation{
			ConfigType:        "sshd_config",
			KexAlgorithms:     []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
			HostKeyAlgorithms: []string{"ssh-ed25519"},
			Ciphers:           []string{"aes256-gcm@openssh.com"},
		},
		Findings: []*discovery.CryptoFinding{
			{
				ID:                   "f-kex-hybrid",
				ComponentRole:        "ssh_kex",
				AlgorithmName:        "sntrup761x25519-sha512@openssh.com",
				Classification:       "hybrid",
				QuantumVulnerability: "hybrid_transitional",
				HNDLRelevant:         false,
			},
			{
				ID:                   "f-kex-classical",
				ComponentRole:        "ssh_kex",
				AlgorithmName:        "curve25519-sha256",
				Classification:       "classical",
				QuantumVulnerability: "broken_by_shor",
				HNDLRelevant:         true,
			},
			{
				ID:                   "f-cipher",
				ComponentRole:        "ssh_cipher",
				AlgorithmName:        "aes256-gcm@openssh.com",
				KeySizeBits:          256,
				Classification:       "classical",
				QuantumVulnerability: "quantum_adequate_symmetric",
			},
			{
				ID:                   "f-hostkey",
				ComponentRole:        "ssh_host_key",
				AlgorithmName:        "ssh-ed25519",
				KeySizeBits:          256,
				Classification:       "classical",
				QuantumVulnerability: "broken_by_shor",
			},
		},
	}

	res := assessment.Evaluate(ctx)

	if res.ReadinessTier != "transitional_hybrid_ready" {
		t.Errorf("expected readiness_tier=transitional_hybrid_ready, got %s", res.ReadinessTier)
	}

	// Verify SSH priority rule passed
	foundSSHPriorityPass := false
	for _, hit := range res.RuleHits {
		if hit.RuleID == "RULE-SSH-004" && hit.Status == "passed" {
			foundSSHPriorityPass = true
			break
		}
	}
	if !foundSSHPriorityPass {
		t.Error("expected RULE-SSH-004 to pass when sntrup761 is first in list")
	}
}
