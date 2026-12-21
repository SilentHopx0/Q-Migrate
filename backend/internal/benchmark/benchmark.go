package benchmark

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"runtime"
	"slices"
	"time"

	qcrypto "github.com/SilentHopx0/q-migrate/backend/internal/crypto"
	"github.com/SilentHopx0/q-migrate/backend/internal/crypto/registry"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
	"github.com/google/uuid"
)

// RunRequest represents a multi-iteration benchmark job request.
type RunRequest struct {
	Name         string   `json:"name"`
	Category     string   `json:"category"` // kem, signature, mixed
	Algorithms   []string `json:"algorithms"`
	Iterations   int      `json:"iterations"`
	PayloadBytes int      `json:"payload_bytes"`
}

// ResultRecord captures latency statistics (microseconds) and protocol byte footprints for one algorithm.
type ResultRecord struct {
	ID                  string  `json:"id"`
	SuiteID             string  `json:"suite_id"`
	AlgorithmName       string  `json:"algorithm_name"`
	Classification      string  `json:"classification"`
	OperationType       string  `json:"operation_type"` // kem, signature
	KeygenMinUs         float64 `json:"keygen_min_us"`
	KeygenAvgUs         float64 `json:"keygen_avg_us"`
	KeygenMedianUs      float64 `json:"keygen_median_us,omitempty"`
	KeygenP95Us         float64 `json:"keygen_p95_us"`
	Op1Name             string  `json:"op1_name"`
	Op1AvgUs            float64 `json:"op1_avg_us"`
	Op1MedianUs         float64 `json:"op1_median_us,omitempty"`
	Op1P95Us            float64 `json:"op1_p95_us"`
	Op2Name             string  `json:"op2_name"`
	Op2AvgUs            float64 `json:"op2_avg_us"`
	Op2MedianUs         float64 `json:"op2_median_us,omitempty"`
	Op2P95Us            float64 `json:"op2_p95_us"`
	PublicKeyBytes      int     `json:"public_key_bytes"`
	PrivateKeySpecBytes int     `json:"private_key_spec_bytes"`
	CiphertextBytes     int     `json:"ciphertext_bytes"`
	SignatureBytes      int     `json:"signature_bytes"`
	SharedSecretBytes   int     `json:"shared_secret_bytes,omitempty"`
}

// Suite represents a persisted benchmark run suite with its algorithm comparisons.
type Suite struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	Category     string         `json:"category"`
	Iterations   int            `json:"iterations"`
	PayloadBytes int            `json:"payload_bytes"`
	HostInfo     string         `json:"host_info"`
	ResultsCount int            `json:"results_count,omitempty"`
	Results      []ResultRecord `json:"results,omitempty"`
	CreatedAt    string         `json:"created_at"`
}

// DefaultMaxAlgorithms bounds how many algorithms may run inside a single benchmark suite.
const DefaultMaxAlgorithms = 16

var defaultKEMAlgorithms = []string{"ECDH-X25519", "ECDH-P256", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768"}
var defaultSigAlgorithms = []string{"RSA-2048-PSS", "ECDSA-P256", "Ed25519", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "Ed25519+ML-DSA-65"}

// RunSuite executes multi-iteration KEM/Signature benchmarks and persists metrics cleanly to SQLite.
func RunSuite(ctx context.Context, db *database.DB, req RunRequest, maxIterations int) (*Suite, error) {
	category := req.Category
	if category == "" {
		category = "kem"
	}
	if category != "kem" && category != "signature" && category != "mixed" {
		return nil, fmt.Errorf("invalid benchmark category '%s': must be kem, signature, or mixed", category)
	}

	iterations := req.Iterations
	if iterations <= 0 {
		iterations = 50
	}
	if maxIterations <= 0 {
		maxIterations = 5000
	}
	if iterations > maxIterations {
		return nil, fmt.Errorf("iterations (%d) exceeds safety limit (%d)", iterations, maxIterations)
	}

	payloadBytes := req.PayloadBytes
	if payloadBytes <= 0 {
		payloadBytes = 256
	}
	if payloadBytes > 65536 {
		payloadBytes = 65536
	}
	message := make([]byte, payloadBytes)
	for i := range message {
		message[i] = byte(i % 251)
	}

	algos := req.Algorithms
	if len(algos) == 0 {
		switch category {
		case "kem":
			algos = defaultKEMAlgorithms
		case "signature":
			algos = defaultSigAlgorithms
		case "mixed":
			algos = append(append([]string{}, defaultKEMAlgorithms...), defaultSigAlgorithms...)
		}
	}

	if len(algos) > DefaultMaxAlgorithms {
		return nil, fmt.Errorf("too many algorithms (%d): maximum is %d per suite", len(algos), DefaultMaxAlgorithms)
	}

	suiteID := uuid.New().String()
	now := time.Now().UTC().Format(time.RFC3339)
	name := req.Name
	if name == "" {
		name = fmt.Sprintf("Q-Migrate %s Benchmark (%d iters)", category, iterations)
	}
	hostInfo := fmt.Sprintf("%s/%s (%d CPUs, %s)", runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), runtime.Version())

	results := make([]ResultRecord, 0, len(algos))
	for _, algoName := range algos {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		// Try resolving as KEM first (or Signature based on category)
		if rec, ok, err := tryBenchmarkAlgorithm(ctx, suiteID, algoName, category, iterations, message); err != nil {
			return nil, err
		} else if ok {
			results = append(results, rec)
		} else {
			return nil, fmt.Errorf("algorithm '%s' is not supported for category '%s'", algoName, category)
		}
	}

	suite := &Suite{
		ID:           suiteID,
		Name:         name,
		Category:     category,
		Iterations:   iterations,
		PayloadBytes: payloadBytes,
		HostInfo:     hostInfo,
		ResultsCount: len(results),
		Results:      results,
		CreatedAt:    now,
	}

	if db != nil {
		err := db.WithTx(ctx, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `
				INSERT INTO benchmark_suites (id, name, category, iterations, payload_bytes, host_info, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)
			`, suite.ID, suite.Name, suite.Category, suite.Iterations, suite.PayloadBytes, suite.HostInfo, suite.CreatedAt)
			if err != nil {
				return err
			}

			for _, r := range results {
				_, err = tx.ExecContext(ctx, `
					INSERT INTO benchmark_results (
						id, suite_id, algorithm_name, classification, operation_type,
						keygen_min_us, keygen_avg_us, keygen_p95_us,
						op1_name, op1_avg_us, op1_p95_us,
						op2_name, op2_avg_us, op2_p95_us,
						public_key_bytes, private_key_spec_bytes, ciphertext_bytes, signature_bytes
					) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				`, r.ID, r.SuiteID, r.AlgorithmName, r.Classification, r.OperationType,
					r.KeygenMinUs, r.KeygenAvgUs, r.KeygenP95Us,
					r.Op1Name, r.Op1AvgUs, r.Op1P95Us,
					r.Op2Name, r.Op2AvgUs, r.Op2P95Us,
					r.PublicKeyBytes, r.PrivateKeySpecBytes, r.CiphertextBytes, r.SignatureBytes)
				if err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("failed to persist benchmark results: %w", err)
		}
	}

	return suite, nil
}

func tryBenchmarkAlgorithm(ctx context.Context, suiteID, algoName, category string, iterations int, msg []byte) (ResultRecord, bool, error) {
	if category == "kem" || category == "mixed" {
		if kemAdapter, err := registry.ResolveKEM(algoName); err == nil {
			rec, err := benchmarkKEM(ctx, suiteID, kemAdapter, iterations)
			return rec, true, err
		} else if category == "kem" {
			return ResultRecord{}, false, err
		}
	}

	if category == "signature" || category == "mixed" {
		if sigAdapter, err := registry.ResolveSignature(algoName); err == nil {
			rec, err := benchmarkSignature(ctx, suiteID, sigAdapter, iterations, msg)
			return rec, true, err
		} else if category == "signature" {
			return ResultRecord{}, false, err
		}
	}

	return ResultRecord{}, false, nil
}

func benchmarkKEM(ctx context.Context, suiteID string, adapter qcrypto.KEMAdapter, iterations int) (ResultRecord, error) {
	// Warmup
	for range 2 {
		pub, priv, err := adapter.GenerateKeyPair()
		if err != nil {
			return ResultRecord{}, err
		}
		ct, _, err := adapter.Encapsulate(pub)
		if err != nil {
			return ResultRecord{}, err
		}
		if _, err := adapter.Decapsulate(priv, ct); err != nil {
			return ResultRecord{}, err
		}
	}

	keygenUs := make([]float64, 0, iterations)
	encUs := make([]float64, 0, iterations)
	decUs := make([]float64, 0, iterations)

	for i := 0; i < iterations; i++ {
		if ctx.Err() != nil {
			return ResultRecord{}, ctx.Err()
		}

		t0 := time.Now()
		pub, priv, err := adapter.GenerateKeyPair()
		if err != nil {
			return ResultRecord{}, err
		}
		keygenUs = append(keygenUs, float64(time.Since(t0).Nanoseconds())/1000.0)

		t1 := time.Now()
		ct, _, err := adapter.Encapsulate(pub)
		if err != nil {
			return ResultRecord{}, err
		}
		encUs = append(encUs, float64(time.Since(t1).Nanoseconds())/1000.0)

		t2 := time.Now()
		_, err = adapter.Decapsulate(priv, ct)
		if err != nil {
			return ResultRecord{}, err
		}
		decUs = append(decUs, float64(time.Since(t2).Nanoseconds())/1000.0)
	}

	kgMin, kgAvg, kgMed, kgP95 := calcStats(keygenUs)
	_, op1Avg, op1Med, op1P95 := calcStats(encUs)
	_, op2Avg, op2Med, op2P95 := calcStats(decUs)
	sizes := adapter.Sizes()

	return ResultRecord{
		ID:                  uuid.New().String(),
		SuiteID:             suiteID,
		AlgorithmName:       adapter.Name(),
		Classification:      adapter.Classification(),
		OperationType:       "kem",
		KeygenMinUs:         kgMin,
		KeygenAvgUs:         kgAvg,
		KeygenMedianUs:      kgMed,
		KeygenP95Us:         kgP95,
		Op1Name:             "encapsulate",
		Op1AvgUs:            op1Avg,
		Op1MedianUs:         op1Med,
		Op1P95Us:            op1P95,
		Op2Name:             "decapsulate",
		Op2AvgUs:            op2Avg,
		Op2MedianUs:         op2Med,
		Op2P95Us:            op2P95,
		PublicKeyBytes:      sizes.PublicKeyBytes,
		PrivateKeySpecBytes: sizes.PrivateKeySpecBytes,
		CiphertextBytes:     sizes.CiphertextBytes,
		SharedSecretBytes:   sizes.SharedSecretBytes,
	}, nil
}

func benchmarkSignature(ctx context.Context, suiteID string, adapter qcrypto.SignatureAdapter, iterations int, msg []byte) (ResultRecord, error) {
	// Warmup
	for range 2 {
		pub, priv, err := adapter.GenerateKeyPair()
		if err != nil {
			return ResultRecord{}, err
		}
		sig, err := adapter.Sign(priv, msg)
		if err != nil {
			return ResultRecord{}, err
		}
		if !adapter.Verify(pub, msg, sig) {
			return ResultRecord{}, fmt.Errorf("warmup verification failed for %s", adapter.Name())
		}
	}

	keygenUs := make([]float64, 0, iterations)
	signUs := make([]float64, 0, iterations)
	verifyUs := make([]float64, 0, iterations)
	measuredSigBytes := adapter.Sizes().SignatureBytes

	for i := 0; i < iterations; i++ {
		if ctx.Err() != nil {
			return ResultRecord{}, ctx.Err()
		}

		t0 := time.Now()
		pub, priv, err := adapter.GenerateKeyPair()
		if err != nil {
			return ResultRecord{}, err
		}
		keygenUs = append(keygenUs, float64(time.Since(t0).Nanoseconds())/1000.0)

		t1 := time.Now()
		sig, err := adapter.Sign(priv, msg)
		if err != nil {
			return ResultRecord{}, err
		}
		signUs = append(signUs, float64(time.Since(t1).Nanoseconds())/1000.0)
		measuredSigBytes = len(sig)

		t2 := time.Now()
		if !adapter.Verify(pub, msg, sig) {
			return ResultRecord{}, fmt.Errorf("signature verify failed during benchmark for %s", adapter.Name())
		}
		verifyUs = append(verifyUs, float64(time.Since(t2).Nanoseconds())/1000.0)
	}

	kgMin, kgAvg, kgMed, kgP95 := calcStats(keygenUs)
	_, op1Avg, op1Med, op1P95 := calcStats(signUs)
	_, op2Avg, op2Med, op2P95 := calcStats(verifyUs)
	sizes := adapter.Sizes()

	return ResultRecord{
		ID:                  uuid.New().String(),
		SuiteID:             suiteID,
		AlgorithmName:       adapter.Name(),
		Classification:      adapter.Classification(),
		OperationType:       "signature",
		KeygenMinUs:         kgMin,
		KeygenAvgUs:         kgAvg,
		KeygenMedianUs:      kgMed,
		KeygenP95Us:         kgP95,
		Op1Name:             "sign",
		Op1AvgUs:            op1Avg,
		Op1MedianUs:         op1Med,
		Op1P95Us:            op1P95,
		Op2Name:             "verify",
		Op2AvgUs:            op2Avg,
		Op2MedianUs:         op2Med,
		Op2P95Us:            op2P95,
		PublicKeyBytes:      sizes.PublicKeyBytes,
		PrivateKeySpecBytes: sizes.PrivateKeySpecBytes,
		SignatureBytes:      measuredSigBytes,
	}, nil
}

func calcStats(samples []float64) (minVal, avgVal, medianVal, p95Val float64) {
	if len(samples) == 0 {
		return 0, 0, 0, 0
	}
	sorted := make([]float64, len(samples))
	copy(sorted, samples)
	slices.Sort(sorted)

	sum := 0.0
	for _, s := range sorted {
		sum += s
	}

	minVal = round2(sorted[0])
	avgVal = round2(sum / float64(len(sorted)))

	mid := len(sorted) / 2
	if len(sorted)%2 == 0 {
		medianVal = round2((sorted[mid-1] + sorted[mid]) / 2.0)
	} else {
		medianVal = round2(sorted[mid])
	}

	p95Idx := int(math.Ceil(0.95*float64(len(sorted)))) - 1
	if p95Idx < 0 {
		p95Idx = 0
	}
	if p95Idx >= len(sorted) {
		p95Idx = len(sorted) - 1
	}
	p95Val = round2(sorted[p95Idx])
	return minVal, avgVal, medianVal, p95Val
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

// ListSuites retrieves recent benchmark suite summaries.
func ListSuites(ctx context.Context, db *database.DB) ([]Suite, error) {
	rows, err := db.SQL.QueryContext(ctx, `
		SELECT s.id, s.name, s.category, s.iterations, s.payload_bytes, s.host_info, s.created_at,
		       (SELECT COUNT(*) FROM benchmark_results r WHERE r.suite_id = s.id) as res_count
		FROM benchmark_suites s
		ORDER BY s.created_at DESC
		LIMIT 30
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	suites := make([]Suite, 0)
	for rows.Next() {
		var s Suite
		if err := rows.Scan(&s.ID, &s.Name, &s.Category, &s.Iterations, &s.PayloadBytes, &s.HostInfo, &s.CreatedAt, &s.ResultsCount); err != nil {
			return nil, err
		}
		suites = append(suites, s)
	}
	return suites, nil
}

// GetSuite retrieves a single benchmark suite along with all algorithm comparison rows.
func GetSuite(ctx context.Context, db *database.DB, id string) (*Suite, error) {
	var s Suite
	err := db.SQL.QueryRowContext(ctx, `
		SELECT id, name, category, iterations, payload_bytes, host_info, created_at
		FROM benchmark_suites WHERE id = ?
	`, id).Scan(&s.ID, &s.Name, &s.Category, &s.Iterations, &s.PayloadBytes, &s.HostInfo, &s.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, sql.ErrNoRows
	} else if err != nil {
		return nil, err
	}

	rows, err := db.SQL.QueryContext(ctx, `
		SELECT id, suite_id, algorithm_name, classification, operation_type,
		       keygen_min_us, keygen_avg_us, keygen_p95_us,
		       op1_name, op1_avg_us, op1_p95_us,
		       op2_name, op2_avg_us, op2_p95_us,
		       public_key_bytes, private_key_spec_bytes, ciphertext_bytes, signature_bytes
		FROM benchmark_results WHERE suite_id = ?
	`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	s.Results = make([]ResultRecord, 0)
	for rows.Next() {
		var r ResultRecord
		if err := rows.Scan(
			&r.ID, &r.SuiteID, &r.AlgorithmName, &r.Classification, &r.OperationType,
			&r.KeygenMinUs, &r.KeygenAvgUs, &r.KeygenP95Us,
			&r.Op1Name, &r.Op1AvgUs, &r.Op1P95Us,
			&r.Op2Name, &r.Op2AvgUs, &r.Op2P95Us,
			&r.PublicKeyBytes, &r.PrivateKeySpecBytes, &r.CiphertextBytes, &r.SignatureBytes,
		); err != nil {
			return nil, err
		}
		s.Results = append(s.Results, r)
	}
	s.ResultsCount = len(s.Results)
	return &s, nil
}
