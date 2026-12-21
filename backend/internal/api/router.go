package api

import (
	"net/http"

	"github.com/SilentHopx0/q-migrate/backend/internal/audit"
	"github.com/SilentHopx0/q-migrate/backend/internal/config"
	"github.com/SilentHopx0/q-migrate/backend/internal/database"
)

// ServerDependencies groups service components required to mount API routes.
type ServerDependencies struct {
	Config *config.Config
	DB     *database.DB
	Audit  *audit.Logger
}

// NewRouter sets up API routing and middleware stack.
func NewRouter(deps ServerDependencies) http.Handler {
	mux := http.NewServeMux()

	// Rate limiter for expensive/external-facing endpoints (TLS probes & CPU benchmarks)
	rateLimit := 30
	trustProxy := false
	if deps.Config != nil {
		rateLimit = deps.Config.RateLimitPerMinute
		trustProxy = deps.Config.TrustProxyHeaders
	}
	tlsLimiter := RateLimitMiddleware(rateLimit, trustProxy)
	benchLimiter := RateLimitMiddleware(rateLimit, trustProxy)

	// 1. System & Health Endpoints
	mux.HandleFunc("GET /api/v1/health", HandleHealth(deps.DB))
	mux.HandleFunc("GET /api/v1/capabilities", HandleCapabilities())

	// 2. Cryptographic Discovery Endpoints
	mux.Handle("POST /api/v1/discovery/tls", tlsLimiter(HandleDiscoveryTLS(deps.Config, deps.DB, deps.Audit)))
	mux.HandleFunc("POST /api/v1/discovery/certificate", HandleDiscoveryCertificate(deps.Config, deps.DB, deps.Audit))
	mux.HandleFunc("POST /api/v1/discovery/ssh-config", HandleDiscoverySSH(deps.Config, deps.DB, deps.Audit))

	// 3. Cryptographic Asset Inventory & Analysis Endpoints
	mux.HandleFunc("GET /api/v1/assets", HandleAssets(deps.DB))
	mux.HandleFunc("GET /api/v1/assets/", HandleAssetByID(deps.DB, deps.Audit))
	mux.HandleFunc("DELETE /api/v1/assets/", HandleAssetByID(deps.DB, deps.Audit))
	mux.HandleFunc("POST /api/v1/assets/{id}/analyze", HandleAssetAnalyze(deps.DB, deps.Audit))
	mux.HandleFunc("GET /api/v1/findings", HandleFindings(deps.DB))
	mux.HandleFunc("GET /api/v1/inventory/summary", HandleInventorySummary(deps.DB))

	// 4. Quantum Readiness Assessment Endpoints
	mux.HandleFunc("GET /api/v1/assessments/rules", HandleAssessmentRules())
	mux.HandleFunc("POST /api/v1/assessments/run", HandleAssessmentRun(deps.DB, deps.Audit))
	mux.HandleFunc("GET /api/v1/assessments", HandleAssessmentsList(deps.DB))
	mux.HandleFunc("GET /api/v1/assessments/", HandleAssessmentByID(deps.DB))

	// 5. Cryptographic Migration Simulation Endpoints
	mux.HandleFunc("POST /api/v1/simulations/kem", HandleSimulationKEM(deps.Config, deps.DB, deps.Audit))
	mux.HandleFunc("POST /api/v1/simulations/signature", HandleSimulationSignature(deps.Config, deps.DB, deps.Audit))
	mux.HandleFunc("GET /api/v1/simulations", HandleSimulationsList(deps.DB))

	// 6. Performance Benchmarking Endpoints
	mux.Handle("POST /api/v1/benchmarks/run", benchLimiter(HandleBenchmarkRun(deps.Config, deps.DB, deps.Audit)))
	mux.HandleFunc("GET /api/v1/benchmarks", HandleBenchmarksList(deps.DB))
	mux.HandleFunc("GET /api/v1/benchmarks/{id}", HandleBenchmarkByID(deps.DB, deps.Audit))
	mux.HandleFunc("DELETE /api/v1/benchmarks/{id}", HandleBenchmarkByID(deps.DB, deps.Audit))

	// 7. Reporting & Audit History Endpoints
	mux.HandleFunc("POST /api/v1/reports/generate", HandleReportsGenerate(deps.DB, deps.Audit))
	mux.HandleFunc("GET /api/v1/reports", HandleReportsList(deps.DB))
	mux.HandleFunc("GET /api/v1/reports/{id}", HandleReportByID(deps.DB, deps.Audit))
	mux.HandleFunc("DELETE /api/v1/reports/{id}", HandleReportByID(deps.DB, deps.Audit))
	mux.HandleFunc("GET /api/v1/reports/{id}/export", HandleReportExport(deps.DB, deps.Audit))
	mux.HandleFunc("GET /api/v1/audit-logs", HandleAuditLogs(deps.Audit))

	// Fallback 404 handler for unknown routes
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		RespondError(w, http.StatusNotFound, "NOT_FOUND", "Endpoint not found", map[string]string{
			"path": r.URL.Path,
		})
	})

	// Wrap in middleware chain: Recovery -> SecurityHeaders -> Logging -> CORS -> Mux
	handler := Chain(
		mux,
		RecoveryMiddleware,
		SecurityHeadersMiddleware,
		LoggingMiddleware,
		CORSMiddleware(deps.Config.CORSAllowedOrigin),
	)

	return handler
}
