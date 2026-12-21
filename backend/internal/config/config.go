package config

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Config holds all typed runtime configuration for Q-Migrate.
type Config struct {
	Env                         string `json:"env"`
	LogLevel                    string `json:"log_level"`
	BindHost                    string `json:"bind_host"`
	Port                        int    `json:"port"`
	CORSAllowedOrigin           string `json:"cors_allowed_origin"`
	DBPath                      string `json:"db_path"`
	DBJournalMode               string `json:"db_journal_mode"`
	TLSProbeTimeoutSeconds      int    `json:"tls_probe_timeout_seconds"`
	AllowLocalhostLabProbes     bool   `json:"allow_localhost_lab_probes"`
	AllowPrivateNetworkProbes   bool   `json:"allow_private_network_probes"`
	MaxCertUploadBytes          int64  `json:"max_cert_upload_bytes"`
	MaxSSHConfigBytes           int64  `json:"max_ssh_config_bytes"`
	MaxJSONBodyBytes            int64  `json:"max_json_body_bytes"`
	BenchmarkMaxIterations      int    `json:"benchmark_max_iterations"`
	BenchmarkMaxAlgorithms      int    `json:"benchmark_max_algorithms"`
	SimulationMaxPayloadBytes   int64  `json:"simulation_max_payload_bytes"`
	RateLimitPerMinute          int    `json:"rate_limit_per_minute"`
	TrustProxyHeaders           bool   `json:"trust_proxy_headers"`
}

// Load loads configuration from environment variables, falling back to safe local-first defaults.
// If .env exists in the current working directory or repo root, it will load unpopulated keys from it.
func Load() (*Config, error) {
	loadDotEnv(".env")
	loadDotEnv("../.env")

	cfg := &Config{
		Env:                       getEnv("QMIGRATE_ENV", "development"),
		LogLevel:                  getEnv("QMIGRATE_LOG_LEVEL", "info"),
		BindHost:                  getEnv("QMIGRATE_BIND_HOST", "127.0.0.1"),
		Port:                      getEnvInt("QMIGRATE_PORT", getEnvInt("PORT", 8080)),
		CORSAllowedOrigin:         getEnv("QMIGRATE_CORS_ALLOWED_ORIGIN", "http://127.0.0.1:5173"),
		DBPath:                    getEnv("QMIGRATE_DB_PATH", "./data/qmigrate.db"),
		DBJournalMode:             getEnv("QMIGRATE_DB_JOURNAL_MODE", "WAL"),
		TLSProbeTimeoutSeconds:    getEnvInt("QMIGRATE_TLS_PROBE_TIMEOUT_SECONDS", 8),
		AllowLocalhostLabProbes:   getEnvBool("QMIGRATE_ALLOW_LOCALHOST_LAB_PROBES", true),
		AllowPrivateNetworkProbes: getEnvBool("QMIGRATE_ALLOW_PRIVATE_NETWORK_PROBES", false),
		MaxCertUploadBytes:        getEnvInt64("QMIGRATE_MAX_CERT_UPLOAD_BYTES", 1048576),      // 1 MiB
		MaxSSHConfigBytes:         getEnvInt64("QMIGRATE_MAX_SSH_CONFIG_BYTES", 524288),       // 512 KiB
		MaxJSONBodyBytes:          getEnvInt64("QMIGRATE_MAX_JSON_BODY_BYTES", 1048576),       // 1 MiB
		BenchmarkMaxIterations:    getEnvInt("QMIGRATE_BENCHMARK_MAX_ITERATIONS", 5000),
		BenchmarkMaxAlgorithms:    getEnvInt("QMIGRATE_BENCHMARK_MAX_ALGORITHMS", 16),
		SimulationMaxPayloadBytes: getEnvInt64("QMIGRATE_SIMULATION_MAX_PAYLOAD_BYTES", 1048576), // 1 MiB
		RateLimitPerMinute:        getEnvInt("QMIGRATE_RATE_LIMIT_PER_MIN", 30),
		TrustProxyHeaders:         getEnvBool("QMIGRATE_TRUST_PROXY_HEADERS", false),
	}

	return cfg, nil
}

// Address returns the host:port string for binding the HTTP server.
func (c *Config) Address() string {
	return net.JoinHostPort(c.BindHost, strconv.Itoa(c.Port))
}

func getEnv(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

func getEnvInt(key string, defaultVal int) int {
	if val := os.Getenv(key); val != "" {
		if intVal, err := strconv.Atoi(val); err == nil {
			return intVal
		}
	}
	return defaultVal
}

func getEnvInt64(key string, defaultVal int64) int64 {
	if val := os.Getenv(key); val != "" {
		if intVal, err := strconv.ParseInt(val, 10, 64); err == nil {
			return intVal
		}
	}
	return defaultVal
}

func getEnvBool(key string, defaultVal bool) bool {
	if val := os.Getenv(key); val != "" {
		lower := strings.ToLower(val)
		return lower == "true" || lower == "1" || lower == "yes"
	}
	return defaultVal
}

// loadDotEnv parses key=val pairs from a local file if it exists, without overriding already set env vars.
func loadDotEnv(filepath string) {
	file, err := os.Open(filepath)
	if err != nil {
		return
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) == 2 {
			k := strings.TrimSpace(parts[0])
			v := strings.TrimSpace(parts[1])
			v = strings.Trim(v, `"'`)
			if os.Getenv(k) == "" {
				_ = os.Setenv(k, v)
			}
		}
	}
}

// Validate checks sanity of config settings.
func (c *Config) Validate() error {
	if c.Port <= 0 || c.Port > 65535 {
		return fmt.Errorf("invalid port %d: must be 1..65535", c.Port)
	}
	if c.TLSProbeTimeoutSeconds <= 0 {
		return fmt.Errorf("invalid tls probe timeout: must be > 0")
	}
	if c.BenchmarkMaxIterations <= 0 {
		return fmt.Errorf("invalid benchmark max iterations: must be > 0")
	}
	return nil
}
