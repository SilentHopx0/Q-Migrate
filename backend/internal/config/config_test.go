package config_test

import (
	"os"
	"testing"

	"github.com/SilentHopx0/q-migrate/backend/internal/config"
)

func TestConfigDefaults(t *testing.T) {
	// Clear any overrides for test isolation
	_ = os.Unsetenv("QMIGRATE_PORT")
	_ = os.Unsetenv("QMIGRATE_BIND_HOST")
	_ = os.Unsetenv("QMIGRATE_ENV")

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("unexpected error loading config: %v", err)
	}

	if cfg.BindHost != "127.0.0.1" {
		t.Errorf("expected default BindHost=127.0.0.1, got %s", cfg.BindHost)
	}
	if cfg.Port != 8080 {
		t.Errorf("expected default Port=8080, got %d", cfg.Port)
	}
	if cfg.Address() != "127.0.0.1:8080" {
		t.Errorf("expected Address=127.0.0.1:8080, got %s", cfg.Address())
	}
	if err := cfg.Validate(); err != nil {
		t.Errorf("expected valid default config, got %v", err)
	}
}

func TestConfigOverrides(t *testing.T) {
	_ = os.Setenv("QMIGRATE_PORT", "9090")
	_ = os.Setenv("QMIGRATE_BIND_HOST", "0.0.0.0")
	defer func() {
		_ = os.Unsetenv("QMIGRATE_PORT")
		_ = os.Unsetenv("QMIGRATE_BIND_HOST")
	}()

	cfg, err := config.Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Port != 9090 {
		t.Errorf("expected Port=9090, got %d", cfg.Port)
	}
	if cfg.BindHost != "0.0.0.0" {
		t.Errorf("expected BindHost=0.0.0.0, got %s", cfg.BindHost)
	}
}

func TestConfigValidation(t *testing.T) {
	cfg := &config.Config{
		Port:                   -1,
		TLSProbeTimeoutSeconds: 5,
		BenchmarkMaxIterations: 100,
	}
	if err := cfg.Validate(); err == nil {
		t.Error("expected error for invalid port, got nil")
	}
}
