-- 001_initial_schema.sql
-- Q-Migrate initial SQLite database schema

CREATE TABLE IF NOT EXISTS assets (
    id                   TEXT PRIMARY KEY,
    name                 TEXT NOT NULL,
    asset_type           TEXT NOT NULL CHECK (asset_type IN ('tls_endpoint', 'x509_certificate', 'ssh_config', 'lab_asset')),
    target               TEXT NOT NULL,
    authorized_confirmed INTEGER NOT NULL DEFAULT 0 CHECK (authorized_confirmed IN (0, 1)),
    authorization_note   TEXT NOT NULL DEFAULT '',
    created_at           TEXT NOT NULL,
    updated_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tls_observations (
    id                     TEXT PRIMARY KEY,
    asset_id               TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    host                   TEXT NOT NULL,
    port                   INTEGER NOT NULL,
    sni                    TEXT NOT NULL DEFAULT '',
    tls_version            TEXT NOT NULL,
    cipher_suite           TEXT NOT NULL,
    key_exchange_algorithm TEXT NOT NULL,
    key_exchange_group     TEXT NOT NULL DEFAULT '',
    alpn_protocol          TEXT NOT NULL DEFAULT '',
    chain_verified         INTEGER NOT NULL DEFAULT 0 CHECK (chain_verified IN (0, 1)),
    verification_error     TEXT NOT NULL DEFAULT '',
    observed_at            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS certificates (
    id                   TEXT PRIMARY KEY,
    asset_id             TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    tls_observation_id   TEXT REFERENCES tls_observations(id) ON DELETE SET NULL,
    chain_position       INTEGER NOT NULL DEFAULT 0,
    subject              TEXT NOT NULL,
    issuer               TEXT NOT NULL,
    serial_number        TEXT NOT NULL,
    sha256_fingerprint   TEXT NOT NULL,
    public_key_algorithm TEXT NOT NULL,
    public_key_bits      INTEGER NOT NULL DEFAULT 0,
    public_key_curve     TEXT NOT NULL DEFAULT '',
    signature_algorithm  TEXT NOT NULL,
    not_before           TEXT NOT NULL,
    not_after            TEXT NOT NULL,
    is_ca                INTEGER NOT NULL DEFAULT 0 CHECK (is_ca IN (0, 1)),
    is_self_signed       INTEGER NOT NULL DEFAULT 0 CHECK (is_self_signed IN (0, 1)),
    created_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS ssh_observations (
    id                       TEXT PRIMARY KEY,
    asset_id                 TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    config_type              TEXT NOT NULL CHECK (config_type IN ('sshd_config', 'ssh_config')),
    kex_algorithms_json      TEXT NOT NULL DEFAULT '[]',
    host_key_algorithms_json TEXT NOT NULL DEFAULT '[]',
    ciphers_json             TEXT NOT NULL DEFAULT '[]',
    macs_json                TEXT NOT NULL DEFAULT '[]',
    observed_at              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS crypto_findings (
    id                    TEXT PRIMARY KEY,
    asset_id              TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    source_table          TEXT NOT NULL,
    source_record_id      TEXT NOT NULL,
    component_role        TEXT NOT NULL CHECK (component_role IN (
                              'tls_key_exchange', 'tls_symmetric_cipher',
                              'certificate_pubkey', 'certificate_signature',
                              'ssh_kex', 'ssh_host_key', 'ssh_cipher', 'ssh_mac'
                          )),
    algorithm_name        TEXT NOT NULL,
    algorithm_family      TEXT NOT NULL,
    key_size_bits         INTEGER NOT NULL DEFAULT 0,
    classification        TEXT NOT NULL CHECK (classification IN ('classical', 'pqc', 'hybrid', 'unknown')),
    quantum_vulnerability TEXT NOT NULL CHECK (quantum_vulnerability IN (
                              'broken_by_shor', 'weakened_by_grover',
                              'quantum_adequate_symmetric', 'hybrid_transitional',
                              'quantum_resistant', 'deprecated_classical', 'unknown'
                          )),
    hndl_relevant         INTEGER NOT NULL DEFAULT 0 CHECK (hndl_relevant IN (0, 1)),
    created_at            TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS readiness_assessments (
    id                   TEXT PRIMARY KEY,
    asset_id             TEXT NOT NULL REFERENCES assets(id) ON DELETE CASCADE,
    readiness_tier       TEXT NOT NULL CHECK (readiness_tier IN (
                             'not_ready_legacy', 'high_hndl_exposure',
                             'transitional_hybrid_ready', 'pqc_ready', 'insufficient_data'
                         )),
    readiness_score      INTEGER NOT NULL DEFAULT 0,
    rule_catalog_version TEXT NOT NULL,
    critical_count       INTEGER NOT NULL DEFAULT 0,
    high_count           INTEGER NOT NULL DEFAULT 0,
    medium_count         INTEGER NOT NULL DEFAULT 0,
    low_count            INTEGER NOT NULL DEFAULT 0,
    pass_count           INTEGER NOT NULL DEFAULT 0,
    created_at           TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assessment_rule_hits (
    id             TEXT PRIMARY KEY,
    assessment_id  TEXT NOT NULL REFERENCES readiness_assessments(id) ON DELETE CASCADE,
    finding_id     TEXT REFERENCES crypto_findings(id) ON DELETE SET NULL,
    rule_id        TEXT NOT NULL,
    rule_name      TEXT NOT NULL,
    severity       TEXT NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
    status         TEXT NOT NULL CHECK (status IN ('failed', 'warning', 'passed')),
    rationale      TEXT NOT NULL,
    recommendation TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS simulation_runs (
    id                  TEXT PRIMARY KEY,
    mode                TEXT NOT NULL CHECK (mode IN ('classical_kem', 'pqc_kem', 'hybrid_kem', 'classical_signature', 'pqc_signature', 'hybrid_signature')),
    scheme_name         TEXT NOT NULL,
    verified            INTEGER NOT NULL CHECK (verified IN (0, 1)),
    public_key_bytes    INTEGER NOT NULL DEFAULT 0,
    ciphertext_bytes    INTEGER NOT NULL DEFAULT 0,
    signature_bytes     INTEGER NOT NULL DEFAULT 0,
    shared_secret_bytes INTEGER NOT NULL DEFAULT 0,
    total_duration_us   INTEGER NOT NULL DEFAULT 0,
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS benchmark_suites (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    category      TEXT NOT NULL CHECK (category IN ('kem', 'signature', 'mixed')),
    iterations    INTEGER NOT NULL,
    payload_bytes INTEGER NOT NULL DEFAULT 0,
    host_info     TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS benchmark_results (
    id                     TEXT PRIMARY KEY,
    suite_id               TEXT NOT NULL REFERENCES benchmark_suites(id) ON DELETE CASCADE,
    algorithm_name         TEXT NOT NULL,
    classification         TEXT NOT NULL CHECK (classification IN ('classical', 'pqc', 'hybrid')),
    operation_type         TEXT NOT NULL CHECK (operation_type IN ('kem', 'signature')),
    keygen_min_us          REAL NOT NULL,
    keygen_avg_us          REAL NOT NULL,
    keygen_p95_us          REAL NOT NULL,
    op1_name               TEXT NOT NULL,
    op1_avg_us             REAL NOT NULL,
    op1_p95_us             REAL NOT NULL,
    op2_name               TEXT NOT NULL,
    op2_avg_us             REAL NOT NULL,
    op2_p95_us             REAL NOT NULL,
    public_key_bytes       INTEGER NOT NULL DEFAULT 0,
    private_key_spec_bytes INTEGER NOT NULL DEFAULT 0,
    ciphertext_bytes       INTEGER NOT NULL DEFAULT 0,
    signature_bytes        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS reports (
    id         TEXT PRIMARY KEY,
    title      TEXT NOT NULL,
    format     TEXT NOT NULL CHECK (format IN ('json', 'markdown')),
    scope_json TEXT NOT NULL,
    content    TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
    id              TEXT PRIMARY KEY,
    event_type      TEXT NOT NULL,
    target_resource TEXT NOT NULL,
    action          TEXT NOT NULL,
    outcome         TEXT NOT NULL CHECK (outcome IN ('success', 'rejected', 'error')),
    details_json    TEXT NOT NULL DEFAULT '{}',
    created_at      TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_crypto_findings_asset ON crypto_findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_crypto_findings_vuln  ON crypto_findings(quantum_vulnerability, hndl_relevant);
CREATE INDEX IF NOT EXISTS idx_certificates_asset    ON certificates(asset_id);
CREATE INDEX IF NOT EXISTS idx_rule_hits_assessment  ON assessment_rule_hits(assessment_id);
CREATE INDEX IF NOT EXISTS idx_bench_results_suite   ON benchmark_results(suite_id);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created    ON audit_logs(created_at DESC);
