# Q-Migrate

**Privacy-First Post-Quantum Cryptography Readiness and Migration Platform**

---

## Overview

**Q-Migrate** is a local-first, full-stack web platform designed to help organizations and security practitioners inspect their visible cryptographic configurations, evaluate exposure to future quantum attacks, simulate post-quantum and hybrid migrations in an isolated environment, and benchmark performance characteristics—all without sending infrastructure metadata to external cloud services.

Initially scoped as an academic **Proof of Concept (PoC)** targeting local execution on **Parrot Security OS** (with optional Docker Compose packaging), Q-Migrate combines cryptographic discovery, algorithm classification, explainable PQC readiness assessment, NIST-standardized post-quantum primitives via **Cloudflare CIRCL**, performance benchmarking, and structured reporting in a unified local workspace.

---

## Motivation and Objectives

Large-scale fault-tolerant quantum computers running **Shor's algorithm** would break widely deployed public-key primitives—including **RSA**, **ECDSA**, **ECDH**, and classic Diffie-Hellman—while **Grover's algorithm** reduces the effective security margin of symmetric primitives and hash functions (making **AES-256-GCM** and SHA-256/SHA-384 preferred over 128-bit symmetric suites). Even before fault-tolerant quantum computers exist, sensitive traffic captured today faces **Harvest-Now, Decrypt-Later (HNDL)** attacks.

Q-Migrate addresses five practical challenges:

| Problem | Q-Migrate Proposed Solution |
| :--- | :--- |
| **Lack of visibility** into which TLS endpoints, X.509 certificates, and SSH configs rely on quantum-vulnerable algorithms | Local, authorized discovery of TLS handshakes, PEM/DER certificates, and SSH configuration directives |
| **Confusion between TLS key exchange and certificate signatures** | Explicit separation of ephemeral TLS key exchange (immediate HNDL risk) from certificate public-key/signature algorithms (authentication risk) |
| **Privacy concerns** around uploading internal hostnames, certificates, or configurations to third-party SaaS scanners | **100% local-first execution** bound to `127.0.0.1` with local SQLite persistence and zero cloud dependencies |
| **Opaque readiness scores** that give arbitrary numbers without actionable reasoning | **Deterministic, explainable rule-based assessment** documenting every triggered rule, threat model, and recommendation |
| **Uncertainty around PQC overhead** in key sizes, signature sizes, and latency | **Controlled simulation lab and benchmark suite** comparing Classical (`RSA`/`ECDSA`/`ECDH`/`AES-256-GCM`), PQC (`ML-KEM`/`ML-DSA`), and Hybrid schemes using Cloudflare CIRCL |

### Core Objectives

1. **Cryptographic Discovery:** Inspect authorized TLS endpoints, imported X.509 certificates, SSH configuration files, and controlled lab fixtures.
2. **Cryptographic Analysis:** Normalize discovered primitives and classify classical, post-quantum, and hybrid configurations against quantum threat models.
3. **Explainable PQC Readiness Assessment:** Apply transparent, rule-based checks to evaluate HNDL exposure, authentication risk, compatibility, and remediation steps.
4. **Controlled Migration Simulation:** Exercise classical, **ML-KEM (FIPS 203)**, **ML-DSA (FIPS 204)**, and hybrid approaches using ephemeral in-memory keys in isolation from production systems.
5. **Performance Benchmarking:** Measure key generation, encapsulation/decapsulation, signing/verification latency, and byte sizes across algorithms.
6. **Reporting and Local Auditability:** Produce reproducible JSON/Markdown reports and maintain an append-only local operational audit log.
7. **Privacy-by-Design:** Keep all target data, analysis outputs, and execution strictly local without storing private keys.

---

## Main Features and Capabilities

- **Cryptographic Asset Inventory & Dashboard:** Unified local catalog of inspected TLS endpoints, certificates, SSH configs, and lab fixtures with Recharts summaries.
- **Authorized TLS Endpoint & File Inspection:** Captures negotiated TLS version, cipher suite, ephemeral key exchange group, and presented X.509 chain metadata; parses imported PEM/DER certificates and OpenSSH config files.
- **Separate KEX vs. Signature Classification:** Independently tracks key establishment (confidentiality / HNDL) and digital signature / identity trust (authentication).
- **Explainable Readiness Engine:** Rule-catalog-driven findings (no black-box scores) showing exact conditions matched, rationale, and prioritized migration actions.
- **ML-KEM & ML-DSA Simulation Lab:** Interactive testing of NIST **FIPS 203 (ML-KEM-512/768/1024)** for key encapsulation, **FIPS 204 (ML-DSA-44/65/87)** for digital signatures, **AES-256-GCM** payload wrapping, and hybrid combinations.
- **Benchmarking Suite & Charts:** Multi-iteration latency statistics (min, mean, median, p95) alongside public-key, ciphertext, and signature byte comparisons.
- **Report Export & Audit History:** Structured report generation and local audit trail recording every discovery, simulation, benchmark, and export event.

---

## Technology Stack

| Layer / Component | Technology | Purpose |
| :--- | :--- | :--- |
| **Frontend** | React + TypeScript | Single-page web interface for inventory, lab simulations, benchmarks, and reports |
| **Styling** | Tailwind CSS | Utility-first responsive UI styling |
| **Charts** | Recharts | Visualizations for algorithm risk distribution and PQC vs. classical benchmarks |
| **Backend** | Go (`cmd/server` + `internal/*`) | REST API, discovery parsers, rule engine, simulation, and benchmarking runtime |
| **Cryptographic Libraries** | Cloudflare CIRCL + Go Standard Library | Established `ML-KEM`, `ML-DSA`, hybrid KEMs (`circl/kem/hybrid`), and classical `RSA`/`ECDSA`/`ECDH`/`AES-256-GCM` |
| **Database** | SQLite | Embedded local-first relational persistence (WAL mode, parameterized SQL) |
| **Target Environment** | Parrot Security OS (local) | Primary local academic PoC workstation environment |
| **Optional Packaging** | Docker Compose | Optional containerized local orchestration bound to `127.0.0.1` |

---

## System Workflow

Q-Migrate follows a six-stage pipeline from asset ingestion to actionable reporting:

```mermaid
flowchart LR
    S1["1. Asset Input\n(TLS Targets, Certs, SSH Configs, Lab Assets)"] --> S2["2. Cryptographic Discovery\n(TLS Handshake, X.509 Parse, SSH Parse)"]
    S2 --> S3["3. Analysis and Inventory\n(Normalize and Classify Risks in SQLite)"]
    S3 --> S4["4. PQC Readiness Assessment\n(Explainable Rule Engine and Guidance)"]
    S4 --> S5["5. Migration Simulation\n(Classical, ML-KEM, ML-DSA, Hybrid Lab)"]
    S5 --> S6["6. Benchmarking and Reporting\n(Timing, Size Metrics, Reports, Audit Log)"]
```

---

## High-Level Architecture

```mermaid
flowchart TD
    User["Practitioner Browser (Localhost)"] --> FE["Frontend SPA\n(React + TypeScript + Tailwind + Recharts)"]
    FE -->|Local HTTP REST/JSON on 127.0.0.1| API["Backend API Layer\n(internal/api + internal/audit)"]

    subgraph Backend["Go Backend Service"]
        API --> DISC["Discovery & Cert Parsing\n(internal/discovery, internal/certificate)"]
        API --> ANAL["Analysis & Readiness\n(internal/analysis, internal/assessment)"]
        API --> SIMB["Simulation & Benchmark\n(internal/simulation, internal/benchmark)"]
        API --> REPT["Reporting\n(internal/reporting)"]

        SIMB --> CRYPTO["Cryptographic Adapters\n(internal/crypto/classical & pqc)"]
        CRYPTO --> STDLIB["Go stdlib crypto\n(RSA, ECDSA, ECDH, AES-GCM, TLS, X.509)"]
        CRYPTO --> CIRCL["Cloudflare CIRCL\n(ML-KEM, ML-DSA, Hybrid KEM)"]

        DISC --> DB["SQLite Persistence\n(internal/database)"]
        ANAL --> DB
        SIMB --> DB
        REPT --> DB
        API --> DB
    end

    DB --> SQLITE[("Local SQLite DB\n(No Private Keys Stored)")]
    DISC -.->|Explicitly Authorized Only| TARGETS["Authorized TLS / Local Lab Targets"]
```

---

## Project Directory Structure

```text
q-migrate/
├── README.md                       # Project overview and architecture guide
├── .gitignore                      # Excludes .env, SQLite DBs, keys, build artifacts, internal docs
├── .env.example                    # Environment configuration template
├── docker-compose.yml              # Local-only container packaging configuration
├── frontend/                       # React + TypeScript SPA
├── backend/
│   ├── cmd/
│   │   └── server/                 # HTTP server entrypoint
│   ├── internal/
│   │   ├── api/                    # REST routing, DTOs, middleware, request validation
│   │   ├── config/                 # Typed environment & guardrail configuration loader
│   │   ├── database/               # SQLite connection, WAL setup, migration runner
│   │   ├── discovery/              # Authorized TLS probe, SSH config parser, lab loaders
│   │   ├── certificate/            # X.509 PEM/DER parser & private-key rejection filter
│   │   ├── crypto/
│   │   │   ├── classical/          # Go stdlib RSA, ECDSA, ECDH, Ed25519, AES-256-GCM wrappers
│   │   │   └── pqc/                # Cloudflare CIRCL ML-KEM, ML-DSA, hybrid KEM adapters
│   │   ├── analysis/               # Algorithm normalization & quantum risk classification
│   │   ├── assessment/             # Deterministic explainable readiness rules engine
│   │   ├── simulation/             # Controlled ephemeral-key PQC/hybrid experiments
│   │   ├── benchmark/              # Multi-iteration timing & byte-footprint measurements
│   │   ├── reporting/              # JSON and Markdown report generator
│   │   └── audit/                  # Local append-only operational audit logger
│   ├── migrations/                 # SQLite schema migrations
│   └── tests/                      # Unit, integration, and crypto sanity tests
└── scripts/                        # Local lab fixture and utility scripts
```

---

## Installation and Development Prerequisites

- **Operating System:** Parrot Security OS (Debian-based Linux) or compatible Linux workstation
- **Go:** Go 1.24+ (or Go 1.22+ minimum; Go 1.24+ is recommended for modern stdlib `crypto/tls` hybrid `X25519MLKEM768` visibility alongside Cloudflare CIRCL)
- **Node.js & npm:** Node.js 20 LTS or newer for React + TypeScript + Vite + Tailwind CSS
- **SQLite:** SQLite 3
- **Optional:** Docker & Docker Compose v2 for isolated local container packaging

---

## Setup and Execution

1. **Configure local environment variables:**
   ```bash
   cp .env.example .env
   ```
2. **Start the Go backend:**
   ```bash
   cd backend
   go run ./cmd/server
   ```
   The API server binds to `http://127.0.0.1:8080`.
3. **Start the React frontend:**
   ```bash
   cd frontend
   npm install
   npm run dev
   ```
   The web interface runs on `http://127.0.0.1:5173`.
4. **Optional Docker Compose launch:**
   ```bash
   docker compose up --build
   ```

---

## Project Scope and Limitations

Q-Migrate is an **academic Proof of Concept (PoC)**, not a production enterprise migration suite. Key technical boundaries include:

1. **Surface-Visible Discovery Only:** TLS inspection, X.509 certificate import, and SSH configuration parsing only report algorithms visible on the external handshake, certificate file, or parsed config directives. Discovery does **not** detect hidden internal cryptographic dependencies inside compiled application binaries, databases, HSMs, or internal service meshes.
2. **Authorized Targets Only:** Live TLS probing is designed exclusively for explicitly authorized single endpoints (`host:port`) or local laboratory assets with explicit user confirmation. Subnet sweeping, port scanning, and active exploitation are out of scope.
3. **No Custom X.509 / TLS PQC Interoperability Claims:** Simulating **ML-DSA** signatures or experimenting with PQC artifacts in the Q-Migrate lab does **not** constitute standards-compliant X.509 or browser-trusted TLS interoperability.
4. **No Private-Key Storage:** Q-Migrate never stores private keys in SQLite, filesystem artifacts, logs, or reports. Simulation operations generate ephemeral keys in memory only and discard them immediately after verification or measurement.
5. **No Custom Cryptography:** All cryptographic primitives must be sourced from established libraries (**Go standard library** and **Cloudflare CIRCL**); no custom mathematical implementations will be written.

---

## References and Standards

- **NIST FIPS 203:** *Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)*
- **NIST FIPS 204:** *Module-Lattice-Based Digital Signature Standard (ML-DSA)*
- **NIST IR 8547 (Draft / Transition Guidance):** *Transition to Post-Quantum Cryptography Standards*
- **RFC 8446:** *The Transport Layer Security (TLS) Protocol Version 1.3*
- **Cloudflare CIRCL:** [`github.com/cloudflare/circl`](https://github.com/cloudflare/circl) — Go cryptographic library providing `kem/mlkem`, `kem/hybrid`, `kem/schemes`, `sign/mldsa`, and `sign/schemes`
- **Go Cryptography Standard Library:** `crypto/tls`, `crypto/x509`, `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/ed25519`, `crypto/aes`, `crypto/cipher`
