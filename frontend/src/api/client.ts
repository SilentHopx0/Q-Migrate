import {
  ApiResponse,
  Asset,
  AuditLogEntry,
  CapabilitiesData,
  HealthData,
} from '../types';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1';

export interface DiscoverTLSParams {
  name?: string;
  host: string;
  port: number;
  sni?: string;
  verify_tls_chain?: boolean;
  authorized_confirmed: boolean;
  authorization_note?: string;
}

export interface DiscoverCertParams {
  name?: string;
  content: string;
}

export interface DiscoverSSHParams {
  name?: string;
  config_type: string;
  content: string;
}

export interface SSHObservationData {
  config_type: string;
  kex_algorithms: string[];
  host_key_algorithms: string[];
  ciphers: string[];
  macs: string[];
  observed_at: string;
}

export interface TLSObservationData {
  host: string;
  port: number;
  sni: string;
  tls_version: string;
  cipher_suite: string;
  key_exchange_algorithm: string;
  key_exchange_group: string;
  alpn_protocol: string;
  chain_verified: boolean;
  verification_error?: string;
  observed_at: string;
}

export interface Rule {
  id: string;
  title: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  threat: string;
  explanation: string;
  remediation: string;
}

export interface RuleHit {
  id: string;
  assessment_id: string;
  finding_id?: string;
  rule_id: string;
  rule_name: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  status: 'failed' | 'warning' | 'passed';
  rationale: string;
  recommendation: string;
}

export interface AssessmentResult {
  id: string;
  asset_id: string;
  asset_name: string;
  asset_type: string;
  target: string;
  readiness_tier: 'not_ready_legacy' | 'high_hndl_exposure' | 'transitional_hybrid_ready' | 'pqc_ready' | 'insufficient_data';
  readiness_score: number;
  rule_catalog_version: string;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  pass_count: number;
  rule_hits: RuleHit[];
  created_at: string;
}

export interface GlobalAssessmentSummary {
  total_assets_assessed: number;
  global_readiness_score: number;
  critical_risk_assets: number;
  transitional_assets: number;
  pqc_ready_assets: number;
  rule_catalog_version: string;
  evaluated_at: string;
  results: AssessmentResult[];
}

export interface FindingRecord {
  id: string;
  asset_id: string;
  asset_name: string;
  asset_type: string;
  target: string;
  component_role: string;
  algorithm_name: string;
  algorithm_family: string;
  key_size_bits: number;
  classification: string;
  quantum_vulnerability: string;
  hndl_relevant: boolean;
  created_at: string;
}

export interface CountItem {
  name: string;
  count: number;
}

export interface InventorySummary {
  total_assets: number;
  total_certificates: number;
  total_findings: number;
  hndl_exposed_count: number;
  hndl_exposed_assets_count: number;
  assessed_assets_count: number;
  average_readiness_score: number;
  simulation_runs_count: number;
  benchmark_suites_count: number;
  reports_count: number;
  assets_by_type: CountItem[];
  findings_by_classification: CountItem[];
  findings_by_vulnerability: CountItem[];
  findings_by_role: CountItem[];
}

export interface KEMSimulationRequest {
  scheme: string;
  payload_text: string;
  encrypt_payload_aes256_gcm: boolean;
}

export interface KEMSimulationResponse {
  simulation_id: string;
  mode: string;
  scheme: string;
  classification: string;
  shared_secret_matched: boolean;
  aead_round_trip_verified: boolean;
  sizes_bytes: {
    public_key: number;
    private_key_spec: number;
    ciphertext: number;
    shared_secret: number;
    aead_ciphertext?: number;
  };
  timings_us: {
    keygen: number;
    encapsulate: number;
    decapsulate: number;
    total: number;
  };
  private_key_persisted: boolean;
  created_at: string;
}

export interface SignatureSimulationRequest {
  scheme: string;
  message: string;
  tamper_test: boolean;
}

export interface SignatureSimulationResponse {
  simulation_id: string;
  mode: string;
  scheme: string;
  classification: string;
  signature_verified: boolean;
  tamper_rejected: boolean;
  sizes_bytes: {
    public_key: number;
    private_key_spec: number;
    signature: number;
  };
  timings_us: {
    keygen: number;
    sign: number;
    verify: number;
    total: number;
  };
  interoperability_notice: string;
  private_key_persisted: boolean;
  created_at: string;
}

export interface SimulationSummary {
  id: string;
  mode: string;
  scheme_name: string;
  verified: boolean;
  public_key_bytes: number;
  ciphertext_bytes: number;
  signature_bytes: number;
  shared_secret_bytes: number;
  total_duration_us: number;
  metadata_json: string;
  created_at: string;
}

export interface BenchmarkRunRequest {
  name: string;
  category: 'kem' | 'signature' | 'mixed';
  algorithms: string[];
  iterations: number;
  payload_bytes?: number;
}

export interface BenchmarkResultRecord {
  id: string;
  suite_id: string;
  algorithm_name: string;
  classification: 'classical' | 'pqc' | 'hybrid';
  operation_type: 'kem' | 'signature';
  keygen_min_us: number;
  keygen_avg_us: number;
  keygen_median_us?: number;
  keygen_p95_us: number;
  op1_name: string;
  op1_avg_us: number;
  op1_median_us?: number;
  op1_p95_us: number;
  op2_name: string;
  op2_avg_us: number;
  op2_median_us?: number;
  op2_p95_us: number;
  public_key_bytes: number;
  private_key_spec_bytes: number;
  ciphertext_bytes: number;
  signature_bytes: number;
}

export interface BenchmarkSuite {
  id: string;
  name: string;
  category: 'kem' | 'signature' | 'mixed';
  iterations: number;
  payload_bytes: number;
  host_info: string;
  results_count?: number;
  results?: BenchmarkResultRecord[];
  created_at: string;
}

export interface GenerateReportRequest {
  title: string;
  format: 'markdown' | 'json';
  asset_ids?: string[];
  assessment_ids?: string[];
  benchmark_suite_ids?: string[];
  redact_hostnames: boolean;
}

export interface ReportItem {
  id: string;
  title: string;
  format: 'markdown' | 'json';
  scope_json: string;
  content?: string;
  created_at: string;
}

export interface AssetDetail {
  asset: Asset;
  certificates: Array<{
    chain_position: number;
    subject: string;
    issuer: string;
    serial_number: string;
    sha256_fingerprint: string;
    public_key_algorithm: string;
    public_key_bits: number;
    public_key_curve: string;
    signature_algorithm: string;
    not_before: string;
    not_after: string;
    is_ca: boolean;
    is_self_signed: boolean;
  }>;
  findings: Array<{
    id: string;
    component_role: string;
    algorithm_name: string;
    algorithm_family: string;
    key_size_bits: number;
    classification: string;
    quantum_vulnerability: string;
    hndl_relevant: boolean;
    created_at: string;
  }>;
  ssh_observation?: SSHObservationData;
  tls_observation?: TLSObservationData;
}

class ApiClient {
  private async request<T>(endpoint: string, options?: RequestInit): Promise<T> {
    const url = `${API_BASE}${endpoint}`;
    try {
      const res = await fetch(url, {
        headers: {
          'Content-Type': 'application/json',
          ...(options?.headers || {}),
        },
        ...options,
      });

      if (!res.ok) {
        let errorMsg = `HTTP ${res.status}: ${res.statusText}`;
        try {
          const errJson = await res.json();
          if (errJson?.error?.message) {
            errorMsg = errJson.error.message;
          }
        } catch {
          // fallback
        }
        throw new Error(errorMsg);
      }

      const json: ApiResponse<T> = await res.json();
      return json.data;
    } catch (err: unknown) {
      if (err instanceof Error) {
        throw err;
      }
      throw new Error(String(err));
    }
  }

  // Health check
  async getHealth(): Promise<HealthData> {
    return this.request<HealthData>('/health');
  }

  // Dynamic capabilities check (Cloudflare CIRCL + Go Stdlib)
  async getCapabilities(): Promise<CapabilitiesData> {
    return this.request<CapabilitiesData>('/capabilities');
  }

  // Cryptographic Discovery
  async discoverTLS(params: DiscoverTLSParams): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/discovery/tls', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async discoverCertificate(params: DiscoverCertParams): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/discovery/certificate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async discoverSSH(params: DiscoverSSHParams): Promise<Record<string, unknown>> {
    return this.request<Record<string, unknown>>('/discovery/ssh-config', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  // Assets Inventory
  async getAssets(): Promise<Asset[]> {
    return this.request<Asset[]>('/assets');
  }

  async getAsset(id: string): Promise<AssetDetail> {
    return this.request<AssetDetail>(`/assets/${id}`);
  }

  async deleteAsset(id: string): Promise<{ deleted: boolean; id: string }> {
    return this.request<{ deleted: boolean; id: string }>(`/assets/${id}`, {
      method: 'DELETE',
    });
  }

  // Quantum Readiness Assessments
  async getAssessmentRules(): Promise<{ catalog_version: string; rules: Rule[] }> {
    return this.request<{ catalog_version: string; rules: Rule[] }>('/assessments/rules');
  }

  async runAssessment(assetId?: string): Promise<GlobalAssessmentSummary> {
    return this.request<GlobalAssessmentSummary>('/assessments/run', {
      method: 'POST',
      body: JSON.stringify(assetId ? { asset_id: assetId } : {}),
    });
  }

  async getAssessments(): Promise<AssessmentResult[]> {
    return this.request<AssessmentResult[]>('/assessments');
  }

  async getAssessment(id: string): Promise<AssessmentResult> {
    return this.request<AssessmentResult>(`/assessments/${id}`);
  }

  // Analysis & Inventory Summary
  async getFindings(params?: {
    asset_id?: string;
    component_role?: string;
    classification?: string;
    quantum_vulnerability?: string;
    hndl_relevant?: boolean;
  }): Promise<FindingRecord[]> {
    const q = new URLSearchParams();
    if (params?.asset_id) q.set('asset_id', params.asset_id);
    if (params?.component_role) q.set('component_role', params.component_role);
    if (params?.classification) q.set('classification', params.classification);
    if (params?.quantum_vulnerability) q.set('quantum_vulnerability', params.quantum_vulnerability);
    if (params?.hndl_relevant !== undefined) q.set('hndl_relevant', String(params.hndl_relevant));
    const qs = q.toString();
    return this.request<FindingRecord[]>(`/findings${qs ? `?${qs}` : ''}`);
  }

  async getInventorySummary(): Promise<InventorySummary> {
    return this.request<InventorySummary>('/inventory/summary');
  }

  async reanalyzeAsset(id: string): Promise<{ asset_id: string; findings_count: number }> {
    return this.request<{ asset_id: string; findings_count: number }>(`/assets/${id}/analyze`, {
      method: 'POST',
    });
  }

  // Cryptographic Simulations (In-Memory Ephemeral Lab)
  async simulateKEM(params: KEMSimulationRequest): Promise<KEMSimulationResponse> {
    return this.request<KEMSimulationResponse>('/simulations/kem', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async simulateSignature(params: SignatureSimulationRequest): Promise<SignatureSimulationResponse> {
    return this.request<SignatureSimulationResponse>('/simulations/signature', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async getSimulations(limit = 20): Promise<SimulationSummary[]> {
    return this.request<SimulationSummary[]>(`/simulations?limit=${limit}`);
  }

  // Performance Benchmarks
  async runBenchmark(params: BenchmarkRunRequest): Promise<BenchmarkSuite> {
    return this.request<BenchmarkSuite>('/benchmarks/run', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async getBenchmarks(): Promise<BenchmarkSuite[]> {
    return this.request<BenchmarkSuite[]>('/benchmarks');
  }

  async getBenchmark(id: string): Promise<BenchmarkSuite> {
    return this.request<BenchmarkSuite>(`/benchmarks/${id}`);
  }

  async deleteBenchmark(id: string): Promise<{ deleted: boolean; id: string }> {
    return this.request<{ deleted: boolean; id: string }>(`/benchmarks/${id}`, {
      method: 'DELETE',
    });
  }

  // Reporting & Exports
  async generateReport(params: GenerateReportRequest): Promise<ReportItem> {
    return this.request<ReportItem>('/reports/generate', {
      method: 'POST',
      body: JSON.stringify(params),
    });
  }

  async getReports(): Promise<ReportItem[]> {
    return this.request<ReportItem[]>('/reports');
  }

  async getReport(id: string): Promise<ReportItem> {
    return this.request<ReportItem>(`/reports/${id}`);
  }

  async deleteReport(id: string): Promise<{ deleted: boolean; id: string }> {
    return this.request<{ deleted: boolean; id: string }>(`/reports/${id}`, {
      method: 'DELETE',
    });
  }

  getReportExportUrl(id: string): string {
    return `${API_BASE}/reports/${id}/export`;
  }

  // Audit Logs
  async getAuditLogs(params?: { event_type?: string; outcome?: string; limit?: number }): Promise<AuditLogEntry[]> {
    const q = new URLSearchParams();
    if (params?.event_type) q.set('event_type', params.event_type);
    if (params?.outcome) q.set('outcome', params.outcome);
    if (params?.limit) q.set('limit', String(params.limit));
    const qs = q.toString();
    return this.request<AuditLogEntry[]>(`/audit-logs${qs ? `?${qs}` : ''}`);
  }
}

export const api = new ApiClient();
