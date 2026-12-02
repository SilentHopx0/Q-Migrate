// API Response Envelope Types matching Go backend api.Envelope
export interface ApiResponse<T> {
  data: T;
  meta?: {
    timestamp: string;
  };
}

export interface ApiErrorResponse {
  error: {
    code: string;
    message: string;
    details?: Record<string, unknown> | null;
  };
}

// System Health Data
export interface HealthData {
  status: string;
  service: string;
  database: string;
  mode: string;
}

// Scheme Capabilities
export interface SchemeCapability {
  id: string;
  family: 'classical' | 'pqc' | 'hybrid';
  standard?: string;
  provider: string;
  note?: string;
}

export interface CapabilitiesData {
  kem_schemes: SchemeCapability[];
  signature_schemes: SchemeCapability[];
}

// Core Domain Types
export interface Asset {
  id: string;
  name: string;
  asset_type: 'tls_endpoint' | 'x509_certificate' | 'ssh_config' | 'lab_asset';
  target: string;
  authorized_confirmed: boolean;
  authorization_note?: string;
  created_at: string;
  updated_at: string;
}

export interface CryptoFinding {
  id: string;
  asset_id: string;
  component_role:
    | 'tls_key_exchange'
    | 'tls_symmetric_cipher'
    | 'certificate_pubkey'
    | 'certificate_signature'
    | 'ssh_kex'
    | 'ssh_host_key'
    | 'ssh_cipher'
    | 'ssh_mac';
  algorithm_name: string;
  algorithm_family: string;
  key_size_bits: number;
  classification: 'classical' | 'pqc' | 'hybrid';
  quantum_vulnerability:
    | 'broken_by_shor'
    | 'weakened_by_grover'
    | 'quantum_adequate_symmetric'
    | 'hybrid_transitional'
    | 'quantum_resistant'
    | 'deprecated_classical';
  hndl_relevant: boolean;
  created_at: string;
}

export interface AuditLogEntry {
  id: string;
  event_type: string;
  target_resource: string;
  action: string;
  outcome: 'success' | 'rejected' | 'error';
  details_json: string;
  created_at: string;
}
