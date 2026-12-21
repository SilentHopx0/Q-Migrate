import React, { useState } from 'react';
import {
  Search,
  Upload,
  Terminal,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Lock,
  AlertCircle,
  CheckCircle2,
  RefreshCw,
  X,
} from 'lucide-react';
import { api } from '../api/client';

interface DiscoveryViewProps {
  onSuccess?: () => void;
}

function parseEndpointInput(rawHost: string, rawPort: string): { host: string; port: number } {
  const trimmed = rawHost.trim();
  let parsedPort = parseInt(rawPort, 10) || 443;

  // Allow users to paste full URLs like https://example.com:8443/path
  if (/^https?:\/\//i.test(trimmed)) {
    const url = new URL(trimmed);
    const urlPort = url.port ? parseInt(url.port, 10) : url.protocol === 'http:' ? 80 : 443;
    return {
      host: url.hostname.replace(/^\[|\]$/g, ''),
      port: urlPort,
    };
  }

  // Handle host:port for non-IPv6 inputs
  if (trimmed.includes(':') && !trimmed.startsWith('[') && trimmed.split(':').length === 2) {
    const [h, p] = trimmed.split(':');
    const maybePort = parseInt(p, 10);
    if (h && !Number.isNaN(maybePort) && maybePort > 0 && maybePort <= 65535) {
      return { host: h.trim(), port: maybePort };
    }
  }

  return {
    host: trimmed.replace(/^\[|\]$/g, ''),
    port: parsedPort,
  };
}

export const DiscoveryView: React.FC<DiscoveryViewProps> = ({ onSuccess }) => {
  const [tab, setTab] = useState<'tls' | 'cert' | 'ssh'>('tls');

  // TLS form state (defaults suited for any public HTTPS website; SNI auto-matches hostname)
  const [host, setHost] = useState('');
  const [port, setPort] = useState('443');
  const [sni, setSni] = useState('');
  const [riskModalOpen, setRiskModalOpen] = useState(false);
  const [riskConfirmed, setRiskConfirmed] = useState(false);
  const [pendingTarget, setPendingTarget] = useState<{ host: string; port: number; sni: string } | null>(null);

  // Cert form state
  const [certName, setCertName] = useState('Sample Public Certificate');
  const [certContent, setCertContent] = useState('');

  // SSH form state
  const [sshName, setSshName] = useState('Bastion SSH Configuration');
  const [sshType, setSshType] = useState('sshd_config');
  const [sshContent, setSshContent] = useState('');

  // Status state
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMessage, setSuccessMessage] = useState<string | null>(null);

  const handleHostChange = (value: string) => {
    setHost(value);
    if (value.trim() && /^https?:\/\//i.test(value.trim())) {
      try {
        const parsed = parseEndpointInput(value, port);
        setHost(parsed.host);
        setPort(String(parsed.port));
        setSni('');
      } catch {
        // Keep raw value while user finishes typing
      }
    }
  };

  const handleOpenRiskModal = (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMessage(null);

    if (!host.trim()) {
      setError('Please enter a hostname or IP address to inspect.');
      return;
    }

    let target: { host: string; port: number };
    try {
      target = parseEndpointInput(host, port);
    } catch {
      setError('Invalid URL or hostname format. Enter a domain such as example.com.');
      return;
    }

    if (!target.host) {
      setError('Please enter a valid hostname or IP address.');
      return;
    }

    if (target.port < 1 || target.port > 65535) {
      setError('Port must be between 1 and 65535.');
      return;
    }

    setHost(target.host);
    setPort(String(target.port));
    setPendingTarget({
      host: target.host,
      port: target.port,
      sni: sni.trim() || target.host,
    });
    setRiskConfirmed(false);
    setRiskModalOpen(true);
  };

  const executeConfirmedTLSScan = async () => {
    if (!pendingTarget || !riskConfirmed) {
      return;
    }
    setRiskModalOpen(false);
    setLoading(true);
    setError(null);
    setSuccessMessage(null);

    try {
      await api.discoverTLS({
        name: `${pendingTarget.host}:${pendingTarget.port}`,
        host: pendingTarget.host,
        port: pendingTarget.port,
        sni: pendingTarget.sni,
        verify_tls_chain: true,
        authorized_confirmed: true,
        authorization_note:
          'Operator acknowledged Use-at-Your-Own-Risk banner and confirmed authorization via Q-Migrate Web UI',
      });
      setSuccessMessage(
        `Successfully inspected ${pendingTarget.host}:${pendingTarget.port}! Observations and cryptographic findings saved to inventory.`
      );
      setPendingTarget(null);
      setRiskConfirmed(false);
      if (onSuccess) onSuccess();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleCertImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!certContent.trim()) {
      setError('Please paste or provide PEM certificate content.');
      return;
    }
    setLoading(true);
    setError(null);
    setSuccessMessage(null);

    try {
      await api.discoverCertificate({
        name: certName,
        content: certContent,
      });
      setSuccessMessage('Certificate parsed and public keys cataloged in inventory.');
      setCertContent('');
      if (onSuccess) onSuccess();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleSSHImport = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sshContent.trim()) {
      setError('Please paste SSH configuration directives.');
      return;
    }
    setLoading(true);
    setError(null);
    setSuccessMessage(null);

    try {
      await api.discoverSSH({
        name: sshName,
        config_type: sshType,
        content: sshContent,
      });
      setSuccessMessage('SSH directives parsed and cryptographic algorithms saved to inventory.');
      setSshContent('');
      if (onSuccess) onSuccess();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const loadSampleCert = () => {
    setCertContent(
`-----BEGIN CERTIFICATE-----
MIIDKjCCAhKgAwIBAgIUUvyDpKm0ENGp4m2nYUgPVkeRCuswDQYJKoZIhvcNAQEL
BQAwRjELMAkGA1UEBhMCS0gxFjAUBgNVBAoMDVEtTWlncmF0ZSBMYWIxHzAdBgNV
BAMMFmdhdGV3YXkucW1pZ3JhdGUubG9jYWwwHhcNMjYxMTI0MTgzMzA1WhcNMjcx
MTI1MTgzMzA1WjBGMQswCQYDVQQGEwJLSDEWMBQGA1UECgwNUS1NaWdyYXRlIExh
YjEfMB0GA1UEAwwWZ2F0ZXdheS5xbWlncmF0ZS5sb2NhbDCCASIwDQYJKoZIhvcN
AQEBBQADggEPADCCAQoCggEBALEzcYrkJMS01PZvDeR87BGtIHXSh1CA0lBBDg5E
M8elGV/RYb0jaR2vUJyoBvkGRiuzWyg6i9iG71T7xGLi4bC4yupos063L4DaJbdC
ZaQLkgQrso6Dwn64a41M3JDtiZTy4rSaVqizub9OzUe7PuCZHYtq+0KkJtBTgrxg
XsKv0lGJIfB9nr483hx5Yo3LqxaTbqZXEwgcps6DBgfJ5VfS8rmpVdXPdx7TTkFg
ZmLYwCw5AXyvABTLiYfxuAjb6uO/bEwKQ3jwCSNO7ZO5L0oYKOA32dnU1Um4+Lb+
ppXpp6Dmm7yFWJVZ7OmDZeCYF/H7GLAU9td6zcG72PMJnccCAwEAAaMQMA4wDAYD
VR0TAQH/BAIwADANBgkqhkiG9w0BAQsFAAOCAQEAWlDOzqFPDHdEgwFz9YH4S6Dj
rnWzoRFg8rISk69CDav5BHzDRpPzZ5epKe/ruAS/xrIt9iwEKhjyrgCFj2F2rY9g
mt0Ukz48mfwIcCGAqLMugTTb7B25I42hoOb2/7JtcB8CWNtWk6BLFciWa+3EHqOg
dXA0BT1nAqrelVsfErerr114Q0xkPaoMmAUTB+FlYHMDj0aogQZ3i1Agqn1VNQly
hC/Su0JX78NXw5u9Pv1fPtSeN/U0H4qk/yc6JSKDcFrz/LaJqFvZSGE8AT4s1vhV
ddKY2/ywi9Ff+MOX0BTRv6zwBl4MurYG4jtRv70ZcbpGnossAerO1tK0WZ/omw==
-----END CERTIFICATE-----`
    );
  };

  const loadSampleSSH = () => {
    setSshContent(
`# Sample OpenSSH Server Configuration
KexAlgorithms curve25519-sha256,sntrup761x25519-sha512@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512
Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-512-etm@openssh.com`
    );
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h2 className="text-xl font-bold text-white tracking-tight">Cryptographic Discovery & Import</h2>
        <p className="text-xs text-slate-400 mt-1">
          Collect visible cryptographic parameters from authorized TLS endpoints, certificate files, or SSH configs.
        </p>
      </div>

      {/* Tabs */}
      <div className="flex border-b border-slate-800 gap-2">
        <button
          onClick={() => { setTab('tls'); setError(null); setSuccessMessage(null); }}
          className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition ${
            tab === 'tls'
              ? 'border-cyan-500 text-cyan-400'
              : 'border-transparent text-slate-400 hover:text-white'
          }`}
        >
          <Search className="w-4 h-4" />
          <span>Live TLS Endpoint</span>
        </button>
        <button
          onClick={() => { setTab('cert'); setError(null); setSuccessMessage(null); }}
          className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition ${
            tab === 'cert'
              ? 'border-cyan-500 text-cyan-400'
              : 'border-transparent text-slate-400 hover:text-white'
          }`}
        >
          <Upload className="w-4 h-4" />
          <span>Upload Certificate</span>
        </button>
        <button
          onClick={() => { setTab('ssh'); setError(null); setSuccessMessage(null); }}
          className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition ${
            tab === 'ssh'
              ? 'border-cyan-500 text-cyan-400'
              : 'border-transparent text-slate-400 hover:text-white'
          }`}
        >
          <Terminal className="w-4 h-4" />
          <span>SSH Configuration</span>
        </button>
      </div>

      {/* Alerts */}
      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs flex items-start gap-2.5">
          <AlertCircle className="w-4 h-4 shrink-0 text-rose-400 mt-0.5" />
          <div className="space-y-0.5">
            <span className="font-bold">Discovery Failed</span>
            <p className="text-rose-200">{error}</p>
          </div>
        </div>
      )}

      {successMessage && (
        <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-300 text-xs flex items-center justify-between">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
            <span>{successMessage}</span>
          </div>
        </div>
      )}

      {/* TLS Probe Form */}
      {tab === 'tls' && (
        <form onSubmit={handleOpenRiskModal} className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-5">
          {/* Use at Your Own Risk Banner */}
          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/30 text-amber-200 text-xs flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 shrink-0 text-amber-400 mt-0.5" />
            <div className="space-y-1">
              <p className="font-bold text-amber-300 uppercase tracking-wide text-[11px]">
                Use at Your Own Risk — Authorized Inspection Only
              </p>
              <p className="text-amber-100/90 leading-relaxed">
                Only inspect domains and servers you own or have explicit permission to test. Q-Migrate performs a single,
                standard TLS 1.2/1.3 handshake to read public cipher suites, key-exchange groups, and X.509 certificates.
                It does <strong>not</strong> bypass Cloudflare WAF rules, bot challenges, or CAPTCHAs—CDN/WAF-fronted sites
                are inspected solely at the public TLS transport layer. You assume full responsibility for how you use this tool.
              </p>
            </div>
          </div>

          <div className="space-y-1">
            <h3 className="text-sm font-bold text-white">Target Endpoint Information</h3>
            <p className="text-xs text-slate-400">
              Enter any domain (or paste an <code className="font-mono text-slate-300">https://</code> URL) to inspect its negotiated TLS cipher suite, hybrid/classical key-exchange group, ALPN protocol, and public certificate chain.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2 space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Hostname, Domain, or IP Address</label>
              <input
                type="text"
                required
                value={host}
                onChange={(e) => handleHostChange(e.target.value)}
                placeholder="e.g. cloudflare.com or example.com"
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Port</label>
              <input
                type="text"
                required
                value={port}
                onChange={(e) => setPort(e.target.value)}
                placeholder="443"
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
              />
            </div>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">
              SNI (Server Name Indication) <span className="text-slate-500 font-normal">— optional</span>
            </label>
            <input
              type="text"
              value={sni}
              onChange={(e) => setSni(e.target.value)}
              placeholder="Leave blank to automatically match hostname"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
            />
            <p className="text-[11px] text-slate-500">
              Required for virtual hosts, Cloudflare, and most CDNs/WAFs. Leaving this blank automatically sends the target hostname.
            </p>
          </div>

          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-2">
            <span className="text-xs text-slate-400 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>Single TLS handshake &bull; SSRF guardrails active</span>
            </span>
            <button
              type="submit"
              disabled={loading || !host.trim()}
              className="flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 disabled:hover:bg-cyan-600 text-white text-xs font-semibold transition active:scale-95 shadow-md shadow-cyan-600/20"
            >
              {loading && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
              <span>{loading ? 'Probing Handshake...' : 'Analyze Endpoint'}</span>
            </button>
          </div>
        </form>
      )}

      {/* Use at Your Own Risk Confirmation Modal */}
      {riskModalOpen && pendingTarget && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 backdrop-blur-sm p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="risk-confirm-title"
        >
          <div className="w-full max-w-lg rounded-2xl bg-slate-900 border border-amber-500/40 shadow-2xl p-6 space-y-5">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-center gap-3">
                <div className="w-10 h-10 rounded-xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-400 shrink-0">
                  <ShieldAlert className="w-5 h-5" />
                </div>
                <div>
                  <h3 id="risk-confirm-title" className="text-sm font-bold text-white">
                    Use at Your Own Risk — Confirm Scan
                  </h3>
                  <p className="text-xs text-amber-300/90 mt-0.5">
                    Review target details and acknowledge before proceeding
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setRiskModalOpen(false)}
                className="text-slate-400 hover:text-white transition p-1"
                aria-label="Close confirmation dialog"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800 space-y-1.5 text-xs font-mono">
              <div className="flex justify-between gap-2">
                <span className="text-slate-400 font-sans">Target Endpoint:</span>
                <span className="text-cyan-300 break-all">
                  {pendingTarget.host}:{pendingTarget.port}
                </span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-400 font-sans">SNI Sent:</span>
                <span className="text-slate-200 break-all">{pendingTarget.sni}</span>
              </div>
            </div>

            <ul className="space-y-2 text-xs text-slate-300 list-disc pl-5 leading-relaxed">
              <li>
                You confirm you are <strong>authorized</strong> to inspect this endpoint or accept full legal and operational responsibility for initiating this TLS handshake.
              </li>
              <li>
                Only a <strong>single standard TLS handshake</strong> is sent. No vulnerability scanning, port sweeping, HTTP fuzzing, or WAF/bot/CAPTCHA bypassing is performed.
              </li>
              <li>
                Sites behind Cloudflare or other CDNs/WAFs expose their edge TLS parameters and public certificate chain only.
              </li>
              <li>
                If you are using a publicly hosted instance, the target hostname and scan result may be stored in the shared instance database and audit log.
              </li>
            </ul>

            <label className="flex items-start gap-3 p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/30 cursor-pointer">
              <input
                type="checkbox"
                checked={riskConfirmed}
                onChange={(e) => setRiskConfirmed(e.target.checked)}
                className="mt-0.5 rounded bg-slate-800 border-amber-500/50 text-amber-500 focus:ring-0"
              />
              <span className="text-xs font-semibold text-amber-100 leading-snug">
                I understand this tool is provided &ldquo;use at your own risk&rdquo; and confirm I want to run this TLS handshake inspection on <code className="font-mono text-amber-300">{pendingTarget.host}:{pendingTarget.port}</code>.
              </span>
            </label>

            <div className="flex items-center justify-end gap-2.5 pt-1">
              <button
                type="button"
                onClick={() => setRiskModalOpen(false)}
                className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-medium transition"
              >
                Cancel
              </button>
              <button
                type="button"
                disabled={!riskConfirmed}
                onClick={executeConfirmedTLSScan}
                className="px-4 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 disabled:opacity-40 disabled:hover:bg-amber-500 text-slate-950 text-xs font-bold transition"
              >
                I Understand — Start Scan
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Certificate Upload Form */}
      {tab === 'cert' && (
        <form onSubmit={handleCertImport} className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-5">
          <div className="space-y-1">
            <h3 className="text-sm font-bold text-white">Import Public X.509 Certificate</h3>
            <p className="text-xs text-slate-400">
              Paste or upload a PEM certificate (`.pem`, `.crt`, `.cer`) to inspect key sizes, validity, and signature algorithms.
            </p>
          </div>

          <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-300 text-xs flex items-center gap-2">
            <Lock className="w-4 h-4 shrink-0 text-emerald-400" />
            <span>
              <strong>Private Key Protection:</strong> Any upload containing a private key (<code className="font-mono">BEGIN PRIVATE KEY</code>) is automatically rejected.
            </span>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Asset Label</label>
            <input
              type="text"
              value={certName}
              onChange={(e) => setCertName(e.target.value)}
              placeholder="e.g. Gateway TLS Certificate"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
            />
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label className="text-xs font-medium text-slate-300">Certificate Content (PEM format)</label>
              <button
                type="button"
                onClick={loadSampleCert}
                className="text-[11px] text-cyan-400 hover:text-cyan-300 transition"
              >
                Load test sample
              </button>
            </div>
            <textarea
              rows={8}
              required
              value={certContent}
              onChange={(e) => setCertContent(e.target.value)}
              placeholder="-----BEGIN CERTIFICATE-----&#10;MIIC...&#10;-----END CERTIFICATE-----"
              className="w-full p-3 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
            />
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading || !certContent.trim()}
              className="flex items-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-white text-xs font-semibold transition"
            >
              {loading && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
              <span>{loading ? 'Parsing...' : 'Parse Certificate'}</span>
            </button>
          </div>
        </form>
      )}

      {/* SSH Config Form */}
      {tab === 'ssh' && (
        <form onSubmit={handleSSHImport} className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-5">
          <div className="space-y-1">
            <h3 className="text-sm font-bold text-white">Inspect OpenSSH Directives</h3>
            <p className="text-xs text-slate-400">
              Paste lines from <code className="text-slate-200 font-mono">sshd_config</code> or <code className="text-slate-200 font-mono">~/.ssh/config</code> to inspect KexAlgorithms, HostKeyAlgorithms, and Ciphers.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Asset Label</label>
              <input
                type="text"
                value={sshName}
                onChange={(e) => setSshName(e.target.value)}
                placeholder="e.g. Bastion Server sshd_config"
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Config Type</label>
              <select
                value={sshType}
                onChange={(e) => setSshType(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
              >
                <option value="sshd_config">Server (sshd_config)</option>
                <option value="ssh_config">Client (ssh_config)</option>
              </select>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="flex items-center justify-between">
              <label className="text-xs font-medium text-slate-300">Configuration Content</label>
              <button
                type="button"
                onClick={loadSampleSSH}
                className="text-[11px] text-cyan-400 hover:text-cyan-300 transition"
              >
                Load test sample
              </button>
            </div>
            <textarea
              rows={8}
              required
              value={sshContent}
              onChange={(e) => setSshContent(e.target.value)}
              placeholder="KexAlgorithms curve25519-sha256,sntrup761x25519-sha512@openssh.com&#10;HostKeyAlgorithms ssh-ed25519,rsa-sha2-512&#10;Ciphers aes256-gcm@openssh.com"
              className="w-full p-3 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
            />
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading || !sshContent.trim()}
              className="flex items-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-white text-xs font-semibold transition"
            >
              {loading && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
              <span>{loading ? 'Parsing...' : 'Parse SSH Directives'}</span>
            </button>
          </div>
        </form>
      )}
    </div>
  );
};
