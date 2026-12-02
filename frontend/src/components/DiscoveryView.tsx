import React, { useState } from 'react';
import { Search, Upload, Terminal, ShieldCheck, Lock, AlertCircle, CheckCircle2, RefreshCw } from 'lucide-react';
import { api } from '../api/client';

interface DiscoveryViewProps {
  onSuccess?: () => void;
}

export const DiscoveryView: React.FC<DiscoveryViewProps> = ({ onSuccess }) => {
  const [tab, setTab] = useState<'tls' | 'cert' | 'ssh'>('tls');

  // TLS form state
  const [host, setHost] = useState('127.0.0.1');
  const [port, setPort] = useState('8443');
  const [sni, setSni] = useState('lab.local');
  const [authorized, setAuthorized] = useState(false);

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

  const handleTLSScan = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authorized) {
      setError('You must confirm authorization before scanning an endpoint.');
      return;
    }
    setLoading(true);
    setError(null);
    setSuccessMessage(null);

    try {
      const portNum = parseInt(port, 10) || 443;
      await api.discoverTLS({
        name: `${host}:${portNum}`,
        host,
        port: portNum,
        sni,
        verify_tls_chain: false,
        authorized_confirmed: true,
        authorization_note: 'Operator confirmed inspection via Q-Migrate Web UI',
      });
      setSuccessMessage(`Successfully inspected ${host}:${portNum}! Observations and cryptographic findings saved to inventory.`);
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
        <form onSubmit={handleTLSScan} className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-5">
          <div className="space-y-1">
            <h3 className="text-sm font-bold text-white">Target Endpoint Information</h3>
            <p className="text-xs text-slate-400">
              Performs a clean, single TLS 1.2/1.3 handshake to inspect negotiated cipher suites, key exchange groups, and public certificate chains.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="md:col-span-2 space-y-1.5">
              <label className="text-xs font-medium text-slate-300">Hostname or IP Address</label>
              <input
                type="text"
                required
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="e.g. 127.0.0.1 or api.example.com"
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
            <label className="text-xs font-medium text-slate-300">SNI (Server Name Indication)</label>
            <input
              type="text"
              value={sni}
              onChange={(e) => setSni(e.target.value)}
              placeholder="lab.local"
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
            />
          </div>

          {/* Authorization Checkbox */}
          <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-800 space-y-2">
            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
                className="mt-0.5 rounded bg-slate-800 border-slate-700 text-cyan-600 focus:ring-0"
              />
              <div className="text-xs space-y-0.5">
                <span className="font-semibold text-slate-200">
                  I confirm this is an authorized target or a local lab service
                </span>
                <p className="text-slate-400">
                  Q-Migrate requires explicit authorization to probe network endpoints. Probes are non-invasive handshakes only.
                </p>
              </div>
            </label>
          </div>

          <div className="flex items-center justify-between pt-2">
            <span className="text-xs text-slate-400 flex items-center gap-1.5">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>Bounded timeout & SSRF protection enabled</span>
            </span>
            <button
              type="submit"
              disabled={loading || !authorized || !host}
              className="flex items-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 disabled:hover:bg-cyan-600 text-white text-xs font-semibold transition active:scale-95 shadow-md shadow-cyan-600/20"
            >
              {loading && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
              <span>{loading ? 'Probing Handshake...' : 'Analyze Endpoint'}</span>
            </button>
          </div>
        </form>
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
