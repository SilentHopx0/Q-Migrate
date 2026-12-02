import React, { useState, useEffect, useCallback } from 'react';
import {
  FlaskConical,
  Play,
  CheckCircle2,
  XCircle,
  KeyRound,
  FileSignature,
  ShieldCheck,
  RefreshCw,
  Clock,
  Lock,
  AlertTriangle,
} from 'lucide-react';
import {
  api,
  KEMSimulationResponse,
  SignatureSimulationResponse,
  SimulationSummary,
} from '../api/client';

export const SimulationView: React.FC = () => {
  const [tab, setTab] = useState<'kem' | 'signature'>('kem');

  // KEM state
  const [selectedKEM, setSelectedKEM] = useState('X25519MLKEM768');
  const [payloadText, setPayloadText] = useState(
    'Sensitive payload to protect against Harvest-Now, Decrypt-Later attacks.'
  );
  const [encryptAEAD, setEncryptAEAD] = useState(true);
  const [kemLoading, setKemLoading] = useState(false);
  const [kemResult, setKemResult] = useState<KEMSimulationResponse | null>(null);

  // Signature state
  const [selectedSig, setSelectedSig] = useState('ML-DSA-65');
  const [sigMessage, setSigMessage] = useState(
    'Q-Migrate verified software manifest & artifact integrity check.'
  );
  const [tamperTest, setTamperTest] = useState(true);
  const [sigLoading, setSigLoading] = useState(false);
  const [sigResult, setSigResult] = useState<SignatureSimulationResponse | null>(null);

  // Shared state & history
  const [error, setError] = useState<string | null>(null);
  const [history, setHistory] = useState<SimulationSummary[]>([]);
  const [loadingHistory, setLoadingHistory] = useState(false);

  const kemSchemes = [
    { id: 'ECDH-X25519', label: 'Classical ECDH', badge: 'Broken by Shor' },
    { id: 'ECDH-P256', label: 'Classical NIST P-256', badge: 'Broken by Shor' },
    { id: 'ML-KEM-512', label: 'FIPS 203 Level 1', badge: 'Post-Quantum' },
    { id: 'ML-KEM-768', label: 'FIPS 203 Level 3', badge: 'Post-Quantum' },
    { id: 'ML-KEM-1024', label: 'FIPS 203 Level 5', badge: 'Post-Quantum' },
    { id: 'X25519MLKEM768', label: 'TLS 1.3 Hybrid KEM', badge: 'Hybrid' },
  ];

  const sigSchemes = [
    { id: 'RSA-2048-PSS', label: 'Classical RSA-PSS', badge: 'Broken by Shor' },
    { id: 'ECDSA-P256', label: 'Classical ECDSA', badge: 'Broken by Shor' },
    { id: 'Ed25519', label: 'Classical EdDSA', badge: 'Broken by Shor' },
    { id: 'ML-DSA-44', label: 'FIPS 204 Level 2', badge: 'Post-Quantum' },
    { id: 'ML-DSA-65', label: 'FIPS 204 Level 3', badge: 'Post-Quantum' },
    { id: 'ML-DSA-87', label: 'FIPS 204 Level 5', badge: 'Post-Quantum' },
    { id: 'Ed25519+ML-DSA-65', label: 'Dual-Signature Lab', badge: 'Hybrid' },
  ];

  const loadHistory = useCallback(async () => {
    setLoadingHistory(true);
    try {
      const list = await api.getSimulations(12);
      setHistory(list || []);
    } catch {
      // Keep UI functional even if initial history list fails
    } finally {
      setLoadingHistory(false);
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleRunKEM = async () => {
    setKemLoading(true);
    setError(null);
    try {
      const res = await api.simulateKEM({
        scheme: selectedKEM,
        payload_text: payloadText,
        encrypt_payload_aes256_gcm: encryptAEAD,
      });
      setKemResult(res);
      loadHistory();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setKemLoading(false);
    }
  };

  const handleRunSignature = async () => {
    setSigLoading(true);
    setError(null);
    try {
      const res = await api.simulateSignature({
        scheme: selectedSig,
        message: sigMessage,
        tamper_test: tamperTest,
      });
      setSigResult(res);
      loadHistory();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSigLoading(false);
    }
  };

  return (
    <div className="space-y-6 max-w-5xl">
      <div>
        <h2 className="text-xl font-bold text-white tracking-tight">Post-Quantum Migration Simulator</h2>
        <p className="text-xs text-slate-400 mt-1">
          Execute real Key Encapsulation (ML-KEM) and Digital Signature (ML-DSA) operations in memory via Cloudflare CIRCL and Go Stdlib.
        </p>
      </div>

      {/* Mode Switcher */}
      <div className="flex flex-wrap gap-2 p-1.5 rounded-2xl bg-slate-900/80 border border-slate-800 w-fit">
        <button
          onClick={() => {
            setTab('kem');
            setError(null);
          }}
          className={`flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition ${
            tab === 'kem'
              ? 'bg-cyan-600 text-white shadow-md shadow-cyan-600/20'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          <KeyRound className="w-3.5 h-3.5" />
          <span>Key Encapsulation (KEM + AES-256-GCM)</span>
        </button>
        <button
          onClick={() => {
            setTab('signature');
            setError(null);
          }}
          className={`flex items-center gap-2 px-4 py-2 rounded-xl text-xs font-semibold transition ${
            tab === 'signature'
              ? 'bg-cyan-600 text-white shadow-md shadow-cyan-600/20'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          <FileSignature className="w-3.5 h-3.5" />
          <span>Digital Signatures (ML-DSA / Dual Hybrid)</span>
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Ephemeral Privacy Notice */}
      <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-300 text-xs flex items-center gap-2.5">
        <Lock className="w-4 h-4 shrink-0 text-emerald-400" />
        <span>
          <strong>Ephemeral In-Memory Execution:</strong> Keys are generated using OS CSPRNG inside Go memory, tested end-to-end, and immediately discarded. Private keys are never returned or saved to SQLite.
        </span>
      </div>

      {/* KEM Simulation Sandbox */}
      {tab === 'kem' && (
        <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-6">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div className="flex items-center gap-2.5">
              <div className="p-2 rounded-xl bg-purple-500/10 text-purple-400 border border-purple-500/20">
                <FlaskConical className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white">KEM Key Exchange + AEAD Sandbox</h3>
                <p className="text-xs text-slate-400">
                  Tests KeyGen &rarr; Encapsulate &rarr; Decapsulate + HKDF-SHA256 / AES-256-GCM payload wrapping
                </p>
              </div>
            </div>
            <span className="text-[11px] px-2.5 py-1 rounded-full bg-slate-800 text-slate-300 font-mono">
              FIPS 203 / ECDH
            </span>
          </div>

          <div className="space-y-2">
            <label className="text-xs font-semibold text-slate-300">Select Key Exchange Scheme</label>
            <div className="grid grid-cols-2 md:grid-cols-3 gap-2.5">
              {kemSchemes.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setSelectedKEM(s.id)}
                  className={`p-3 rounded-xl text-left border transition ${
                    selectedKEM === s.id
                      ? 'bg-cyan-600/10 border-cyan-500 text-cyan-300 shadow-sm'
                      : 'bg-slate-800/40 border-slate-800 text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  <div className="font-mono text-xs font-bold">{s.id}</div>
                  <div className="flex items-center justify-between text-[10px] mt-1">
                    <span className="text-slate-400">{s.label}</span>
                    <span
                      className={`font-semibold ${
                        s.badge === 'Post-Quantum'
                          ? 'text-emerald-400'
                          : s.badge === 'Hybrid'
                          ? 'text-purple-400'
                          : 'text-amber-400'
                      }`}
                    >
                      {s.badge}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-3">
            <div className="space-y-1.5">
              <label className="text-xs font-semibold text-slate-300">Test Plaintext Payload (Encrypted via Shared Secret)</label>
              <input
                type="text"
                value={payloadText}
                onChange={(e) => setPayloadText(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
              />
            </div>

            <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={encryptAEAD}
                onChange={(e) => setEncryptAEAD(e.target.checked)}
                className="rounded border-slate-600 bg-slate-800 text-cyan-500 focus:ring-cyan-500"
              />
              <span>Verify full HKDF-SHA256 key derivation + AES-256-GCM encryption/decryption roundtrip</span>
            </label>
          </div>

          <button
            onClick={handleRunKEM}
            disabled={kemLoading}
            className="w-full flex items-center justify-center gap-2 py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-bold transition shadow-lg shadow-cyan-600/20 active:scale-95"
          >
            {kemLoading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4 fill-white" />}
            <span>{kemLoading ? 'Running Ephemeral KEM Roundtrip...' : 'Execute Live KEM Roundtrip'}</span>
          </button>

          {kemResult && (
            <div className="rounded-xl bg-slate-800/50 border border-slate-700/80 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold">
                <div className="flex items-center gap-3">
                  <span className="flex items-center gap-1.5 text-emerald-400">
                    {kemResult.shared_secret_matched ? (
                      <CheckCircle2 className="w-4 h-4" />
                    ) : (
                      <XCircle className="w-4 h-4 text-rose-400" />
                    )}
                    <span>
                      {kemResult.shared_secret_matched
                        ? 'Shared Secrets Matched (Constant-Time Verified)'
                        : 'Shared Secret Mismatch'}
                    </span>
                  </span>
                  {kemResult.aead_round_trip_verified && (
                    <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20 text-emerald-300 text-[10px] font-mono">
                      AES-256-GCM Verified
                    </span>
                  )}
                </div>
                <span className="text-slate-400 font-mono text-[11px] flex items-center gap-1">
                  <Clock className="w-3.5 h-3.5" />
                  <span>Total: {kemResult.timings_us.total} µs</span>
                </span>
              </div>

              <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
                  <span className="text-slate-400 block text-[11px]">Public Key Size</span>
                  <span className="text-lg font-mono font-bold text-white mt-1 block">
                    {kemResult.sizes_bytes.public_key} <span className="text-xs font-normal text-slate-400">B</span>
                  </span>
                  <span className="text-[10px] text-slate-400">KeyGen: {kemResult.timings_us.keygen} µs</span>
                </div>
                <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
                  <span className="text-slate-400 block text-[11px]">Ciphertext Size</span>
                  <span className="text-lg font-mono font-bold text-cyan-400 mt-1 block">
                    {kemResult.sizes_bytes.ciphertext} <span className="text-xs font-normal text-slate-400">B</span>
                  </span>
                  <span className="text-[10px] text-slate-400">Encapsulate: {kemResult.timings_us.encapsulate} µs</span>
                </div>
                <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
                  <span className="text-slate-400 block text-[11px]">Shared Secret</span>
                  <span className="text-lg font-mono font-bold text-emerald-400 mt-1 block">
                    {kemResult.sizes_bytes.shared_secret} <span className="text-xs font-normal text-slate-400">B</span>
                  </span>
                  <span className="text-[10px] text-slate-400">Decapsulate: {kemResult.timings_us.decapsulate} µs</span>
                </div>
                <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
                  <span className="text-slate-400 block text-[11px]">AEAD Sealed Size</span>
                  <span className="text-lg font-mono font-bold text-purple-300 mt-1 block">
                    {kemResult.sizes_bytes.aead_ciphertext || 0}{' '}
                    <span className="text-xs font-normal text-slate-400">B</span>
                  </span>
                  <span className="text-[10px] text-slate-400">Private Key Stored: Never</span>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Signature Simulation Sandbox */}
      {tab === 'signature' && (
        <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-6">
          <div className="flex items-center justify-between border-b border-slate-800 pb-4">
            <div className="flex items-center gap-2.5">
              <div className="p-2 rounded-xl bg-indigo-500/10 text-indigo-400 border border-indigo-500/20">
                <FileSignature className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white">Digital Signature & Tamper Verification Sandbox</h3>
                <p className="text-xs text-slate-400">
                  Tests KeyGen &rarr; Sign &rarr; Verify plus bit-flip integrity rejection
                </p>
              </div>
            </div>
            <span className="text-[11px] px-2.5 py-1 rounded-full bg-slate-800 text-slate-300 font-mono">
              FIPS 204 / Classical / Dual
            </span>
          </div>

          <div className="space-y-2">
            <label className="text-xs font-semibold text-slate-300">Select Signature Algorithm</label>
            <div className="grid grid-cols-2 md:grid-cols-4 gap-2.5">
              {sigSchemes.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => setSelectedSig(s.id)}
                  className={`p-3 rounded-xl text-left border transition ${
                    selectedSig === s.id
                      ? 'bg-cyan-600/10 border-cyan-500 text-cyan-300 shadow-sm'
                      : 'bg-slate-800/40 border-slate-800 text-slate-300 hover:bg-slate-800'
                  }`}
                >
                  <div className="font-mono text-xs font-bold truncate">{s.id}</div>
                  <div className="flex items-center justify-between text-[10px] mt-1">
                    <span className="text-slate-400 truncate pr-1">{s.label}</span>
                    <span
                      className={`font-semibold shrink-0 ${
                        s.badge === 'Post-Quantum'
                          ? 'text-emerald-400'
                          : s.badge === 'Hybrid'
                          ? 'text-purple-400'
                          : 'text-amber-400'
                      }`}
                    >
                      {s.badge}
                    </span>
                  </div>
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-3">
            <div className="space-y-1.5">
              <label className="text-xs font-semibold text-slate-300">Artifact / Message to Sign</label>
              <input
                type="text"
                value={sigMessage}
                onChange={(e) => setSigMessage(e.target.value)}
                className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500 transition"
              />
            </div>

            <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={tamperTest}
                onChange={(e) => setTamperTest(e.target.checked)}
                className="rounded border-slate-600 bg-slate-800 text-cyan-500 focus:ring-cyan-500"
              />
              <span>Execute tamper-resistance check (flip 1 bit in message and verify signature rejects it)</span>
            </label>
          </div>

          <button
            onClick={handleRunSignature}
            disabled={sigLoading}
            className="w-full flex items-center justify-center gap-2 py-3 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-bold transition shadow-lg shadow-cyan-600/20 active:scale-95"
          >
            {sigLoading ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4 fill-white" />}
            <span>{sigLoading ? 'Signing & Verifying in Memory...' : 'Execute Live Signature Roundtrip'}</span>
          </button>

          {sigResult && (
            <div className="rounded-xl bg-slate-800/50 border border-slate-700/80 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-semibold">
                <div className="flex items-center gap-3">
                  <span className="flex items-center gap-1.5 text-emerald-400">
                    {sigResult.signature_verified ? (
                      <CheckCircle2 className="w-4 h-4" />
                    ) : (
                      <XCircle className="w-4 h-4 text-rose-400" />
                    )}
                    <span>{sigResult.signature_verified ? 'Signature Valid' : 'Signature Verification Failed'}</span>
                  </span>
                  {sigResult.tamper_rejected && (
                    <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20 text-emerald-300 text-[10px] font-mono">
                      Tamper Rejected
                    </span>
                  )}
                </div>
                <span className="text-slate-400 font-mono text-[11px]">Total: {sigResult.timings_us.total} µs</span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
                  <span className="text-slate-400 block text-[11px]">Public Key Size</span>
                  <span className="text-lg font-mono font-bold text-white mt-1 block">
                    {sigResult.sizes_bytes.public_key} <span className="text-xs font-normal text-slate-400">B</span>
                  </span>
                  <span className="text-[10px] text-slate-400">KeyGen: {sigResult.timings_us.keygen} µs</span>
                </div>
                <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
                  <span className="text-slate-400 block text-[11px]">Signature Size</span>
                  <span className="text-lg font-mono font-bold text-cyan-400 mt-1 block">
                    {sigResult.sizes_bytes.signature} <span className="text-xs font-normal text-slate-400">B</span>
                  </span>
                  <span className="text-[10px] text-slate-400">Sign: {sigResult.timings_us.sign} µs</span>
                </div>
                <div className="p-3 rounded-lg bg-slate-900/60 border border-slate-800">
                  <span className="text-slate-400 block text-[11px]">Verify Time</span>
                  <span className="text-lg font-mono font-bold text-emerald-400 mt-1 block">
                    {sigResult.timings_us.verify} <span className="text-xs font-normal text-slate-400">µs</span>
                  </span>
                  <span className="text-[10px] text-slate-400">Private Key Stored: Never</span>
                </div>
              </div>

              <div className="p-3 rounded-lg bg-slate-900/50 border border-slate-800 text-[11px] text-slate-300 flex items-start gap-2">
                <ShieldCheck className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                <span>{sigResult.interoperability_notice}</span>
              </div>
            </div>
          )}
        </div>
      )}

      {/* Recent Simulations History */}
      <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-white">Recent In-Memory Simulation Runs (Non-Secret Metrics Only)</h3>
          <button
            onClick={loadHistory}
            disabled={loadingHistory}
            className="text-xs text-slate-400 hover:text-white flex items-center gap-1 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loadingHistory ? 'animate-spin' : ''}`} />
            <span>Refresh</span>
          </button>
        </div>

        {history.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-500">
            No simulation runs recorded yet. Execute a KEM or Signature test above to populate history.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="text-[10px] uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="py-2 pr-4">Scheme</th>
                  <th className="py-2 pr-4">Mode</th>
                  <th className="py-2 pr-4">Status</th>
                  <th className="py-2 pr-4 text-right">PubKey</th>
                  <th className="py-2 pr-4 text-right">CT / Sig</th>
                  <th className="py-2 text-right">Duration</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                {history.map((run) => (
                  <tr key={run.id} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-4 font-bold text-white">{run.scheme_name}</td>
                    <td className="py-2.5 pr-4 text-slate-400">{run.mode}</td>
                    <td className="py-2.5 pr-4">
                      {run.verified ? (
                        <span className="text-emerald-400">Verified</span>
                      ) : (
                        <span className="text-rose-400">Failed</span>
                      )}
                    </td>
                    <td className="py-2.5 pr-4 text-right text-slate-300">{run.public_key_bytes} B</td>
                    <td className="py-2.5 pr-4 text-right text-cyan-300">
                      {run.ciphertext_bytes > 0 ? `${run.ciphertext_bytes} B (CT)` : `${run.signature_bytes} B (Sig)`}
                    </td>
                    <td className="py-2.5 text-right text-slate-300">{run.total_duration_us} µs</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
