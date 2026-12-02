import React, { useState, useEffect, useCallback } from 'react';
import {
  Database,
  Search,
  Trash2,
  ChevronRight,
  RefreshCw,
  ExternalLink,
  Layers,
  FileCheck2,
  Terminal,
  Globe,
} from 'lucide-react';
import { api, AssetDetail } from '../api/client';
import { Asset } from '../types';

interface InventoryViewProps {
  onScanClick: () => void;
}

export const InventoryView: React.FC<InventoryViewProps> = ({ onScanClick }) => {
  const [assets, setAssets] = useState<Asset[]>([]);
  const [typeFilter, setTypeFilter] = useState<string>('all');
  const [reanalyzing, setReanalyzing] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Selected asset for modal / slide-over detail
  const [selectedAssetId, setSelectedAssetId] = useState<string | null>(null);
  const [assetDetail, setAssetDetail] = useState<AssetDetail | null>(null);
  const [loadingDetail, setLoadingDetail] = useState(false);

  const fetchAssets = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getAssets();
      setAssets(data);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchAssets();
  }, [fetchAssets]);

  const handleSelectAsset = async (id: string) => {
    setSelectedAssetId(id);
    setLoadingDetail(true);
    try {
      const detail = await api.getAsset(id);
      setAssetDetail(detail);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingDetail(false);
    }
  };

  const handleDelete = async (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    if (!window.confirm('Are you sure you want to delete this cryptographic asset and all its observations?')) {
      return;
    }
    try {
      await api.deleteAsset(id);
      if (selectedAssetId === id) {
        setSelectedAssetId(null);
        setAssetDetail(null);
      }
      fetchAssets();
    } catch (err: unknown) {
      alert(`Delete failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  };

  const handleReanalyze = async (id: string) => {
    setReanalyzing(true);
    setError(null);
    try {
      await api.reanalyzeAsset(id);
      const detail = await api.getAsset(id);
      setAssetDetail(detail);
      fetchAssets();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setReanalyzing(false);
    }
  };

  const filteredAssets = assets.filter((a) => typeFilter === 'all' || a.asset_type === typeFilter);

  return (
    <div className="space-y-6 max-w-6xl">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Cryptographic Asset Inventory</h2>
          <p className="text-xs text-slate-400 mt-1">
            Central catalog of discovered TLS endpoints, imported certificates, and SSH assets.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={fetchAssets}
            disabled={loading}
            className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition"
            title="Refresh inventory"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
          <button
            onClick={onScanClick}
            className="flex items-center gap-1.5 px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold shadow-md shadow-cyan-600/20 transition active:scale-95"
          >
            <Search className="w-3.5 h-3.5" />
            <span>Discover Asset</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs">
          {error}
        </div>
      )}

      {loading && assets.length === 0 ? (
        <div className="py-12 text-center text-xs text-slate-400">Loading asset inventory...</div>
      ) : assets.length === 0 ? (
        /* Empty State */
        <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-8 text-center space-y-4">
          <div className="w-12 h-12 rounded-2xl bg-slate-800 flex items-center justify-center mx-auto text-cyan-400 border border-slate-700">
            <Database className="w-6 h-6" />
          </div>
          <div className="max-w-md mx-auto space-y-1.5">
            <h3 className="text-sm font-bold text-white">No Assets in Inventory Yet</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Scan a TLS endpoint or upload a certificate file to inspect key exchange algorithms and certificate trust chains.
            </p>
          </div>
          <button
            onClick={onScanClick}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition"
          >
            <span>Scan First Asset</span>
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Left Column: Asset List */}
          <div className="lg:col-span-1 space-y-3">
            <div className="flex flex-wrap gap-1.5">
              {[
                { id: 'all', label: `All (${assets.length})` },
                { id: 'tls_endpoint', label: 'TLS' },
                { id: 'x509_certificate', label: 'Certs' },
                { id: 'ssh_config', label: 'SSH' },
              ].map((pill) => (
                <button
                  key={pill.id}
                  onClick={() => setTypeFilter(pill.id)}
                  className={`px-2.5 py-1 rounded-lg text-[11px] font-medium transition ${
                    typeFilter === pill.id
                      ? 'bg-cyan-600 text-white'
                      : 'bg-slate-800/70 text-slate-400 hover:text-white'
                  }`}
                >
                  {pill.label}
                </button>
              ))}
            </div>
            <div className="text-xs font-semibold text-slate-400 uppercase tracking-wider px-1">
              Cataloged Assets ({filteredAssets.length})
            </div>
            <div className="space-y-2">
              {filteredAssets.map((item) => {
                const isSelected = selectedAssetId === item.id;
                return (
                  <div
                    key={item.id}
                    onClick={() => handleSelectAsset(item.id)}
                    className={`p-3.5 rounded-xl border cursor-pointer transition flex items-center justify-between ${
                      isSelected
                        ? 'bg-cyan-600/10 border-cyan-500 shadow-sm'
                        : 'bg-slate-900/60 hover:bg-slate-800/80 border-slate-800/80'
                    }`}
                  >
                    <div className="space-y-1 min-w-0 pr-2">
                      <div className="flex items-center gap-2">
                        <span className="font-bold text-xs text-white truncate">{item.name}</span>
                      </div>
                      <div className="flex items-center gap-2 text-[10px] text-slate-400 font-mono">
                        <span className="capitalize">{item.asset_type.replace('_', ' ')}</span>
                        <span>•</span>
                        <span className="truncate">{item.target}</span>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 shrink-0">
                      <button
                        onClick={(e) => handleDelete(e, item.id)}
                        className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition"
                        title="Delete asset"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                      <ChevronRight className={`w-4 h-4 ${isSelected ? 'text-cyan-400' : 'text-slate-600'}`} />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Right Column: Asset Details */}
          <div className="lg:col-span-2">
            {!selectedAssetId ? (
              <div className="h-full min-h-[300px] flex flex-col items-center justify-center p-8 rounded-2xl bg-slate-900/40 border border-slate-800 text-slate-500 text-xs space-y-2">
                <ExternalLink className="w-8 h-8 opacity-40" />
                <span>Select an asset on the left to inspect its cryptographic breakdown.</span>
              </div>
            ) : loadingDetail ? (
              <div className="py-16 text-center text-xs text-slate-400">Loading asset details...</div>
            ) : assetDetail ? (
              <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-6">
                {/* Header */}
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-4">
                  <div>
                    <h3 className="text-base font-bold text-white">{assetDetail.asset.name}</h3>
                    <p className="text-xs text-slate-400 font-mono mt-0.5">{assetDetail.asset.target}</p>
                  </div>
                  <div className="flex items-center gap-2 self-start sm:self-auto">
                    <button
                      onClick={() => handleReanalyze(assetDetail.asset.id)}
                      disabled={reanalyzing}
                      className="flex items-center gap-1.5 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-[11px] font-medium border border-slate-700 transition disabled:opacity-50"
                      title="Re-run cryptographic risk normalization on saved observations"
                    >
                      <RefreshCw className={`w-3 h-3 ${reanalyzing ? 'animate-spin' : ''}`} />
                      <span>{reanalyzing ? 'Analyzing...' : 'Re-analyze'}</span>
                    </button>
                    <span className="text-[11px] font-mono px-2.5 py-1 rounded-full bg-slate-800 text-slate-300">
                      {assetDetail.asset.asset_type}
                    </span>
                  </div>
                </div>

                {/* Normalized Findings (Role Separation: KEX vs. Certificate) */}
                <div className="space-y-3">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
                    <Layers className="w-4 h-4 text-cyan-400" />
                    <span>Identified Cryptographic Primitives</span>
                  </div>

                  <div className="space-y-2">
                    {(assetDetail.findings || []).map((f) => (
                      <div
                        key={f.id}
                        className="p-3 rounded-xl bg-slate-800/40 border border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-mono text-xs font-bold text-white">{f.algorithm_name}</span>
                            {f.hndl_relevant && (
                              <span className="px-1.5 py-0.5 rounded text-[9px] font-bold uppercase bg-amber-500/10 text-amber-400 border border-amber-500/20">
                                HNDL Exposure
                              </span>
                            )}
                          </div>
                          <div className="text-[10px] text-slate-400 font-mono">
                            Role: <span className="text-slate-300">{f.component_role}</span>
                            {f.key_size_bits > 0 && ` • ${f.key_size_bits} bits`}
                          </div>
                        </div>

                        <span
                          className={`text-[10px] font-mono px-2 py-0.5 rounded uppercase font-semibold self-start sm:self-auto ${
                            f.quantum_vulnerability === 'broken_by_shor'
                              ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                              : f.quantum_vulnerability === 'weakened_by_grover'
                              ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                              : 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                          }`}
                        >
                          {f.quantum_vulnerability?.replace(/_/g, ' ') || 'Unknown'}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>

                {/* SSH Configuration Directives if any */}
                {assetDetail.ssh_observation && (
                  <div className="space-y-3 border-t border-slate-800 pt-4">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
                      <Terminal className="w-4 h-4 text-emerald-400" />
                      <span>Configured OpenSSH Directives ({assetDetail.ssh_observation.config_type})</span>
                    </div>

                    <div className="p-4 rounded-xl bg-slate-800/30 border border-slate-800 text-xs space-y-3 font-mono">
                      {(assetDetail.ssh_observation.kex_algorithms || []).length > 0 && (
                        <div>
                          <div className="text-[10px] uppercase font-bold text-slate-400 mb-1.5">
                            Key Exchange Algorithms (KexAlgorithms)
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {(assetDetail.ssh_observation.kex_algorithms || []).map((k) => (
                              <span
                                key={k}
                                className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[11px] border border-slate-700"
                              >
                                {k}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {(assetDetail.ssh_observation.host_key_algorithms || []).length > 0 && (
                        <div>
                          <div className="text-[10px] uppercase font-bold text-slate-400 mb-1.5">
                            Host Key Algorithms (HostKeyAlgorithms)
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {(assetDetail.ssh_observation.host_key_algorithms || []).map((h) => (
                              <span
                                key={h}
                                className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[11px] border border-slate-700"
                              >
                                {h}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {(assetDetail.ssh_observation.ciphers || []).length > 0 && (
                        <div>
                          <div className="text-[10px] uppercase font-bold text-slate-400 mb-1.5">
                            Symmetric Ciphers (Ciphers)
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {(assetDetail.ssh_observation.ciphers || []).map((c) => (
                              <span
                                key={c}
                                className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[11px] border border-slate-700"
                              >
                                {c}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}

                      {(assetDetail.ssh_observation.macs || []).length > 0 && (
                        <div>
                          <div className="text-[10px] uppercase font-bold text-slate-400 mb-1.5">
                            Message Authentication Codes (MACs)
                          </div>
                          <div className="flex flex-wrap gap-1.5">
                            {(assetDetail.ssh_observation.macs || []).map((m) => (
                              <span
                                key={m}
                                className="px-2 py-0.5 rounded bg-slate-800 text-slate-300 text-[11px] border border-slate-700"
                              >
                                {m}
                              </span>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  </div>
                )}

                {/* TLS Handshake Details if any */}
                {assetDetail.tls_observation && (
                  <div className="space-y-3 border-t border-slate-800 pt-4">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
                      <Globe className="w-4 h-4 text-cyan-400" />
                      <span>Negotiated TLS Parameters</span>
                    </div>

                    <div className="p-4 rounded-xl bg-slate-800/30 border border-slate-800 text-xs space-y-2">
                      <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] text-slate-400">
                        <div>
                          <span className="text-slate-500">Protocol Version:</span>{' '}
                          <span className="text-white font-mono font-semibold">{assetDetail.tls_observation.tls_version}</span>
                        </div>
                        <div>
                          <span className="text-slate-500">Cipher Suite:</span>{' '}
                          <span className="text-white font-mono font-semibold">{assetDetail.tls_observation.cipher_suite}</span>
                        </div>
                        <div>
                          <span className="text-slate-500">Key Exchange Group:</span>{' '}
                          <span className="text-cyan-300 font-mono font-semibold">
                            {assetDetail.tls_observation.key_exchange_group || 'Standard'}
                          </span>
                        </div>
                        <div>
                          <span className="text-slate-500">ALPN Protocol:</span>{' '}
                          <span className="text-slate-300 font-mono">{assetDetail.tls_observation.alpn_protocol || 'None'}</span>
                        </div>
                      </div>
                    </div>
                  </div>
                )}

                {/* Certificate Chain Details if any */}
                {(assetDetail.certificates || []).length > 0 && (
                  <div className="space-y-3 border-t border-slate-800 pt-4">
                    <div className="flex items-center gap-2 text-xs font-semibold text-slate-300">
                      <FileCheck2 className="w-4 h-4 text-indigo-400" />
                      <span>Presented X.509 Certificate Chain</span>
                    </div>

                    <div className="space-y-2">
                      {(assetDetail.certificates || []).map((cert) => (
                        <div
                          key={cert.serial_number + cert.chain_position}
                          className="p-3.5 rounded-xl bg-slate-800/30 border border-slate-800 text-xs space-y-2"
                        >
                          <div className="flex items-center justify-between">
                            <span className="font-semibold text-white">
                              {cert.chain_position === 0 ? 'Leaf Certificate' : `Intermediate CA (${cert.chain_position})`}
                            </span>
                            <span className="text-[10px] text-slate-400 font-mono">
                              {cert.is_self_signed ? 'Self-Signed' : 'CA Issued'}
                            </span>
                          </div>

                          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 text-[11px] text-slate-400">
                            <div>
                              <span className="text-slate-500">Subject:</span>{' '}
                              <span className="text-slate-300 font-mono">{cert.subject}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">Issuer:</span>{' '}
                              <span className="text-slate-300 font-mono">{cert.issuer}</span>
                            </div>
                            <div>
                              <span className="text-slate-500">Public Key:</span>{' '}
                              <span className="text-slate-300 font-mono">
                                {cert.public_key_algorithm} ({cert.public_key_bits} bits)
                              </span>
                            </div>
                            <div>
                              <span className="text-slate-500">Signature:</span>{' '}
                              <span className="text-slate-300 font-mono">{cert.signature_algorithm}</span>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            ) : null}
          </div>
        </div>
      )}
    </div>
  );
};
