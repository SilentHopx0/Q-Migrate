import React, { useState, useEffect, useCallback } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
} from 'recharts';
import {
  Play,
  RefreshCw,
  BarChart2,
  Trash2,
  Cpu,
  HardDrive,
  AlertTriangle,
} from 'lucide-react';
import { api, BenchmarkSuite } from '../api/client';

const KEM_OPTIONS = [
  'ECDH-X25519',
  'ECDH-P256',
  'ML-KEM-512',
  'ML-KEM-768',
  'ML-KEM-1024',
  'X25519MLKEM768',
];

const SIG_OPTIONS = [
  'RSA-2048-PSS',
  'ECDSA-P256',
  'Ed25519',
  'ML-DSA-44',
  'ML-DSA-65',
  'ML-DSA-87',
  'Ed25519+ML-DSA-65',
];

export const BenchmarkView: React.FC = () => {
  const [category, setCategory] = useState<'kem' | 'signature'>('kem');
  const [suiteName, setSuiteName] = useState('PQC vs. Classical KEM Baseline');
  const [selectedAlgos, setSelectedAlgos] = useState<string[]>([
    'ECDH-X25519',
    'ML-KEM-512',
    'ML-KEM-768',
    'ML-KEM-1024',
    'X25519MLKEM768',
  ]);
  const [iterations, setIterations] = useState(50);

  const [running, setRunning] = useState(false);
  const [loadingSuites, setLoadingSuites] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [suites, setSuites] = useState<BenchmarkSuite[]>([]);
  const [activeSuite, setActiveSuite] = useState<BenchmarkSuite | null>(null);

  const loadSuites = useCallback(async () => {
    setLoadingSuites(true);
    try {
      const list = await api.getBenchmarks();
      setSuites(list || []);
      if (list && list.length > 0 && !activeSuite) {
        const firstFull = await api.getBenchmark(list[0].id);
        setActiveSuite(firstFull);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingSuites(false);
    }
  }, [activeSuite]);

  useEffect(() => {
    loadSuites();
  }, [loadSuites]);

  const handleCategorySwitch = (nextCat: 'kem' | 'signature') => {
    setCategory(nextCat);
    if (nextCat === 'kem') {
      setSuiteName('PQC vs. Classical KEM Baseline');
      setSelectedAlgos(['ECDH-X25519', 'ML-KEM-512', 'ML-KEM-768', 'ML-KEM-1024', 'X25519MLKEM768']);
    } else {
      setSuiteName('PQC vs. Classical Signature Baseline');
      setSelectedAlgos(['RSA-2048-PSS', 'ECDSA-P256', 'Ed25519', 'ML-DSA-44', 'ML-DSA-65', 'Ed25519+ML-DSA-65']);
    }
  };

  const toggleAlgo = (algo: string) => {
    setSelectedAlgos((prev) =>
      prev.includes(algo) ? prev.filter((a) => a !== algo) : [...prev, algo]
    );
  };

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    if (selectedAlgos.length === 0) {
      setError('Select at least one algorithm to benchmark.');
      return;
    }
    setRunning(true);
    setError(null);
    try {
      const result = await api.runBenchmark({
        name: suiteName.trim() || `${category.toUpperCase()} Benchmark`,
        category,
        algorithms: selectedAlgos,
        iterations,
      });
      setActiveSuite(result);
      const list = await api.getBenchmarks();
      setSuites(list || []);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const handleSelectSuite = async (id: string) => {
    try {
      const detail = await api.getBenchmark(id);
      setActiveSuite(detail);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteSuite = async (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    try {
      await api.deleteBenchmark(id);
      if (activeSuite?.id === id) {
        setActiveSuite(null);
      }
      const list = await api.getBenchmarks();
      setSuites(list || []);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const availableOptions = category === 'kem' ? KEM_OPTIONS : SIG_OPTIONS;
  const chartData = (activeSuite?.results || []).map((r) => ({
    name: r.algorithm_name,
    KeyGen: r.keygen_avg_us,
    Op1: r.op1_avg_us,
    Op2: r.op2_avg_us,
    PublicKeyBytes: r.public_key_bytes,
    WireBytes: r.operation_type === 'kem' ? r.ciphertext_bytes : r.signature_bytes,
  }));

  const op1Label = activeSuite?.results?.[0]?.op1_name === 'sign' ? 'Sign (µs)' : 'Encapsulate (µs)';
  const op2Label = activeSuite?.results?.[0]?.op2_name === 'verify' ? 'Verify (µs)' : 'Decapsulate (µs)';
  const wireLabel = activeSuite?.results?.[0]?.operation_type === 'signature' ? 'Signature (Bytes)' : 'Ciphertext (Bytes)';

  return (
    <div className="space-y-6 max-w-6xl">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Performance & Byte-Size Benchmarks</h2>
          <p className="text-xs text-slate-400 mt-1">
            Measure real multi-iteration CPU latency (µs) and key/wire byte overhead across Classical, PQC, and Hybrid schemes.
          </p>
        </div>
        <button
          onClick={loadSuites}
          disabled={loadingSuites || running}
          className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition self-start sm:self-auto"
          title="Refresh benchmark suites"
        >
          <RefreshCw className={`w-4 h-4 ${loadingSuites ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Benchmark Builder Form */}
      <form onSubmit={handleRun} className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => handleCategorySwitch('kem')}
              className={`px-3.5 py-1.5 rounded-xl text-xs font-semibold transition ${
                category === 'kem'
                  ? 'bg-cyan-600 text-white shadow-sm'
                  : 'bg-slate-800 text-slate-400 hover:text-white'
              }`}
            >
              Key Encapsulation (KEM)
            </button>
            <button
              type="button"
              onClick={() => handleCategorySwitch('signature')}
              className={`px-3.5 py-1.5 rounded-xl text-xs font-semibold transition ${
                category === 'signature'
                  ? 'bg-cyan-600 text-white shadow-sm'
                  : 'bg-slate-800 text-slate-400 hover:text-white'
              }`}
            >
              Digital Signatures
            </button>
          </div>

          <div className="flex items-center gap-2 text-xs">
            <label className="text-slate-400">Iterations:</label>
            <select
              value={iterations}
              onChange={(e) => setIterations(Number(e.target.value))}
              className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-white font-mono text-xs"
            >
              <option value={10}>10</option>
              <option value={25}>25</option>
              <option value={50}>50 (Recommended)</option>
              <option value={100}>100</option>
              <option value={250}>250</option>
              <option value={500}>500</option>
            </select>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
          <div className="md:col-span-2 space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Benchmark Suite Label</label>
            <input
              type="text"
              value={suiteName}
              onChange={(e) => setSuiteName(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono focus:outline-none focus:border-cyan-500"
            />
          </div>
          <button
            type="submit"
            disabled={running || selectedAlgos.length === 0}
            className="flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-white text-xs font-bold transition shadow-md shadow-cyan-600/20 active:scale-95 h-[38px]"
          >
            {running ? <RefreshCw className="w-4 h-4 animate-spin" /> : <Play className="w-4 h-4 fill-white" />}
            <span>{running ? 'Running Benchmark...' : 'Run Benchmark Suite'}</span>
          </button>
        </div>

        <div className="space-y-2">
          <div className="text-xs font-medium text-slate-300">Algorithms Included</div>
          <div className="flex flex-wrap gap-2">
            {availableOptions.map((algo) => {
              const active = selectedAlgos.includes(algo);
              return (
                <button
                  key={algo}
                  type="button"
                  onClick={() => toggleAlgo(algo)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-mono border transition ${
                    active
                      ? 'bg-cyan-500/15 border-cyan-500 text-cyan-300 font-semibold'
                      : 'bg-slate-800/50 border-slate-700 text-slate-400 hover:text-white'
                  }`}
                >
                  {algo}
                </button>
              );
            })}
          </div>
        </div>
      </form>

      {/* Active Suite Results + Recharts Visualizations */}
      {activeSuite && activeSuite.results && activeSuite.results.length > 0 ? (
        <div className="space-y-6">
          {/* Header metadata */}
          <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-base font-bold text-white">{activeSuite.name}</h3>
              <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                {activeSuite.iterations} iterations per scheme • {activeSuite.host_info}
              </p>
            </div>
            <span className="text-[11px] px-2.5 py-1 rounded-full bg-cyan-500/10 text-cyan-300 border border-cyan-500/20 font-mono uppercase self-start sm:self-auto">
              {activeSuite.category} Suite
            </span>
          </div>

          {/* Two Charts Grid */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            {/* Latency Chart */}
            <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-4">
              <div className="flex items-center gap-2 text-xs font-bold text-white">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>Average Execution Latency (µs — Lower is Faster)</span>
              </div>
              <div className="h-72 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData} margin={{ top: 10, right: 10, left: 0, bottom: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis
                      dataKey="name"
                      tick={{ fill: '#94a3b8', fontSize: 10 }}
                      angle={-15}
                      textAnchor="end"
                      interval={0}
                    />
                    <YAxis tick={{ fill: '#94a3b8', fontSize: 10 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        borderRadius: '0.75rem',
                        fontSize: '11px',
                        color: '#f8fafc',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px', paddingTop: '8px' }} />
                    <Bar dataKey="KeyGen" name="KeyGen (µs)" fill="#06b6d4" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Op1" name={op1Label} fill="#8b5cf6" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Op2" name={op2Label} fill="#10b981" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Byte Footprint Chart */}
            <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-4">
              <div className="flex items-center gap-2 text-xs font-bold text-white">
                <HardDrive className="w-4 h-4 text-purple-400" />
                <span>Protocol Wire & Key Size Footprint (Bytes)</span>
              </div>
              <div className="h-72 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData} margin={{ top: 10, right: 10, left: 0, bottom: 20 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                    <XAxis
                      dataKey="name"
                      tick={{ fill: '#94a3b8', fontSize: 10 }}
                      angle={-15}
                      textAnchor="end"
                      interval={0}
                    />
                    <YAxis tick={{ fill: '#94a3b8', fontSize: 10 }} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        borderRadius: '0.75rem',
                        fontSize: '11px',
                        color: '#f8fafc',
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: '11px', paddingTop: '8px' }} />
                    <Bar dataKey="PublicKeyBytes" name="Public Key (B)" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="WireBytes" name={wireLabel} fill="#3b82f6" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Exact Metrics Table */}
          <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-3">
            <h4 className="text-xs font-bold text-white uppercase tracking-wider">Detailed Statistical Measurements</h4>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[10px] uppercase text-slate-400 border-b border-slate-800">
                  <tr>
                    <th className="py-2 pr-4">Algorithm</th>
                    <th className="py-2 pr-4">Class</th>
                    <th className="py-2 pr-4 text-right">KeyGen Avg / P95 (µs)</th>
                    <th className="py-2 pr-4 text-right">{op1Label} Avg / P95</th>
                    <th className="py-2 pr-4 text-right">{op2Label} Avg / P95</th>
                    <th className="py-2 pr-4 text-right">Public Key</th>
                    <th className="py-2 text-right">{wireLabel}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60 font-mono text-[11px]">
                  {activeSuite.results.map((r) => (
                    <tr key={r.id} className="hover:bg-slate-800/30">
                      <td className="py-2.5 pr-4 font-bold text-white">{r.algorithm_name}</td>
                      <td className="py-2.5 pr-4">
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] uppercase font-semibold ${
                            r.classification === 'pqc'
                              ? 'bg-emerald-500/10 text-emerald-400'
                              : r.classification === 'hybrid'
                              ? 'bg-purple-500/10 text-purple-400'
                              : 'bg-slate-700 text-slate-300'
                          }`}
                        >
                          {r.classification}
                        </span>
                      </td>
                      <td className="py-2.5 pr-4 text-right text-slate-300">
                        {r.keygen_avg_us} / <span className="text-slate-400">{r.keygen_p95_us}</span>
                      </td>
                      <td className="py-2.5 pr-4 text-right text-cyan-300">
                        {r.op1_avg_us} / <span className="text-slate-400">{r.op1_p95_us}</span>
                      </td>
                      <td className="py-2.5 pr-4 text-right text-emerald-300">
                        {r.op2_avg_us} / <span className="text-slate-400">{r.op2_p95_us}</span>
                      </td>
                      <td className="py-2.5 pr-4 text-right text-amber-300">{r.public_key_bytes} B</td>
                      <td className="py-2.5 text-right text-blue-300">
                        {r.operation_type === 'kem' ? r.ciphertext_bytes : r.signature_bytes} B
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      ) : (
        <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-8 text-center space-y-2">
          <BarChart2 className="w-8 h-8 text-cyan-400 mx-auto opacity-70" />
          <h3 className="text-sm font-bold text-white">No Benchmark Results Yet</h3>
          <p className="text-xs text-slate-400">
            Click &quot;Run Benchmark Suite&quot; above to run live multi-iteration benchmarks on this host.
          </p>
        </div>
      )}

      {/* Historical Benchmark Suites */}
      {suites.length > 0 && (
        <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-3">
          <h4 className="text-xs font-bold text-slate-300 uppercase tracking-wider">Saved Benchmark Runs</h4>
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2.5">
            {suites.map((s) => (
              <div
                key={s.id}
                onClick={() => handleSelectSuite(s.id)}
                className={`p-3 rounded-xl border cursor-pointer flex items-center justify-between transition ${
                  activeSuite?.id === s.id
                    ? 'bg-cyan-600/10 border-cyan-500'
                    : 'bg-slate-800/40 border-slate-800 hover:bg-slate-800/70'
                }`}
              >
                <div className="min-w-0 pr-2">
                  <div className="text-xs font-bold text-white truncate">{s.name}</div>
                  <div className="text-[10px] text-slate-400 font-mono mt-0.5">
                    {s.category} • {s.iterations} iters • {s.results_count || 0} algos
                  </div>
                </div>
                <button
                  onClick={(e) => handleDeleteSuite(e, s.id)}
                  className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition shrink-0"
                  title="Delete benchmark suite"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
