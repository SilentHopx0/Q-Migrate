import React, { useState, useEffect } from 'react';
import {
  BarChart,
  Bar,
  PieChart,
  Pie,
  Cell,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  CartesianGrid,
} from 'recharts';
import {
  ArrowRight,
  Sparkles,
  KeyRound,
  Layers,
  HelpCircle,
  Clock,
  Compass,
  Activity,
} from 'lucide-react';
import { CapabilitiesData } from '../types';
import { api, InventorySummary } from '../api/client';

interface DashboardProps {
  capabilities: CapabilitiesData | null;
  loading: boolean;
  onNavigate: (tab: string) => void;
}

const VULN_COLORS: Record<string, string> = {
  broken_by_shor: '#f43f5e',
  deprecated_classical: '#e11d48',
  weakened_by_grover: '#f59e0b',
  hybrid_transitional: '#a855f7',
  quantum_adequate_symmetric: '#10b981',
  quantum_resistant: '#06b6d4',
};

export const Dashboard: React.FC<DashboardProps> = ({
  capabilities,
  loading,
  onNavigate,
}) => {
  const [activeFilter, setActiveFilter] = useState<'all' | 'pqc' | 'hybrid' | 'classical'>('all');
  const [summary, setSummary] = useState<InventorySummary | null>(null);

  useEffect(() => {
    api
      .getInventorySummary()
      .then((res) => setSummary(res))
      .catch(() => {
        // Keep dashboard usable even if backend is offline
      });
  }, []);

  const kemSchemes = capabilities?.kem_schemes || [];
  const sigSchemes = capabilities?.signature_schemes || [];

  const allSchemes = [
    ...kemSchemes.map((s) => ({ ...s, type: 'KEM (Confidentiality)' })),
    ...sigSchemes.map((s) => ({ ...s, type: 'Signature (Authentication)' })),
  ];

  const filteredSchemes = allSchemes.filter((s) => {
    if (activeFilter === 'all') return true;
    return s.family === activeFilter;
  });

  return (
    <div className="space-y-8 max-w-6xl">
      {/* Friendly Hero Banner */}
      <div className="rounded-2xl bg-gradient-to-br from-slate-900 via-slate-900/90 to-blue-950/40 border border-slate-800 p-6 md:p-8 relative overflow-hidden shadow-xl">
        <div className="max-w-3xl space-y-3 relative z-10">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 text-xs font-medium">
            <Sparkles className="w-3.5 h-3.5" />
            <span>Post-Quantum Migration Platform</span>
          </div>

          <h2 className="text-2xl md:text-3xl font-extrabold tracking-tight text-white">
            Is your cryptography ready for the quantum era?
          </h2>

          <p className="text-slate-300 text-sm md:text-base leading-relaxed">
            Quantum computers will soon be able to break today&apos;s standard encryption like RSA and ECC.
            Q-Migrate helps you discover what algorithms your servers and certificates use, understand your
            exposure to <strong className="text-amber-300 font-semibold">Harvest-Now, Decrypt-Later</strong> attacks,
            and safely test new post-quantum algorithms locally.
          </p>

          <div className="pt-2 flex flex-wrap gap-3">
            <button
              onClick={() => onNavigate('discovery')}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold shadow-lg shadow-cyan-600/25 transition active:scale-95"
            >
              <span>Scan an Endpoint</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              onClick={() => onNavigate('simulation')}
              className="inline-flex items-center gap-2 px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold border border-slate-700 transition active:scale-95"
            >
              <span>Try PQC Simulator</span>
            </button>
          </div>
        </div>

        {/* Ambient glow */}
        <div className="absolute -right-20 -bottom-20 w-80 h-80 bg-cyan-500/10 rounded-full blur-3xl pointer-events-none" />
      </div>

      {/* Live Inventory Posture & Recharts Overview */}
      {summary && (
        <div className="space-y-4">
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div
              onClick={() => onNavigate('inventory')}
              className="cursor-pointer rounded-2xl bg-slate-900/60 hover:bg-slate-800/70 border border-slate-800 p-4 transition"
            >
              <div className="text-[11px] font-medium text-slate-400">Cataloged Assets</div>
              <div className="text-2xl font-extrabold font-mono text-white mt-1">{summary.total_assets}</div>
              <div className="text-[10px] text-slate-400 mt-1">{summary.total_findings} cryptographic findings</div>
            </div>

            <div
              onClick={() => onNavigate('inventory')}
              className="cursor-pointer rounded-2xl bg-rose-500/5 hover:bg-rose-500/10 border border-rose-500/20 p-4 transition"
            >
              <div className="text-[11px] font-medium text-rose-300">HNDL Exposures</div>
              <div className="text-2xl font-extrabold font-mono text-rose-400 mt-1">
                {summary.hndl_exposed_count}
              </div>
              <div className="text-[10px] text-rose-300/80 mt-1">
                Across {summary.hndl_exposed_assets_count} assets
              </div>
            </div>

            <div
              onClick={() => onNavigate('assessment')}
              className="cursor-pointer rounded-2xl bg-cyan-500/5 hover:bg-cyan-500/10 border border-cyan-500/20 p-4 transition"
            >
              <div className="text-[11px] font-medium text-cyan-300">Avg PQC Readiness</div>
              <div className="text-2xl font-extrabold font-mono text-cyan-400 mt-1">
                {summary.assessed_assets_count > 0 ? `${summary.average_readiness_score}%` : '--'}
              </div>
              <div className="text-[10px] text-cyan-300/80 mt-1">
                {summary.assessed_assets_count} assets assessed
              </div>
            </div>

            <div
              onClick={() => onNavigate('benchmark')}
              className="cursor-pointer rounded-2xl bg-purple-500/5 hover:bg-purple-500/10 border border-purple-500/20 p-4 transition"
            >
              <div className="text-[11px] font-medium text-purple-300">Lab & Reports</div>
              <div className="text-2xl font-extrabold font-mono text-purple-300 mt-1">
                {summary.simulation_runs_count + summary.benchmark_suites_count}
              </div>
              <div className="text-[10px] text-purple-300/80 mt-1">
                {summary.simulation_runs_count} sims • {summary.benchmark_suites_count} benches • {summary.reports_count} reports
              </div>
            </div>
          </div>

          {summary.total_findings > 0 && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-3">
                <div className="flex items-center gap-2 text-xs font-bold text-white">
                  <Activity className="w-4 h-4 text-cyan-400" />
                  <span>Findings by Quantum Threat Classification</span>
                </div>
                <div className="h-56 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={summary.findings_by_vulnerability.map((item) => ({
                        name: item.name.replace(/_/g, ' '),
                        raw: item.name,
                        count: item.count,
                      }))}
                      margin={{ top: 8, right: 10, left: -10, bottom: 20 }}
                    >
                      <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                      <XAxis
                        dataKey="name"
                        tick={{ fill: '#94a3b8', fontSize: 10 }}
                        angle={-12}
                        textAnchor="end"
                        interval={0}
                      />
                      <YAxis allowDecimals={false} tick={{ fill: '#94a3b8', fontSize: 10 }} />
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0f172a',
                          borderColor: '#334155',
                          borderRadius: '0.75rem',
                          fontSize: '11px',
                          color: '#f8fafc',
                        }}
                      />
                      <Bar dataKey="count" name="Findings" radius={[4, 4, 0, 0]}>
                        {summary.findings_by_vulnerability.map((entry) => (
                          <Cell key={entry.name} fill={VULN_COLORS[entry.name] || '#64748b'} />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              </div>

              <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-3">
                <div className="flex items-center gap-2 text-xs font-bold text-white">
                  <Layers className="w-4 h-4 text-purple-400" />
                  <span>Algorithm Class Distribution (Classical vs. Hybrid vs. PQC)</span>
                </div>
                <div className="h-56 w-full flex items-center">
                  <ResponsiveContainer width="100%" height="100%">
                    <PieChart>
                      <Pie
                        data={summary.findings_by_classification}
                        dataKey="count"
                        nameKey="name"
                        cx="50%"
                        cy="50%"
                        innerRadius={45}
                        outerRadius={78}
                        paddingAngle={4}
                        label={({ name, count }) => `${name}: ${count}`}
                      >
                        {summary.findings_by_classification.map((entry) => {
                          const color =
                            entry.name === 'pqc'
                              ? '#10b981'
                              : entry.name === 'hybrid'
                              ? '#a855f7'
                              : '#f59e0b';
                          return <Cell key={entry.name} fill={color} />;
                        })}
                      </Pie>
                      <Tooltip
                        contentStyle={{
                          backgroundColor: '#0f172a',
                          borderColor: '#334155',
                          borderRadius: '0.75rem',
                          fontSize: '11px',
                          color: '#f8fafc',
                        }}
                      />
                    </PieChart>
                  </ResponsiveContainer>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* 3 Step Getting Started Cards */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-200 uppercase tracking-wider text-xs">
            How It Works — 3 Steps
          </h3>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {/* Step 1 */}
          <div
            onClick={() => onNavigate('discovery')}
            className="group cursor-pointer rounded-2xl bg-slate-900/60 hover:bg-slate-800/80 border border-slate-800/80 hover:border-cyan-500/40 p-5 space-y-3 transition-all"
          >
            <div className="w-9 h-9 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-400 flex items-center justify-center font-bold text-sm group-hover:scale-105 transition">
              1
            </div>
            <div>
              <h4 className="text-sm font-bold text-white group-hover:text-cyan-400 transition flex items-center justify-between">
                <span>Scan or Import</span>
                <ArrowRight className="w-4 h-4 opacity-0 group-hover:opacity-100 transition-opacity" />
              </h4>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Enter an authorized TLS endpoint or upload a certificate file to inspect negotiated algorithms.
              </p>
            </div>
          </div>

          {/* Step 2 */}
          <div
            onClick={() => onNavigate('assessment')}
            className="group cursor-pointer rounded-2xl bg-slate-900/60 hover:bg-slate-800/80 border border-slate-800/80 hover:border-amber-500/40 p-5 space-y-3 transition-all"
          >
            <div className="w-9 h-9 rounded-xl bg-amber-500/10 border border-amber-500/20 text-amber-400 flex items-center justify-center font-bold text-sm group-hover:scale-105 transition">
              2
            </div>
            <div>
              <h4 className="text-sm font-bold text-white group-hover:text-amber-400 transition flex items-center justify-between">
                <span>Review Quantum Risks</span>
                <ArrowRight className="w-4 h-4 opacity-0 group-hover:opacity-100 transition-opacity" />
              </h4>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Get clear, transparent findings showing whether your algorithms are vulnerable to Shor&apos;s or Grover&apos;s attack.
              </p>
            </div>
          </div>

          {/* Step 3 */}
          <div
            onClick={() => onNavigate('simulation')}
            className="group cursor-pointer rounded-2xl bg-slate-900/60 hover:bg-slate-800/80 border border-slate-800/80 hover:border-purple-500/40 p-5 space-y-3 transition-all"
          >
            <div className="w-9 h-9 rounded-xl bg-purple-500/10 border border-purple-500/20 text-purple-400 flex items-center justify-center font-bold text-sm group-hover:scale-105 transition">
              3
            </div>
            <div>
              <h4 className="text-sm font-bold text-white group-hover:text-purple-400 transition flex items-center justify-between">
                <span>Simulate & Compare</span>
                <ArrowRight className="w-4 h-4 opacity-0 group-hover:opacity-100 transition-opacity" />
              </h4>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Run in-memory ML-KEM and ML-DSA operations to see real key sizes and performance differences.
              </p>
            </div>
          </div>
        </div>
      </div>

      {/* Plain-English Quantum Threat Explainer */}
      <div className="rounded-2xl bg-slate-900/40 border border-slate-800/90 p-6 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2">
            <HelpCircle className="w-5 h-5 text-cyan-400" />
            <h3 className="font-bold text-white text-base">
              Why does post-quantum migration matter today?
            </h3>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-800 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-amber-300">
              <Clock className="w-4 h-4" />
              <span>Harvest Now, Decrypt Later (HNDL)</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Adversaries are actively recording encrypted TLS traffic today. When a powerful quantum computer is built, they can decrypt all saved communications that used classical key exchange (RSA or ECDHE).
            </p>
          </div>

          <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-800 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-sky-300">
              <KeyRound className="w-4 h-4" />
              <span>Key Exchange vs. Identity</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Your highest immediate priority is <strong>key exchange</strong> (confidentiality). Digital certificates for authentication can transition later because forged signatures cannot retroactively decrypt past traffic.
            </p>
          </div>

          <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-800 space-y-2">
            <div className="flex items-center gap-2 font-semibold text-emerald-300">
              <Layers className="w-4 h-4" />
              <span>The Hybrid Transition Path</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              You don&apos;t have to abandon classical cryptography overnight. <strong>Hybrid schemes</strong> like <code className="text-slate-200">X25519MLKEM768</code> combine classical ECC with post-quantum lattice security safely.
            </p>
          </div>
        </div>
      </div>

      {/* Available Cryptographic Algorithms Explorer */}
      <div className="rounded-2xl bg-slate-900/60 border border-slate-800/80 p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800/80 pb-4">
          <div>
            <h3 className="font-bold text-white text-base flex items-center gap-2">
              <Compass className="w-5 h-5 text-cyan-400" />
              <span>Supported Cryptographic Algorithms</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Powered by Cloudflare CIRCL and the Go Standard Library on this machine
            </p>
          </div>

          {/* Filter Pills */}
          <div className="flex items-center gap-1.5 p-1 rounded-xl bg-slate-800/70 border border-slate-700/80 text-xs self-start sm:self-auto">
            <button
              onClick={() => setActiveFilter('all')}
              className={`px-3 py-1 rounded-lg font-medium transition ${
                activeFilter === 'all'
                  ? 'bg-cyan-600 text-white shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              All ({allSchemes.length})
            </button>
            <button
              onClick={() => setActiveFilter('pqc')}
              className={`px-3 py-1 rounded-lg font-medium transition ${
                activeFilter === 'pqc'
                  ? 'bg-emerald-600 text-white shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Post-Quantum
            </button>
            <button
              onClick={() => setActiveFilter('hybrid')}
              className={`px-3 py-1 rounded-lg font-medium transition ${
                activeFilter === 'hybrid'
                  ? 'bg-purple-600 text-white shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Hybrid
            </button>
            <button
              onClick={() => setActiveFilter('classical')}
              className={`px-3 py-1 rounded-lg font-medium transition ${
                activeFilter === 'classical'
                  ? 'bg-slate-700 text-white shadow-sm'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              Classical
            </button>
          </div>
        </div>

        {loading ? (
          <div className="py-8 text-center text-xs text-slate-400">
            Checking cryptographic capabilities...
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {filteredSchemes.map((s) => (
              <div
                key={s.id}
                className="p-3.5 rounded-xl bg-slate-800/40 hover:bg-slate-800/70 border border-slate-800/80 transition space-y-2 flex flex-col justify-between"
              >
                <div className="space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-bold text-sm text-white">{s.id}</span>
                    <span
                      className={`text-[10px] px-2 py-0.5 rounded-full font-semibold uppercase ${
                        s.family === 'pqc'
                          ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                          : s.family === 'hybrid'
                          ? 'bg-purple-500/10 text-purple-400 border border-purple-500/20'
                          : 'bg-slate-700 text-slate-300'
                      }`}
                    >
                      {s.family}
                    </span>
                  </div>
                  <div className="text-xs text-slate-400 font-medium">
                    {s.standard ? `${s.standard} standard` : s.type}
                  </div>
                </div>

                <div className="text-[11px] text-slate-400 border-t border-slate-800 pt-2 flex items-center justify-between">
                  <span className="truncate">{s.note || (s.family === 'pqc' ? 'Quantum-resistant' : 'Vulnerable to Shor')}</span>
                  <span className="font-mono text-slate-400 shrink-0 text-[10px]">{s.provider}</span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
