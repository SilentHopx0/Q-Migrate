import React, { useState, useEffect, useCallback } from 'react';
import {
  ShieldAlert,
  Play,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  XCircle,
  ArrowUpRight,
  BookOpen,
  Layers,
  ChevronDown,
  ChevronUp,
} from 'lucide-react';
import {
  api,
  AssessmentResult,
  GlobalAssessmentSummary,
  Rule,
} from '../api/client';

export const AssessmentView: React.FC = () => {
  const [loading, setLoading] = useState(false);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [summary, setSummary] = useState<GlobalAssessmentSummary | null>(null);
  const [rules, setRules] = useState<Rule[]>([]);
  const [viewTab, setViewTab] = useState<'results' | 'catalog'>('results');
  const [expandedAssets, setExpandedAssets] = useState<Record<string, boolean>>({});

  const loadInitialData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      // 1. Load rules catalog
      const ruleResp = await api.getAssessmentRules();
      setRules(ruleResp.rules);

      // 2. Load existing assessments list
      const pastList = await api.getAssessments();
      if (pastList && pastList.length > 0) {
        // Fetch detailed results for each past assessment
        const detailedResults: AssessmentResult[] = await Promise.all(
          pastList.map(async (item) => {
            try {
              return await api.getAssessment(item.id);
            } catch {
              return item;
            }
          })
        );

        let totalScore = 0;
        let critical = 0;
        let transitional = 0;
        let ready = 0;

        detailedResults.forEach((r) => {
          totalScore += r.readiness_score;
          if (r.readiness_tier === 'high_hndl_exposure' || r.readiness_tier === 'not_ready_legacy') {
            critical++;
          } else if (r.readiness_tier === 'transitional_hybrid_ready') {
            transitional++;
          } else if (r.readiness_tier === 'pqc_ready') {
            ready++;
          }
        });

        const initialExpanded: Record<string, boolean> = {};
        detailedResults.forEach((r) => {
          initialExpanded[r.id] = true; // Default expand
        });
        setExpandedAssets(initialExpanded);

        setSummary({
          total_assets_assessed: detailedResults.length,
          global_readiness_score: Math.round(totalScore / detailedResults.length),
          critical_risk_assets: critical,
          transitional_assets: transitional,
          pqc_ready_assets: ready,
          rule_catalog_version: ruleResp.catalog_version || 'v1.0.0',
          evaluated_at: detailedResults[0]?.created_at || new Date().toISOString(),
          results: detailedResults,
        });
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadInitialData();
  }, [loadInitialData]);

  const handleRunAssessment = async () => {
    setRunning(true);
    setError(null);
    try {
      const runResult = await api.runAssessment();
      setSummary(runResult);
      // Auto expand all results
      const expanded: Record<string, boolean> = {};
      (runResult.results || []).forEach((r) => {
        expanded[r.id] = true;
      });
      setExpandedAssets(expanded);
      setViewTab('results');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  const toggleExpand = (id: string) => {
    setExpandedAssets((prev) => ({
      ...prev,
      [id]: !prev[id],
    }));
  };

  const getTierBadge = (tier: string) => {
    switch (tier) {
      case 'pqc_ready':
        return {
          label: 'PQC Resilient',
          bg: 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20',
        };
      case 'transitional_hybrid_ready':
        return {
          label: 'Transitional Hybrid',
          bg: 'bg-cyan-500/10 text-cyan-400 border-cyan-500/20',
        };
      case 'high_hndl_exposure':
        return {
          label: 'HNDL Exposed',
          bg: 'bg-rose-500/10 text-rose-400 border-rose-500/20',
        };
      case 'not_ready_legacy':
        return {
          label: 'Legacy Classical',
          bg: 'bg-rose-500/10 text-rose-400 border-rose-500/20',
        };
      default:
        return {
          label: 'Insufficient Data',
          bg: 'bg-slate-500/10 text-slate-400 border-slate-500/20',
        };
    }
  };

  return (
    <div className="space-y-6 max-w-5xl">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Quantum Readiness Assessment</h2>
          <p className="text-xs text-slate-400 mt-1">
            Automated evaluations identifying Harvest Now, Decrypt Later (HNDL) exposure and post-quantum migration gaps.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={loadInitialData}
            disabled={loading || running}
            className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition"
            title="Reload assessment data"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          </button>
          <button
            onClick={handleRunAssessment}
            disabled={running}
            className="flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-semibold shadow-md shadow-cyan-600/20 transition active:scale-95"
          >
            {running ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5 fill-current" />}
            <span>{running ? 'Evaluating Assets...' : 'Run Full Assessment'}</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs">
          {error}
        </div>
      )}

      {/* Tabs */}
      <div className="flex items-center gap-2 border-b border-slate-800 pb-3">
        <button
          onClick={() => setViewTab('results')}
          className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition ${
            viewTab === 'results'
              ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
          <span>Assessed Assets ({summary?.results?.length || 0})</span>
        </button>
        <button
          onClick={() => setViewTab('catalog')}
          className={`flex items-center gap-2 px-3 py-1.5 rounded-lg text-xs font-semibold transition ${
            viewTab === 'catalog'
              ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20'
              : 'text-slate-400 hover:text-white'
          }`}
        >
          <BookOpen className="w-3.5 h-3.5" />
          <span>Rule Catalog ({rules.length})</span>
        </button>
      </div>

      {viewTab === 'results' && (
        <div className="space-y-6">
          {/* Global Summary Card */}
          {summary && summary.total_assets_assessed > 0 ? (
            <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-6">
              <div className="grid grid-cols-1 md:grid-cols-4 gap-4 items-center">
                {/* Score Dial */}
                <div className="p-4 rounded-xl bg-slate-800/40 border border-slate-800 text-center space-y-1">
                  <div className="text-[11px] uppercase font-bold text-slate-400">Inventory Readiness</div>
                  <div
                    className={`text-4xl font-extrabold tracking-tight font-mono ${
                      summary.global_readiness_score >= 80
                        ? 'text-emerald-400'
                        : summary.global_readiness_score >= 50
                        ? 'text-amber-400'
                        : 'text-rose-400'
                    }`}
                  >
                    {summary.global_readiness_score}%
                  </div>
                  <div className="text-[10px] text-slate-400">
                    {summary.global_readiness_score >= 80
                      ? 'Quantum Resilient'
                      : summary.global_readiness_score >= 50
                      ? 'Transitional Hybrid'
                      : 'High Quantum Risk'}
                  </div>
                </div>

                {/* Metrics */}
                <div className="md:col-span-3 grid grid-cols-3 gap-3 text-center">
                  <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300">
                    <div className="text-2xl font-bold font-mono">{summary.critical_risk_assets}</div>
                    <div className="text-[10px] text-rose-400 font-medium mt-0.5">HNDL Critical Exposure</div>
                  </div>
                  <div className="p-3.5 rounded-xl bg-cyan-500/10 border border-cyan-500/20 text-cyan-300">
                    <div className="text-2xl font-bold font-mono">{summary.transitional_assets}</div>
                    <div className="text-[10px] text-cyan-400 font-medium mt-0.5">Transitional Hybrid Ready</div>
                  </div>
                  <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-emerald-300">
                    <div className="text-2xl font-bold font-mono">{summary.pqc_ready_assets}</div>
                    <div className="text-[10px] text-emerald-400 font-medium mt-0.5">Full PQC Resilient</div>
                  </div>
                </div>
              </div>
            </div>
          ) : (
            /* Empty State */
            <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-8 text-center space-y-4">
              <div className="w-12 h-12 rounded-2xl bg-slate-800 flex items-center justify-center mx-auto text-cyan-400 border border-slate-700">
                <ShieldAlert className="w-6 h-6" />
              </div>
              <div className="max-w-md mx-auto space-y-1.5">
                <h3 className="text-sm font-bold text-white">No Assessment Run Yet</h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Evaluate your cataloged TLS endpoints, certificates, and SSH assets against post-quantum security rules with a single click.
                </p>
              </div>
              <button
                onClick={handleRunAssessment}
                disabled={running}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold shadow-md shadow-cyan-600/20 transition active:scale-95"
              >
                {running ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5 fill-current" />}
                <span>Run First Assessment</span>
              </button>
            </div>
          )}

          {/* Results List */}
          {summary?.results && summary.results.length > 0 && (
            <div className="space-y-4">
              {summary.results.map((item) => {
                const tierInfo = getTierBadge(item.readiness_tier);
                const isExpanded = !!expandedAssets[item.id];

                return (
                  <div
                    key={item.id}
                    className="rounded-2xl bg-slate-900/60 border border-slate-800 overflow-hidden hover:border-slate-700 transition"
                  >
                    {/* Asset Card Header */}
                    <div
                      onClick={() => toggleExpand(item.id)}
                      className="p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 cursor-pointer bg-slate-900/80"
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex items-center gap-2.5">
                          <span className="font-bold text-sm text-white">{item.asset_name}</span>
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${tierInfo.bg}`}>
                            {tierInfo.label}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400 font-mono">
                          <span className="capitalize">{item.asset_type.replace('_', ' ')}</span> • {item.target}
                        </div>
                      </div>

                      <div className="flex items-center gap-4 shrink-0">
                        <div className="text-right">
                          <div
                            className={`text-lg font-bold font-mono ${
                              item.readiness_score >= 80
                                ? 'text-emerald-400'
                                : item.readiness_score >= 50
                                ? 'text-amber-400'
                                : 'text-rose-400'
                            }`}
                          >
                            {item.readiness_score}%
                          </div>
                          <div className="text-[10px] text-slate-500 font-mono">Score</div>
                        </div>

                        <div className="p-1 rounded-lg text-slate-400 hover:text-white transition">
                          {isExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
                        </div>
                      </div>
                    </div>

                    {/* Rule Hits Body */}
                    {isExpanded && (
                      <div className="p-5 border-t border-slate-800 space-y-3 bg-slate-950/40">
                        <div className="text-xs font-semibold text-slate-400 uppercase tracking-wider mb-2">
                          Evaluation Outcomes ({item.rule_hits?.length || 0})
                        </div>

                        {(item.rule_hits || []).map((hit) => (
                          <div
                            key={hit.id}
                            className="p-4 rounded-xl bg-slate-800/40 border border-slate-800 space-y-3"
                          >
                            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                              <div className="flex items-center gap-2">
                                {hit.status === 'failed' ? (
                                  <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                                ) : hit.status === 'warning' ? (
                                  <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                                ) : (
                                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                                )}
                                <span className="font-bold text-xs text-white">{hit.rule_name}</span>
                              </div>

                              <div className="flex items-center gap-2">
                                <span
                                  className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                                    hit.severity === 'critical'
                                      ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                                      : hit.severity === 'high'
                                      ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                                      : hit.severity === 'medium'
                                      ? 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20'
                                      : 'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                                  }`}
                                >
                                  {hit.severity}
                                </span>
                                <span className="font-mono text-[10px] text-slate-500">{hit.rule_id}</span>
                              </div>
                            </div>

                            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                              <div className="space-y-1">
                                <span className="text-slate-400 font-medium">Observed Configuration:</span>
                                <p className="text-slate-300 leading-relaxed text-[11px]">{hit.rationale}</p>
                              </div>
                              <div className="p-3 rounded-xl bg-cyan-950/20 border border-cyan-800/30 space-y-1">
                                <span className="text-cyan-400 font-semibold flex items-center gap-1 text-[11px]">
                                  <ArrowUpRight className="w-3.5 h-3.5" />
                                  <span>Recommended Migration:</span>
                                </span>
                                <p className="text-slate-200 leading-relaxed text-[11px]">{hit.recommendation}</p>
                              </div>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* Rule Catalog View */}
      {viewTab === 'catalog' && (
        <div className="space-y-4">
          {rules.map((rule) => (
            <div
              key={rule.id}
              className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-4 hover:border-slate-700 transition"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
                <div className="flex items-center gap-2.5">
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-bold font-mono uppercase ${
                      rule.severity === 'critical'
                        ? 'bg-rose-500/10 text-rose-400 border border-rose-500/20'
                        : rule.severity === 'high'
                        ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20'
                        : rule.severity === 'medium'
                        ? 'bg-yellow-500/10 text-yellow-400 border border-yellow-500/20'
                        : 'bg-blue-500/10 text-blue-400 border border-blue-500/20'
                    }`}
                  >
                    {rule.severity}
                  </span>
                  <h3 className="font-bold text-white text-sm">{rule.title}</h3>
                </div>
                <div className="flex items-center gap-2 font-mono text-xs text-slate-400">
                  <span>{rule.category}</span>
                  <span>•</span>
                  <span>{rule.id}</span>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                <div className="space-y-1.5">
                  <span className="text-slate-400 font-medium">Why This Matters:</span>
                  <p className="text-slate-300 leading-relaxed">{rule.explanation}</p>
                </div>
                <div className="p-3.5 rounded-xl bg-slate-800/40 border border-slate-800 space-y-1.5">
                  <span className="text-cyan-400 font-semibold flex items-center gap-1">
                    <ArrowUpRight className="w-3.5 h-3.5" />
                    <span>Recommended Migration Action:</span>
                  </span>
                  <p className="text-slate-300 leading-relaxed">{rule.remediation}</p>
                </div>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
};
