import React, { useState, useEffect, useCallback } from 'react';
import {
  CheckCircle2,
  XCircle,
  AlertTriangle,
  RefreshCw,
  Filter,
} from 'lucide-react';
import { api } from '../api/client';
import { AuditLogEntry } from '../types';

export const AuditView: React.FC = () => {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [eventFilter, setEventFilter] = useState('');
  const [outcomeFilter, setOutcomeFilter] = useState('');

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const entries = await api.getAuditLogs({
        event_type: eventFilter || undefined,
        outcome: outcomeFilter || undefined,
        limit: 100,
      });
      setLogs(entries || []);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [eventFilter, outcomeFilter]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  const formatDetails = (raw: string) => {
    try {
      const parsed = JSON.parse(raw);
      return Object.entries(parsed)
        .map(([k, v]) => `${k}=${typeof v === 'object' ? JSON.stringify(v) : v}`)
        .join(' • ');
    } catch {
      return raw;
    }
  };

  return (
    <div className="space-y-6 max-w-5xl">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Audit & Activity Log</h2>
          <p className="text-xs text-slate-400 mt-1">
            Local, append-only history of authorized discovery scans, assessments, simulations, benchmarks, and exports.
          </p>
        </div>
        <button
          onClick={loadLogs}
          disabled={loading}
          className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition self-start sm:self-auto"
          title="Refresh audit logs"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {/* Filters Bar */}
      <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-4 flex flex-wrap items-center gap-3">
        <div className="flex items-center gap-1.5 text-xs text-slate-400">
          <Filter className="w-3.5 h-3.5" />
          <span>Filters:</span>
        </div>

        <select
          value={eventFilter}
          onChange={(e) => setEventFilter(e.target.value)}
          className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-white text-xs font-mono"
        >
          <option value="">All Events</option>
          <option value="system_startup">system_startup</option>
          <option value="discovery_tls">discovery_tls</option>
          <option value="discovery_cert">discovery_cert</option>
          <option value="discovery_ssh">discovery_ssh</option>
          <option value="assessment_run">assessment_run</option>
          <option value="simulation_kem">simulation_kem</option>
          <option value="simulation_signature">simulation_signature</option>
          <option value="benchmark_run">benchmark_run</option>
          <option value="report_generate">report_generate</option>
          <option value="report_export">report_export</option>
        </select>

        <select
          value={outcomeFilter}
          onChange={(e) => setOutcomeFilter(e.target.value)}
          className="px-3 py-1.5 rounded-lg bg-slate-800 border border-slate-700 text-white text-xs font-mono"
        >
          <option value="">All Outcomes</option>
          <option value="success">success</option>
          <option value="rejected">rejected</option>
          <option value="error">error</option>
        </select>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs">
          {error}
        </div>
      )}

      <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5">
        {loading && logs.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-400">Loading operational audit history...</div>
        ) : logs.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500">No audit records match the selected filters.</div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {logs.map((log) => (
              <div key={log.id} className="py-3.5 first:pt-0 last:pb-0 flex items-start justify-between gap-4">
                <div className="flex items-start gap-3 min-w-0">
                  <div
                    className={`p-1.5 rounded-lg border mt-0.5 shrink-0 ${
                      log.outcome === 'success'
                        ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20'
                        : log.outcome === 'rejected'
                        ? 'bg-amber-500/10 text-amber-400 border-amber-500/20'
                        : 'bg-rose-500/10 text-rose-400 border-rose-500/20'
                    }`}
                  >
                    {log.outcome === 'success' ? (
                      <CheckCircle2 className="w-3.5 h-3.5" />
                    ) : log.outcome === 'rejected' ? (
                      <AlertTriangle className="w-3.5 h-3.5" />
                    ) : (
                      <XCircle className="w-3.5 h-3.5" />
                    )}
                  </div>
                  <div className="space-y-0.5 min-w-0">
                    <div className="text-xs font-bold text-white flex flex-wrap items-center gap-2">
                      <span className="font-mono">{log.event_type}</span>
                      <span className="text-[10px] text-slate-400 font-normal font-mono">
                        {log.action} &rarr; {log.target_resource}
                      </span>
                    </div>
                    {log.details_json && log.details_json !== '{}' && (
                      <p className="text-[11px] text-slate-400 font-mono truncate">
                        {formatDetails(log.details_json)}
                      </p>
                    )}
                  </div>
                </div>
                <span className="text-[11px] text-slate-400 font-mono shrink-0">
                  {new Date(log.created_at).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
