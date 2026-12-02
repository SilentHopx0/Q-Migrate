import React, { useState, useEffect, useCallback } from 'react';
import {
  FileText,
  Download,
  Trash2,
  RefreshCw,
  Shield,
  Copy,
  Check,
  PlusCircle,
  AlertTriangle,
} from 'lucide-react';
import { api, ReportItem } from '../api/client';

export const ReportsView: React.FC = () => {
  const [title, setTitle] = useState('Q-Migrate Post-Quantum Readiness Report');
  const [format, setFormat] = useState<'markdown' | 'json'>('markdown');
  const [redactHostnames, setRedactHostnames] = useState(false);

  const [generating, setGenerating] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [reports, setReports] = useState<ReportItem[]>([]);
  const [selectedReport, setSelectedReport] = useState<ReportItem | null>(null);
  const [copied, setCopied] = useState(false);

  const loadReports = useCallback(async () => {
    setLoading(true);
    try {
      const list = await api.getReports();
      setReports(list || []);
      if (list && list.length > 0 && !selectedReport) {
        const detail = await api.getReport(list[0].id);
        setSelectedReport(detail);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, [selectedReport]);

  useEffect(() => {
    loadReports();
  }, [loadReports]);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    setGenerating(true);
    setError(null);
    try {
      const created = await api.generateReport({
        title: title.trim() || 'Q-Migrate Readiness Report',
        format,
        redact_hostnames: redactHostnames,
      });
      setSelectedReport(created);
      const list = await api.getReports();
      setReports(list || []);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setGenerating(false);
    }
  };

  const handleSelect = async (id: string) => {
    try {
      const detail = await api.getReport(id);
      setSelectedReport(detail);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDelete = async (e: React.MouseEvent, id: string) => {
    e.stopPropagation();
    try {
      await api.deleteReport(id);
      if (selectedReport?.id === id) {
        setSelectedReport(null);
      }
      const list = await api.getReports();
      setReports(list || []);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCopy = async () => {
    if (!selectedReport?.content) return;
    await navigator.clipboard.writeText(selectedReport.content);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="space-y-6 max-w-6xl">
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h2 className="text-xl font-bold text-white tracking-tight">Reports & Evidence Export</h2>
          <p className="text-xs text-slate-400 mt-1">
            Compile inventory findings, explainable readiness assessments, and benchmark metrics into portable Markdown or JSON files.
          </p>
        </div>
        <button
          onClick={loadReports}
          disabled={loading}
          className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 transition self-start sm:self-auto"
          title="Refresh reports"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Report Generator Form */}
      <form onSubmit={handleGenerate} className="rounded-2xl bg-slate-900/60 border border-slate-800 p-6 space-y-5">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
          <div className="md:col-span-2 space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Report Title</label>
            <input
              type="text"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs focus:outline-none focus:border-cyan-500"
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300">Export Format</label>
            <select
              value={format}
              onChange={(e) => setFormat(e.target.value as 'markdown' | 'json')}
              className="w-full px-3.5 py-2.5 rounded-xl bg-slate-800/80 border border-slate-700 text-white text-xs font-mono"
            >
              <option value="markdown">Markdown (.md)</option>
              <option value="json">Structured JSON (.json)</option>
            </select>
          </div>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pt-2 border-t border-slate-800">
          <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={redactHostnames}
              onChange={(e) => setRedactHostnames(e.target.checked)}
              className="rounded border-slate-600 bg-slate-800 text-cyan-500 focus:ring-cyan-500"
            />
            <span className="flex items-center gap-1.5">
              <Shield className="w-3.5 h-3.5 text-emerald-400" />
              <span>Redact real hostnames & asset labels before sharing externally</span>
            </span>
          </label>

          <button
            type="submit"
            disabled={generating}
            className="flex items-center justify-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-white text-xs font-bold transition shadow-md shadow-cyan-600/20 active:scale-95"
          >
            {generating ? <RefreshCw className="w-4 h-4 animate-spin" /> : <PlusCircle className="w-4 h-4" />}
            <span>{generating ? 'Generating Report...' : 'Generate Report'}</span>
          </button>
        </div>
      </form>

      {/* Reports Split View */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Saved List */}
        <div className="lg:col-span-1 space-y-2.5">
          <div className="text-xs font-semibold text-slate-400 uppercase tracking-wider px-1">
            Generated Reports ({reports.length})
          </div>
          {reports.length === 0 ? (
            <div className="p-6 rounded-2xl bg-slate-900/40 border border-slate-800 text-center text-xs text-slate-500">
              No reports created yet.
            </div>
          ) : (
            <div className="space-y-2">
              {reports.map((rep) => (
                <div
                  key={rep.id}
                  onClick={() => handleSelect(rep.id)}
                  className={`p-3.5 rounded-xl border cursor-pointer flex items-center justify-between transition ${
                    selectedReport?.id === rep.id
                      ? 'bg-cyan-600/10 border-cyan-500'
                      : 'bg-slate-900/60 border-slate-800 hover:bg-slate-800/70'
                  }`}
                >
                  <div className="min-w-0 pr-2">
                    <div className="text-xs font-bold text-white truncate">{rep.title}</div>
                    <div className="text-[10px] text-slate-400 font-mono mt-0.5 flex items-center gap-2">
                      <span className="uppercase text-cyan-400">{rep.format}</span>
                      <span>•</span>
                      <span className="truncate">{new Date(rep.created_at).toLocaleString()}</span>
                    </div>
                  </div>
                  <button
                    onClick={(e) => handleDelete(e, rep.id)}
                    className="p-1.5 rounded-lg text-slate-500 hover:text-rose-400 hover:bg-rose-500/10 transition shrink-0"
                    title="Delete report"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Preview Panel */}
        <div className="lg:col-span-2">
          {selectedReport ? (
            <div className="rounded-2xl bg-slate-900/60 border border-slate-800 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
                <div>
                  <h3 className="text-sm font-bold text-white">{selectedReport.title}</h3>
                  <p className="text-[11px] text-slate-400 font-mono mt-0.5">
                    Format: {selectedReport.format.toUpperCase()} • {new Date(selectedReport.created_at).toLocaleString()}
                  </p>
                </div>
                <div className="flex items-center gap-2">
                  <button
                    onClick={handleCopy}
                    className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium border border-slate-700 transition"
                  >
                    {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                    <span>{copied ? 'Copied' : 'Copy'}</span>
                  </button>
                  <a
                    href={api.getReportExportUrl(selectedReport.id)}
                    className="flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download .{selectedReport.format === 'json' ? 'json' : 'md'}</span>
                  </a>
                </div>
              </div>

              <pre className="p-4 rounded-xl bg-slate-950/80 border border-slate-800 text-[11px] font-mono text-slate-200 overflow-auto max-h-[520px] whitespace-pre-wrap leading-relaxed">
                {selectedReport.content}
              </pre>
            </div>
          ) : (
            <div className="h-full min-h-[280px] flex flex-col items-center justify-center p-8 rounded-2xl bg-slate-900/40 border border-slate-800 text-slate-500 text-xs space-y-2">
              <FileText className="w-8 h-8 opacity-40" />
              <span>Generate or select a report to preview and download it.</span>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
