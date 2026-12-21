import React from 'react';
import { Shield, RefreshCw, Lock, Radio, Globe } from 'lucide-react';
import { HealthData } from '../types';

interface HeaderProps {
  health: HealthData | null;
  loading: boolean;
  onRefresh: () => void;
  error?: string | null;
}

const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api/v1';
const IS_LOCAL_API =
  API_BASE.startsWith('/') ||
  API_BASE.includes('127.0.0.1') ||
  API_BASE.includes('localhost');

export const Header: React.FC<HeaderProps> = ({ health, loading, onRefresh, error }) => {
  const isConnected = health?.status === 'ok';

  return (
    <header className="bg-slate-900/90 backdrop-blur-md border-b border-slate-800/80 sticky top-0 z-50 px-6 py-3.5 transition-colors">
      <div className="max-w-7xl mx-auto flex items-center justify-between">
        {/* Brand */}
        <div className="flex items-center gap-3.5">
          <div className="w-10 h-10 rounded-xl bg-gradient-to-br from-cyan-500 via-blue-600 to-indigo-600 flex items-center justify-center text-white shadow-lg shadow-cyan-500/20 ring-1 ring-white/20">
            <Shield className="w-5 h-5" />
          </div>
          <div>
            <div className="flex items-center gap-2.5">
              <span className="text-lg font-bold tracking-tight text-white">Q-Migrate</span>
              <span className="inline-flex items-center gap-1 text-[11px] px-2 py-0.5 rounded-full font-medium bg-cyan-500/10 text-cyan-400 border border-cyan-500/20">
                {IS_LOCAL_API ? (
                  <Radio className="w-2.5 h-2.5 animate-pulse text-cyan-400" />
                ) : (
                  <Globe className="w-2.5 h-2.5 text-cyan-400" />
                )}
                {IS_LOCAL_API ? 'Local Platform' : 'Public Web App'}
              </span>
            </div>
            <p className="text-xs text-slate-400 font-normal">
              Post-quantum cryptographic discovery & migration assistant
            </p>
          </div>
        </div>

        {/* Status Indicators & Action */}
        <div className="flex items-center gap-3">
          {/* Privacy badge */}
          <div className="hidden sm:flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-xs font-medium">
            <Lock className="w-3.5 h-3.5" />
            <span>{IS_LOCAL_API ? 'Private & Local' : 'No Private Keys Stored'}</span>
          </div>

          {/* Backend Connection Pill */}
          <div
            className={`flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-medium transition ${
              loading
                ? 'bg-slate-800/60 border-slate-700 text-slate-400'
                : isConnected
                ? 'bg-slate-800/80 border-slate-700/80 text-slate-300'
                : 'bg-rose-500/10 border-rose-500/20 text-rose-300'
            }`}
            title={error || undefined}
          >
            <span
              className={`w-2 h-2 rounded-full ${
                loading
                  ? 'bg-amber-400 animate-ping'
                  : isConnected
                  ? 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.6)]'
                  : 'bg-rose-500'
              }`}
            />
            <span>
              {loading
                ? 'Checking...'
                : isConnected
                ? 'Engine Ready'
                : 'Engine Offline'}
            </span>
          </div>

          {/* Refresh Button */}
          <button
            onClick={onRefresh}
            disabled={loading}
            className="flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 active:scale-95 text-slate-300 hover:text-white transition border border-slate-700 text-xs font-medium disabled:opacity-50"
            title="Refresh engine status"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            <span className="hidden md:inline">Sync</span>
          </button>
        </div>
      </div>
    </header>
  );
};
