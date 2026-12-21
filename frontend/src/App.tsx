import React, { useState, useEffect, useCallback } from 'react';
import { Header } from './components/Header';
import { Sidebar, NavTab } from './components/Sidebar';
import { Dashboard } from './components/Dashboard';
import { DiscoveryView } from './components/DiscoveryView';
import { InventoryView } from './components/InventoryView';
import { AssessmentView } from './components/AssessmentView';
import { SimulationView } from './components/SimulationView';
import { BenchmarkView } from './components/BenchmarkView';
import { ReportsView } from './components/ReportsView';
import { AuditView } from './components/AuditView';
import { api } from './api/client';
import { CapabilitiesData, HealthData } from './types';
import { AlertCircle } from 'lucide-react';
import { ErrorBoundary } from './components/ErrorBoundary';

export const App: React.FC = () => {
  const [activeTab, setActiveTab] = useState<NavTab>('dashboard');
  const [health, setHealth] = useState<HealthData | null>(null);
  const [capabilities, setCapabilities] = useState<CapabilitiesData | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);

  const fetchStatus = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [h, c] = await Promise.all([api.getHealth(), api.getCapabilities()]);
      setHealth(h);
      setCapabilities(c);
    } catch (err: unknown) {
      const message = err instanceof Error ? err.message : String(err);
      setError(message);
      setHealth(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchStatus();
    // Refresh status every 30 seconds
    const interval = setInterval(fetchStatus, 30000);
    return () => clearInterval(interval);
  }, [fetchStatus]);

  return (
    <div className="min-h-screen flex flex-col bg-slate-950 text-slate-100">
      <Header
        health={health}
        loading={loading}
        onRefresh={fetchStatus}
        error={error}
      />

      <div className="flex-1 flex overflow-hidden">
        <Sidebar activeTab={activeTab} onTabChange={setActiveTab} />

        <main className="flex-1 overflow-y-auto p-6 md:p-8">
          <div className="max-w-6xl mx-auto">
            {error && (
              <div className="mb-6 p-4 rounded-xl bg-rose-500/10 border border-rose-500/20 text-rose-300 text-xs flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
                  <span>
                    Cannot reach backend server at{' '}
                    <code className="bg-rose-950/60 px-1 py-0.5 rounded font-mono">
                      {import.meta.env.VITE_API_BASE_URL || '/api/v1'}
                    </code>
                    . Check that the Go API is running and CORS is configured.
                  </span>
                </div>
                <button
                  onClick={fetchStatus}
                  className="px-2.5 py-1 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 text-rose-200 transition font-medium"
                >
                  Retry
                </button>
              </div>
            )}

            <ErrorBoundary>
              {activeTab === 'dashboard' && (
                <Dashboard
                  capabilities={capabilities}
                  loading={loading}
                  onNavigate={(t) => setActiveTab(t as NavTab)}
                />
              )}

              {activeTab === 'discovery' && (
                <DiscoveryView onSuccess={() => setActiveTab('inventory')} />
              )}

              {activeTab === 'inventory' && (
                <InventoryView onScanClick={() => setActiveTab('discovery')} />
              )}

              {activeTab === 'assessment' && <AssessmentView />}

              {activeTab === 'simulation' && <SimulationView />}

              {activeTab === 'benchmark' && <BenchmarkView />}

              {activeTab === 'reports' && <ReportsView />}

              {activeTab === 'audit' && <AuditView />}
            </ErrorBoundary>
          </div>
        </main>
      </div>
    </div>
  );
};
export default App;
