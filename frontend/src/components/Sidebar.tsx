import React from 'react';
import {
  LayoutDashboard,
  Search,
  Database,
  CheckCircle2,
  FlaskConical,
  BarChart2,
  FileText,
  History,
  ShieldCheck,
} from 'lucide-react';

export type NavTab =
  | 'dashboard'
  | 'discovery'
  | 'inventory'
  | 'assessment'
  | 'simulation'
  | 'benchmark'
  | 'reports'
  | 'audit';

interface SidebarProps {
  activeTab: NavTab;
  onTabChange: (tab: NavTab) => void;
}

export const Sidebar: React.FC<SidebarProps> = ({ activeTab, onTabChange }) => {
  const sections = [
    {
      label: 'MONITORING & DISCOVERY',
      items: [
        { id: 'dashboard' as NavTab, label: 'Overview', icon: LayoutDashboard },
        { id: 'discovery' as NavTab, label: 'Scan & Import', icon: Search },
        { id: 'inventory' as NavTab, label: 'Cryptographic Inventory', icon: Database },
      ],
    },
    {
      label: 'ANALYSIS & PLANNING',
      items: [
        { id: 'assessment' as NavTab, label: 'Quantum Readiness', icon: CheckCircle2 },
      ],
    },
    {
      label: 'LABORATORY & TESTING',
      items: [
        { id: 'simulation' as NavTab, label: 'Migration Simulator', icon: FlaskConical },
        { id: 'benchmark' as NavTab, label: 'Performance Benchmarks', icon: BarChart2 },
      ],
    },
    {
      label: 'COMPLIANCE & LOGS',
      items: [
        { id: 'reports' as NavTab, label: 'Reports & Export', icon: FileText },
        { id: 'audit' as NavTab, label: 'Activity & Audit Log', icon: History },
      ],
    },
  ];

  return (
    <aside className="w-64 border-r border-slate-800/80 bg-slate-900/30 p-4 flex flex-col justify-between shrink-0">
      <nav className="space-y-6">
        {sections.map((section) => (
          <div key={section.label} className="space-y-1.5">
            <div className="text-[10px] font-semibold tracking-wider text-slate-400 px-3 uppercase">
              {section.label}
            </div>
            <div className="space-y-1">
              {section.items.map((item) => {
                const Icon = item.icon;
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    onClick={() => onTabChange(item.id)}
                    className={`w-full flex items-center gap-3 px-3 py-2.5 rounded-xl text-sm font-medium transition-all ${
                      isActive
                        ? 'bg-gradient-to-r from-cyan-600 to-blue-600 text-white shadow-md shadow-blue-500/20'
                        : 'text-slate-300 hover:bg-slate-800/70 hover:text-white'
                    }`}
                  >
                    <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-white' : 'text-slate-400'}`} />
                    <span className="truncate">{item.label}</span>
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      {/* Helpful Local Trust Footer */}
      <div className="mt-6 rounded-xl p-3.5 bg-slate-800/40 border border-slate-800/80 space-y-2">
        <div className="flex items-center gap-2 text-slate-200 text-xs font-semibold">
          <ShieldCheck className="w-4 h-4 text-cyan-400" />
          <span>Local Security Policy</span>
        </div>
        <p className="text-[11px] text-slate-400 leading-relaxed">
          All cryptographic operations and database records stay on this machine. Private keys are never saved.
        </p>
      </div>
    </aside>
  );
};
