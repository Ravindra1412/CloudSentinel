import { NavLink } from 'react-router-dom';
import {
  AlertOctagon,
  ChevronLeft,
  ChevronRight,
  Database,
  FileJson2,
  KeyRound,
  LayoutDashboard,
  Network,
  PlayCircle,
  ScrollText,
  ShieldCheck,
  X,
} from 'lucide-react';

export const NAV_ITEMS = [
  { to: '/', label: 'Overview', icon: LayoutDashboard, end: true },
  { to: '/findings', label: 'Security Findings', icon: AlertOctagon },
  { to: '/s3', label: 'S3 Security', icon: Database },
  { to: '/iam', label: 'IAM Security', icon: KeyRound },
  { to: '/cloudtrail', label: 'CloudTrail Security', icon: ScrollText },
  { to: '/network', label: 'Network Security', icon: Network },
  { to: '/reports', label: 'Reports', icon: FileJson2 },
  { to: '/scans', label: 'Scan Control', icon: PlayCircle },
];

export function Sidebar({
  collapsed = false,
  onToggleCollapse,
  mobileOpen = false,
  onCloseMobile,
  version = null,
}) {
  const renderSidebarBody = (isMobile = false) => (
    <div className="flex h-full flex-col border-r border-[#1f2a3e] bg-[#0e1420]">
      {/* Brand header */}
      <div className="flex h-16 items-center justify-between border-b border-[#1f2a3e] px-4">
        <div className="flex min-w-0 items-center gap-2.5">
          <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-sky-500/30 bg-sky-500/15">
            <ShieldCheck className="h-4.5 w-4.5 text-sky-400" aria-hidden="true" />
          </div>
          {!collapsed || isMobile ? (
            <div className="min-w-0">
              <p className="truncate text-sm font-semibold tracking-tight text-slate-100">
                CloudSentinel
              </p>
              <p className="truncate text-[10px] font-medium uppercase tracking-wider text-slate-400">
                AWS Posture Analyzer
              </p>
            </div>
          ) : null}
        </div>
        {isMobile ? (
          <button
            type="button"
            onClick={onCloseMobile}
            aria-label="Close navigation menu"
            className="rounded-md p-1 text-slate-400 hover:bg-[#161f30] hover:text-slate-100 lg:hidden"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        ) : null}
      </div>

      {/* Navigation */}
      <nav aria-label="Primary navigation" className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
        {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={onCloseMobile}
            title={collapsed && !isMobile ? label : undefined}
            className={({ isActive }) =>
              `group flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-colors ${
                isActive
                  ? 'border border-sky-500/30 bg-sky-500/10 text-sky-300'
                  : 'border border-transparent text-slate-400 hover:bg-[#141c2e] hover:text-slate-100'
              } ${collapsed && !isMobile ? 'justify-center px-2' : ''}`
            }
          >
            <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
            {!collapsed || isMobile ? <span className="truncate">{label}</span> : null}
          </NavLink>
        ))}
      </nav>

      {/* Footer */}
      <div className="border-t border-[#1f2a3e] px-3 py-3">
        {!collapsed || isMobile ? (
          <div className="mb-2 flex items-center justify-between px-2 text-[11px] text-slate-400">
            <span>Read-Only CSPM</span>
            {version ? <span className="font-mono text-slate-300">v{version}</span> : null}
          </div>
        ) : null}
        {!isMobile ? (
          <button
            type="button"
            onClick={onToggleCollapse}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="hidden w-full items-center justify-center gap-2 rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-2 py-1.5 text-xs text-slate-400 transition-colors hover:border-[#2d3c56] hover:text-slate-200 lg:flex"
          >
            {collapsed ? (
              <ChevronRight className="h-3.5 w-3.5" aria-hidden="true" />
            ) : (
              <>
                <ChevronLeft className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Collapse</span>
              </>
            )}
          </button>
        ) : null}
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop sidebar */}
      <aside
        className={`hidden shrink-0 transition-[width] duration-200 lg:block ${
          collapsed ? 'w-[72px]' : 'w-64'
        }`}
      >
        {renderSidebarBody(false)}
      </aside>

      {/* Mobile slide-over sidebar */}
      {mobileOpen ? (
        <div
          className="fixed inset-0 z-40 flex lg:hidden"
          role="dialog"
          aria-modal="true"
          aria-label="Mobile navigation"
        >
          <div
            className="fixed inset-0 bg-black/60"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full w-64">{renderSidebarBody(true)}</div>
        </div>
      ) : null}
    </>
  );
}
