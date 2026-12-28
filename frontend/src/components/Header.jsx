import { FlaskConical, Menu, ShieldAlert } from 'lucide-react';
import { useMode } from '../context/ModeContext';

export function Header({ title, onOpenMobileMenu, apiStatus = 'checking' }) {
  const { isDemoMode } = useMode();

  const statusIndicator = {
    online: { label: 'API Connected', dot: 'bg-emerald-400', text: 'text-emerald-300' },
    offline: { label: 'API Unreachable', dot: 'bg-red-400', text: 'text-red-300' },
    checking: { label: 'Checking API', dot: 'bg-slate-400', text: 'text-slate-400' },
  }[apiStatus] || { label: 'API Status', dot: 'bg-slate-400', text: 'text-slate-400' };

  return (
    <header className="flex h-16 shrink-0 items-center justify-between gap-4 border-b border-[#1f2a3e] bg-[#0e1420]/95 px-4 sm:px-6">
      <div className="flex min-w-0 items-center gap-2.5 sm:gap-3">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          aria-label="Open navigation menu"
          className="shrink-0 rounded-lg border border-[#1f2a3e] p-2 text-slate-300 hover:bg-[#141c2e] lg:hidden"
        >
          <Menu className="h-4 w-4" aria-hidden="true" />
        </button>
        <h1 className="truncate text-sm font-semibold text-slate-100 sm:text-lg">
          {title}
        </h1>
      </div>

      <div className="flex shrink-0 items-center gap-2">
        {/* Data mode indicator */}
        <span
          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-[11px] font-medium sm:gap-1.5 sm:px-2.5 sm:py-1 sm:text-xs ${
            isDemoMode
              ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              : 'border-sky-500/30 bg-sky-500/10 text-sky-300'
          }`}
        >
          {isDemoMode ? (
            <FlaskConical className="h-3 w-3 shrink-0 sm:h-3.5 sm:w-3.5" aria-hidden="true" />
          ) : (
            <ShieldAlert className="h-3 w-3 shrink-0 sm:h-3.5 sm:w-3.5" aria-hidden="true" />
          )}
          <span className="sm:hidden">{isDemoMode ? 'Demo' : 'Live'}</span>
          <span className="hidden sm:inline">{isDemoMode ? 'Demo Mode' : 'Live Mode'}</span>
        </span>

        {/* Backend health indicator */}
        <span
          className={`hidden items-center gap-1.5 rounded-full border border-[#1f2a3e] bg-[#0b0f17] px-2.5 py-1 text-xs sm:inline-flex ${statusIndicator.text}`}
        >
          <span className={`h-1.5 w-1.5 rounded-full ${statusIndicator.dot}`} aria-hidden="true" />
          {statusIndicator.label}
        </span>
      </div>
    </header>
  );
}
