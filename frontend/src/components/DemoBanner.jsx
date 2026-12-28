import { FlaskConical } from 'lucide-react';
import { DEMO_BANNER_TEXT, useMode } from '../context/ModeContext';

export function DemoBanner() {
  const { isDemoMode } = useMode();

  if (!isDemoMode) {
    return null;
  }

  return (
    <div
      role="status"
      aria-live="polite"
      data-testid="demo-banner"
      className="flex flex-wrap items-center justify-between gap-2 border-b border-amber-500/30 bg-amber-500/10 px-4 py-2 text-xs text-amber-200 sm:px-6"
    >
      <div className="flex items-center gap-2 font-semibold tracking-wide">
        <FlaskConical className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
        <span>{DEMO_BANNER_TEXT}</span>
      </div>
      <span className="text-amber-300/90">
        Evaluated offline by CloudSentinel&apos;s 19 rules — no live AWS account or credentials used.
      </span>
    </div>
  );
}
