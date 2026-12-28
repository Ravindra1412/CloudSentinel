import { Loader2 } from 'lucide-react';

export function LoadingState({ message = 'Loading security posture data...' }) {
  return (
    <div
      role="status"
      aria-live="polite"
      className="cs-card flex min-h-[240px] flex-col items-center justify-center gap-3 p-8 text-center"
    >
      <Loader2 className="h-6 w-6 animate-spin text-sky-400" aria-hidden="true" />
      <p className="text-sm font-medium text-slate-300">{message}</p>
    </div>
  );
}
