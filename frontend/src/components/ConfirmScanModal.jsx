import { AlertTriangle, X } from 'lucide-react';

export function ConfirmScanModal({ open, domains = [], region = '', onCancel, onConfirm }) {
  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-scan-title"
    >
      <div className="w-full max-w-md rounded-xl border border-[#2d3c56] bg-[#111827] shadow-2xl">
        <header className="flex items-start justify-between gap-3 border-b border-[#1f2a3e] px-5 py-4">
          <div className="flex items-center gap-2.5">
            <AlertTriangle className="h-5 w-5 text-amber-400" aria-hidden="true" />
            <h2 id="confirm-scan-title" className="text-sm font-semibold text-slate-100">
              Confirm Live AWS Scan
            </h2>
          </div>
          <button
            type="button"
            onClick={onCancel}
            aria-label="Cancel scan confirmation"
            className="rounded p-1 text-slate-400 hover:bg-[#161f30] hover:text-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </header>

        <div className="space-y-3 px-5 py-4 text-xs leading-relaxed text-slate-300">
          <p>
            CloudSentinel will invoke read-only AWS APIs using the server&apos;s configured AWS
            credential provider chain (never browser credentials).
          </p>
          <dl className="rounded-lg border border-[#1f2a3e] bg-[#0b0f17] p-3">
            <div className="flex justify-between gap-2">
              <dt className="text-slate-400">Domains</dt>
              <dd className="font-mono text-slate-200">{domains.join(', ')}</dd>
            </div>
            <div className="mt-1.5 flex justify-between gap-2">
              <dt className="text-slate-400">Region</dt>
              <dd className="font-mono text-slate-200">{region || 'Server default'}</dd>
            </div>
          </dl>
          <p className="text-slate-400">
            If AWS credentials are missing or denied, the scan will truthfully report{' '}
            <strong className="text-red-300">FAILED</strong> without falling back to demo data.
          </p>
        </div>

        <footer className="flex items-center justify-end gap-2 border-t border-[#1f2a3e] px-5 py-3">
          <button
            type="button"
            onClick={onCancel}
            className="rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-3.5 py-1.5 text-xs font-medium text-slate-300 hover:border-[#2d3c56] hover:text-slate-100"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className="rounded-lg border border-sky-500/40 bg-sky-500/20 px-3.5 py-1.5 text-xs font-semibold text-sky-200 hover:bg-sky-500/30"
          >
            Start Live Scan
          </button>
        </footer>
      </div>
    </div>
  );
}
