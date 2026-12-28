import { useEffect } from 'react';
import { FlaskConical, X } from 'lucide-react';
import { SeverityBadge } from './SeverityBadge';
import { formatTimestamp } from '../utils/severity';

export function FindingDrawer({ finding, onClose }) {
  useEffect(() => {
    if (!finding) return undefined;
    const handleKeyDown = (event) => {
      if (event.key === 'Escape') {
        onClose?.();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [finding, onClose]);

  if (!finding) return null;

  const formattedEvidence =
    typeof finding.evidence === 'string'
      ? finding.evidence
      : JSON.stringify(finding.evidence ?? {}, null, 2);

  return (
    <div
      className="fixed inset-0 z-50 flex justify-end bg-black/60 backdrop-blur-[2px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="finding-drawer-title"
      onClick={onClose}
    >
      <aside
        className="flex h-full w-full max-w-xl flex-col border-l border-[#1f2a3e] bg-[#0f1522] shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        <header className="flex items-start justify-between gap-4 border-b border-[#1f2a3e] px-6 py-4">
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs font-semibold text-sky-400">
                {finding.rule_id}
              </span>
              <SeverityBadge severity={finding.severity} />
              {finding.is_demo ? (
                <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold tracking-wide text-amber-300">
                  <FlaskConical className="h-3 w-3" aria-hidden="true" />
                  DEMO DATA
                </span>
              ) : null}
            </div>
            <h2
              id="finding-drawer-title"
              className="mt-2 text-base font-semibold leading-snug text-slate-100"
            >
              {finding.title}
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close finding details"
            className="rounded-lg border border-[#1f2a3e] p-1.5 text-slate-400 transition-colors hover:border-[#2d3c56] hover:text-slate-100"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </header>

        <div className="flex-1 space-y-5 overflow-y-auto px-6 py-5 text-sm">
          <dl className="grid grid-cols-1 gap-3 rounded-lg border border-[#1f2a3e] bg-[#0b0f17] p-4 sm:grid-cols-2">
            <div>
              <dt className="text-[11px] uppercase tracking-wider text-slate-400">Domain</dt>
              <dd className="mt-0.5 font-medium capitalize text-slate-200">
                {finding.domain || '—'}
              </dd>
            </div>
            <div>
              <dt className="text-[11px] uppercase tracking-wider text-slate-400">Service</dt>
              <dd className="mt-0.5 font-mono text-xs text-slate-200">
                {finding.service || '—'}
              </dd>
            </div>
            {finding.finding_id ? (
              <div>
                <dt className="text-[11px] uppercase tracking-wider text-slate-400">Finding ID</dt>
                <dd className="mt-0.5 font-mono text-xs text-slate-300">
                  {finding.finding_id}
                </dd>
              </div>
            ) : null}
            <div>
              <dt className="text-[11px] uppercase tracking-wider text-slate-400">CIS Control</dt>
              <dd className="mt-0.5 text-slate-200">{finding.cis_id || 'Not mapped'}</dd>
            </div>
            <div className="sm:col-span-2">
              <dt className="text-[11px] uppercase tracking-wider text-slate-400">Resource</dt>
              <dd className="mt-0.5 break-all font-mono text-xs text-sky-300">
                {finding.resource_id || '—'}
              </dd>
            </div>
            {finding.timestamp ? (
              <div className="sm:col-span-2">
                <dt className="text-[11px] uppercase tracking-wider text-slate-400">Timestamp</dt>
                <dd className="mt-0.5 text-xs text-slate-300">
                  {formatTimestamp(finding.timestamp)}
                </dd>
              </div>
            ) : null}
          </dl>

          <section>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Description
            </h3>
            <p className="mt-2 whitespace-pre-line text-xs leading-relaxed text-slate-300">
              {finding.description || 'No description provided.'}
            </p>
          </section>

          <section>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Evidence
            </h3>
            <pre className="mt-2 max-h-72 overflow-auto rounded-lg border border-[#1f2a3e] bg-[#0b0f17] p-3 font-mono text-[11px] leading-relaxed text-slate-200">
              {formattedEvidence}
            </pre>
          </section>

          <section>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
              Remediation
            </h3>
            <div className="mt-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs leading-relaxed text-emerald-100">
              {finding.remediation || 'No remediation guidance provided.'}
            </div>
          </section>
        </div>
      </aside>
    </div>
  );
}
