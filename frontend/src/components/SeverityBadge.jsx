import { getSeverityMeta } from '../utils/severity';

export function SeverityBadge({ severity, className = '' }) {
  const meta = getSeverityMeta(severity);
  const label = String(severity || 'INFO').toUpperCase();

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold tracking-wide ${meta.badgeClass} ${className}`}
    >
      <span className={`h-1.5 w-1.5 rounded-full ${meta.dotClass}`} aria-hidden="true" />
      {label}
    </span>
  );
}
