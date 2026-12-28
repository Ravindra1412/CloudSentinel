import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  FlaskConical,
  Loader2,
  MinusCircle,
  XCircle,
} from 'lucide-react';

const STATUS_CONFIG = {
  COMPLETE: {
    label: 'Complete',
    className: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
    Icon: CheckCircle2,
  },
  PARTIAL: {
    label: 'Partial',
    className: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    Icon: AlertTriangle,
  },
  FAILED: {
    label: 'Failed',
    className: 'bg-red-500/15 text-red-400 border-red-500/30',
    Icon: XCircle,
  },
  RUNNING: {
    label: 'Running',
    className: 'bg-sky-500/15 text-sky-400 border-sky-500/30',
    Icon: Loader2,
    spin: true,
  },
  WAITING: {
    label: 'Waiting',
    className: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    Icon: Clock,
  },
  DEMO_SIMULATED: {
    label: 'Simulated (Demo)',
    className: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    Icon: FlaskConical,
  },
  NO_SCAN: {
    label: 'No Scan Data',
    className: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    Icon: MinusCircle,
  },
};

export function StatusBadge({ status, className = '' }) {
  const key = String(status || 'NO_SCAN').toUpperCase();
  const cfg = STATUS_CONFIG[key] || {
    label: key,
    className: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    Icon: MinusCircle,
  };
  const Icon = cfg.Icon;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-xs font-medium ${cfg.className} ${className}`}
    >
      <Icon
        className={`h-3.5 w-3.5 ${cfg.spin ? 'animate-spin' : ''}`}
        aria-hidden="true"
      />
      {cfg.label}
    </span>
  );
}
