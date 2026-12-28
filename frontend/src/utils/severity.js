export const SEVERITY_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];

export const SEVERITY_META = {
  CRITICAL: {
    label: 'Critical',
    color: '#ef4444', // Red
    badgeClass: 'bg-red-500/15 text-red-400 border-red-500/30',
    dotClass: 'bg-red-500',
    textClass: 'text-red-400',
  },
  HIGH: {
    label: 'High',
    color: '#f97316', // Orange
    badgeClass: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
    dotClass: 'bg-orange-500',
    textClass: 'text-orange-400',
  },
  MEDIUM: {
    label: 'Medium',
    color: '#f59e0b', // Amber
    badgeClass: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
    dotClass: 'bg-amber-500',
    textClass: 'text-amber-400',
  },
  LOW: {
    label: 'Low',
    color: '#3b82f6', // Blue
    badgeClass: 'bg-blue-500/15 text-blue-400 border-blue-500/30',
    dotClass: 'bg-blue-500',
    textClass: 'text-blue-400',
  },
  INFO: {
    label: 'Info',
    color: '#94a3b8', // Grey/Slate
    badgeClass: 'bg-slate-500/15 text-slate-300 border-slate-500/30',
    dotClass: 'bg-slate-400',
    textClass: 'text-slate-300',
  },
};

export function getSeverityMeta(severity) {
  const key = String(severity || 'INFO').toUpperCase();
  return SEVERITY_META[key] || SEVERITY_META.INFO;
}

export function formatTimestamp(value) {
  if (!value) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return String(value);
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}
