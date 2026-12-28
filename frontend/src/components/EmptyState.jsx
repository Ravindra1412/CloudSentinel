import { ShieldOff } from 'lucide-react';

export function EmptyState({
  title = 'No data available',
  description = 'No security posture records match the current view.',
  icon: Icon = ShieldOff,
  action = null,
}) {
  return (
    <div className="cs-card flex min-h-[220px] flex-col items-center justify-center gap-3 p-8 text-center">
      <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-[#1f2a3e] bg-[#0b0f17]">
        <Icon className="h-5 w-5 text-slate-400" aria-hidden="true" />
      </div>
      <h3 className="text-sm font-semibold text-slate-200">{title}</h3>
      <p className="max-w-md text-xs leading-relaxed text-slate-400">{description}</p>
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}
