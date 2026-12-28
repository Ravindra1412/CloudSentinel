export function SummaryCard({
  label,
  value,
  subtitle,
  icon: Icon,
  accentColor = '#38bdf8',
  valueClassName = 'text-slate-100',
}) {
  return (
    <div className="cs-card relative overflow-hidden p-4 transition-colors duration-150 hover:border-[#2d3c56]">
      <div
        className="absolute inset-x-0 top-0 h-[2px]"
        style={{ backgroundColor: accentColor }}
        aria-hidden="true"
      />
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
            {label}
          </p>
          <p className={`mt-2 text-2xl font-semibold tabular-nums tracking-tight ${valueClassName}`}>
            {value}
          </p>
          {subtitle ? (
            <p className="mt-1 text-xs leading-snug text-slate-400">{subtitle}</p>
          ) : null}
        </div>
        {Icon ? (
          <div
            className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-[#1f2a3e] bg-[#0b0f17]"
            aria-hidden="true"
          >
            <Icon className="h-4 w-4" style={{ color: accentColor }} />
          </div>
        ) : null}
      </div>
    </div>
  );
}
