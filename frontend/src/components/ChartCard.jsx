export function ChartCard({ title, subtitle, action, children, className = '' }) {
  return (
    <section className={`cs-card flex flex-col ${className}`}>
      <header className="flex flex-wrap items-start justify-between gap-2 border-b border-[#1f2a3e] px-5 py-4">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
          {subtitle ? (
            <p className="mt-0.5 text-xs text-slate-400">{subtitle}</p>
          ) : null}
        </div>
        {action ? <div className="shrink-0">{action}</div> : null}
      </header>
      <div className="flex-1 p-5">{children}</div>
    </section>
  );
}
