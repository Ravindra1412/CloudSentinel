import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertOctagon,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Database,
  Info,
  KeyRound,
  Network,
  RefreshCw,
  ScrollText,
  ShieldAlert,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { apiClient } from '../api/client';
import { ChartCard } from '../components/ChartCard';
import { EmptyState } from '../components/EmptyState';
import { ErrorState } from '../components/ErrorState';
import { FindingDrawer } from '../components/FindingDrawer';
import { LoadingState } from '../components/LoadingState';
import { SeverityBadge } from '../components/SeverityBadge';
import { StatusBadge } from '../components/StatusBadge';
import { SummaryCard } from '../components/SummaryCard';
import { useMode } from '../context/ModeContext';
import { formatTimestamp, SEVERITY_META, SEVERITY_ORDER } from '../utils/severity';

const DOMAIN_LINKS = {
  s3: { to: '/s3', icon: Database, color: '#38bdf8' },
  iam: { to: '/iam', icon: KeyRound, color: '#a78bfa' },
  cloudtrail: { to: '/cloudtrail', icon: ScrollText, color: '#34d399' },
  network: { to: '/network', icon: Network, color: '#fb923c' },
};

function ChartTooltip({ active, payload, label }) {
  if (!active || !payload?.length) return null;
  const item = payload[0];
  return (
    <div className="rounded-lg border border-[#2d3c56] bg-[#0e1420] px-3 py-2 text-xs shadow-xl">
      <p className="font-semibold text-slate-200">{label || item.name}</p>
      <p className="mt-1 tabular-nums text-slate-300">
        Findings: <span className="font-semibold text-slate-100">{item.value}</span>
      </p>
    </div>
  );
}

export function OverviewPage() {
  const { mode, isDemoMode } = useMode();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [refreshToken, setRefreshToken] = useState(0);

  const handleRetry = useCallback(() => {
    setRefreshToken((prev) => prev + 1);
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    setLoading(true);
    setError(null);

    apiClient
      .getOverview({ mode, signal: controller.signal })
      .then((response) => {
        if (!active) return;
        setData(response);
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        setData(null);
        setError(err?.message || 'Failed to load dashboard overview.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [mode, refreshToken]);

  const severityChartData = useMemo(() => {
    if (!data?.severity_counts) return [];
    return SEVERITY_ORDER.map((key) => ({
      key,
      name: SEVERITY_META[key].label,
      value: Number(data.severity_counts[key] ?? 0),
      color: SEVERITY_META[key].color,
    }));
  }, [data]);

  const activeSeveritySlices = useMemo(
    () => severityChartData.filter((entry) => entry.value > 0),
    [severityChartData]
  );

  const domainChartData = useMemo(() => {
    if (!Array.isArray(data?.domain_breakdown)) return [];
    return data.domain_breakdown.map((item) => ({
      domain: item.domain,
      name: item.display_name,
      findings: Number(item.findings_count ?? 0),
      checks: Number(item.total_checks ?? 0),
      color: DOMAIN_LINKS[item.domain]?.color || '#38bdf8',
    }));
  }, [data]);

  if (loading) {
    return <LoadingState message="Fetching security posture overview from FastAPI..." />;
  }

  if (error) {
    return (
      <ErrorState
        title="Backend API connection failed"
        message={error}
        onRetry={handleRetry}
      />
    );
  }

  if (!data || !data.has_scan_data) {
    return (
      <EmptyState
        title="No scan data available"
        description={
          data?.message ||
          'No completed security posture scan is available for the selected mode.'
        }
        action={
          <Link
            to="/scans"
            className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3.5 py-1.5 text-xs font-medium text-sky-300 transition-colors hover:bg-sky-500/20"
          >
            Go to Scan Control
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        }
      />
    );
  }

  const sevCounts = data.severity_counts || {};
  const formattedTimestamp = formatTimestamp(data.last_scan_timestamp);

  return (
    <div className="space-y-6">
      {/* Posture Metadata Strip */}
      <section className="cs-card flex flex-wrap items-center justify-between gap-4 px-5 py-3.5">
        <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs">
          <div className="flex items-center gap-2">
            <span className="text-slate-400">Status</span>
            <StatusBadge status={data.scan_status} />
          </div>
          <div className="flex items-center gap-2">
            <span className="text-slate-400">Source</span>
            <span
              className={`rounded-md border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase ${
                data.is_demo
                  ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                  : 'border-sky-500/30 bg-sky-500/10 text-sky-300'
              }`}
            >
              {data.data_source}
            </span>
          </div>
          {data.account_id ? (
            <div className="flex items-center gap-2">
              <span className="text-slate-400">Account</span>
              <span className="font-mono text-slate-200">{data.account_id}</span>
            </div>
          ) : null}
          {data.region ? (
            <div className="flex items-center gap-2">
              <span className="text-slate-400">Region</span>
              <span className="font-mono text-slate-200">{data.region}</span>
            </div>
          ) : null}
          {formattedTimestamp ? (
            <div className="flex items-center gap-2">
              <span className="text-slate-400">Evaluated</span>
              <span className="text-slate-200">{formattedTimestamp}</span>
            </div>
          ) : null}
        </div>

        <button
          type="button"
          onClick={handleRetry}
          className="inline-flex items-center gap-1.5 rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-3 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:border-[#2d3c56] hover:text-slate-100"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Refresh
        </button>
      </section>

      {/* Summary KPI Cards */}
      <section aria-label="Security posture summary" className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6">
        <SummaryCard
          label="Total Findings"
          value={data.total_findings ?? 0}
          subtitle={isDemoMode ? 'Simulated data' : 'Detected total'}
          icon={ShieldAlert}
          accentColor="#38bdf8"
        />
        <SummaryCard
          label="Critical"
          value={sevCounts.CRITICAL ?? 0}
          subtitle="Urgent risk"
          icon={AlertOctagon}
          accentColor={SEVERITY_META.CRITICAL.color}
          valueClassName="text-red-400"
        />
        <SummaryCard
          label="High"
          value={sevCounts.HIGH ?? 0}
          subtitle="High priority"
          icon={AlertTriangle}
          accentColor={SEVERITY_META.HIGH.color}
          valueClassName="text-orange-400"
        />
        <SummaryCard
          label="Medium"
          value={sevCounts.MEDIUM ?? 0}
          subtitle="Moderate risk"
          icon={AlertTriangle}
          accentColor={SEVERITY_META.MEDIUM.color}
          valueClassName="text-amber-400"
        />
        <SummaryCard
          label="Low"
          value={sevCounts.LOW ?? 0}
          subtitle="Hardening"
          icon={Info}
          accentColor={SEVERITY_META.LOW.color}
          valueClassName="text-blue-400"
        />
        <SummaryCard
          label="Checks Run"
          value={`${data.completed_checks ?? 0}/${data.total_catalog_checks ?? 19}`}
          subtitle={
            data.failed_checks || data.skipped_checks
              ? `${data.failed_checks ?? 0} failed, ${data.skipped_checks ?? 0} skipped`
              : 'All completed'
          }
          icon={CheckCircle2}
          accentColor="#10b981"
          valueClassName="text-emerald-400"
        />
      </section>

      {/* Charts Grid */}
      <section className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        <ChartCard
          title="Severity Distribution"
          subtitle="Breakdown across CloudSentinel severity tiers"
          className="lg:col-span-5"
        >
          {activeSeveritySlices.length === 0 ? (
            <div className="flex h-60 items-center justify-center text-xs text-slate-400">
              No findings recorded across severity tiers.
            </div>
          ) : (
            <div className="grid grid-cols-1 items-center gap-4 sm:grid-cols-2">
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <PieChart>
                    <Pie
                      data={activeSeveritySlices}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={52}
                      outerRadius={80}
                      paddingAngle={2}
                      stroke="#0b0f17"
                      strokeWidth={2}
                    >
                      {activeSeveritySlices.map((entry) => (
                        <Cell key={entry.key} fill={entry.color} />
                      ))}
                    </Pie>
                    <Tooltip content={<ChartTooltip />} />
                  </PieChart>
                </ResponsiveContainer>
              </div>
              <ul className="space-y-2.5 text-xs">
                {severityChartData.map((entry) => (
                  <li key={entry.key} className="flex items-center justify-between gap-2">
                    <span className="flex items-center gap-2 text-slate-300">
                      <span
                        className="h-2.5 w-2.5 rounded-sm"
                        style={{ backgroundColor: entry.color }}
                        aria-hidden="true"
                      />
                      {entry.name}
                    </span>
                    <span className="font-mono font-semibold tabular-nums text-slate-100">
                      {entry.value}
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </ChartCard>

        <ChartCard
          title="Findings by Security Domain"
          subtitle="Counts grouped by CloudSentinel assessment domain"
          className="lg:col-span-7"
        >
          {domainChartData.length === 0 ? (
            <div className="flex h-60 items-center justify-center text-xs text-slate-400">
              Domain breakdown unavailable.
            </div>
          ) : (
            <div className="h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={domainChartData}
                  margin={{ top: 8, right: 12, left: -12, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1f2a3e" vertical={false} />
                  <XAxis
                    dataKey="name"
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    axisLine={{ stroke: '#1f2a3e' }}
                    tickLine={false}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#94a3b8', fontSize: 11 }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip content={<ChartTooltip />} cursor={{ fill: '#161f30' }} />
                  <Bar dataKey="findings" radius={[6, 6, 0, 0]} maxBarSize={52}>
                    {domainChartData.map((entry) => (
                      <Cell key={entry.domain} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </ChartCard>
      </section>

      {/* Quick Navigation to Security Domains */}
      <section aria-label="Security domains">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-200">Security Domains</h2>
          <span className="text-xs text-slate-400">
            {data.total_catalog_checks ?? 19} registered checks
          </span>
        </div>
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          {domainChartData.map((domain) => {
            const meta = DOMAIN_LINKS[domain.domain] || {
              to: '/findings',
              icon: ShieldAlert,
              color: '#38bdf8',
            };
            const Icon = meta.icon;
            return (
              <Link
                key={domain.domain}
                to={meta.to}
                className="cs-card cs-card-hover group flex flex-col justify-between gap-4 p-4"
              >
                <div className="flex items-start justify-between gap-3">
                  <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-[#1f2a3e] bg-[#0b0f17]">
                    <Icon className="h-4 w-4" style={{ color: meta.color }} aria-hidden="true" />
                  </div>
                  <ArrowRight
                    className="h-4 w-4 text-slate-500 transition-transform group-hover:translate-x-0.5 group-hover:text-slate-200"
                    aria-hidden="true"
                  />
                </div>
                <div>
                  <h3 className="text-sm font-semibold text-slate-100">{domain.name}</h3>
                  <p className="mt-1 text-xs text-slate-400">
                    <span className="font-mono font-semibold text-slate-200">
                      {domain.findings}
                    </span>{' '}
                    findings across{' '}
                    <span className="font-mono text-slate-200">{domain.checks}</span> checks
                  </p>
                </div>
              </Link>
            );
          })}
        </div>
      </section>

      {/* Recent Findings Preview */}
      <ChartCard
        title="Recent Findings"
        subtitle="Click any finding to inspect rule evidence and remediation guidance"
        action={
          <Link
            to="/findings"
            className="inline-flex items-center gap-1 text-xs font-medium text-sky-400 hover:text-sky-300"
          >
            View all
            <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
          </Link>
        }
      >
        {!Array.isArray(data.recent_findings) || data.recent_findings.length === 0 ? (
          <p className="py-6 text-center text-xs text-slate-400">
            No findings detected in this assessment snapshot.
          </p>
        ) : (
          <div className="-mx-5 -my-5 overflow-x-auto">
            <table className="w-full min-w-[680px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1f2a3e] bg-[#0e1420] text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="px-5 py-3 font-medium">Check</th>
                  <th className="px-4 py-3 font-medium">Title</th>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Domain</th>
                  <th className="px-5 py-3 font-medium">Resource</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2a3e]">
                {data.recent_findings.map((finding) => (
                  <tr
                    key={finding.finding_id}
                    onClick={() => setSelectedFinding(finding)}
                    className="cursor-pointer transition-colors hover:bg-[#141c2e]"
                  >
                    <td className="whitespace-nowrap px-5 py-3 font-mono font-semibold text-sky-400">
                      {finding.rule_id}
                    </td>
                    <td className="max-w-xs truncate px-4 py-3 font-medium text-slate-200">
                      {finding.title}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td className="whitespace-nowrap px-4 py-3 capitalize text-slate-300">
                      {finding.domain}
                    </td>
                    <td className="max-w-[260px] truncate px-5 py-3 font-mono text-[11px] text-slate-400">
                      {finding.resource_id}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </ChartCard>

      <FindingDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
