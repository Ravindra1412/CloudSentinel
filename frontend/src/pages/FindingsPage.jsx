import { useCallback, useEffect, useState } from 'react';
import { FlaskConical, RefreshCw, Search, ShieldCheck, X } from 'lucide-react';
import { apiClient } from '../api/client';
import { EmptyState } from '../components/EmptyState';
import { ErrorState } from '../components/ErrorState';
import { FindingDrawer } from '../components/FindingDrawer';
import { LoadingState } from '../components/LoadingState';
import { SeverityBadge } from '../components/SeverityBadge';
import { useMode } from '../context/ModeContext';
import { SEVERITY_ORDER } from '../utils/severity';

const DOMAIN_OPTIONS = [
  { value: '', label: 'All Domains' },
  { value: 's3', label: 'S3 Storage' },
  { value: 'iam', label: 'IAM' },
  { value: 'cloudtrail', label: 'CloudTrail' },
  { value: 'network', label: 'Network' },
];

export function FindingsPage() {
  const { mode, isDemoMode } = useMode();
  const [searchInput, setSearchInput] = useState('');
  const [debouncedSearch, setDebouncedSearch] = useState('');
  const [resourceInput, setResourceInput] = useState('');
  const [debouncedResource, setDebouncedResource] = useState('');
  const [severity, setSeverity] = useState('');
  const [domain, setDomain] = useState('');
  const [sortBy, setSortBy] = useState('severity');
  const [sortOrder, setSortOrder] = useState('asc');
  const [refreshToken, setRefreshToken] = useState(0);

  const [response, setResponse] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedFinding, setSelectedFinding] = useState(null);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchInput.trim()), 200);
    return () => clearTimeout(timer);
  }, [searchInput]);

  useEffect(() => {
    const timer = setTimeout(() => setDebouncedResource(resourceInput.trim()), 200);
    return () => clearTimeout(timer);
  }, [resourceInput]);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    setLoading(true);
    setError(null);

    apiClient
      .getFindings({
        mode,
        severity: severity || undefined,
        domain: domain || undefined,
        resourceId: debouncedResource || undefined,
        search: debouncedSearch || undefined,
        sortBy,
        sortOrder,
        signal: controller.signal,
      })
      .then((data) => {
        if (!active) return;
        setResponse(data);
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        setResponse(null);
        setError(err?.message || 'Failed to load security findings.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [mode, severity, domain, debouncedResource, debouncedSearch, sortBy, sortOrder, refreshToken]);

  const hasFilters = Boolean(searchInput || resourceInput || severity || domain);

  const clearFilters = useCallback(() => {
    setSearchInput('');
    setDebouncedSearch('');
    setResourceInput('');
    setDebouncedResource('');
    setSeverity('');
    setDomain('');
    setSortBy('severity');
    setSortOrder('asc');
  }, []);

  const findings = response?.findings || [];

  return (
    <div className="space-y-5">
      {/* Filter Toolbar */}
      <section className="cs-card p-4 sm:p-5">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1f2a3e] pb-4">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-sm font-semibold text-slate-100">Findings Explorer</h2>
            <span className="rounded-full border border-[#1f2a3e] bg-[#0b0f17] px-2.5 py-0.5 font-mono text-xs text-slate-300">
              {loading ? '…' : `${response?.total ?? 0} result${(response?.total ?? 0) === 1 ? '' : 's'}`}
            </span>
            {isDemoMode ? (
              <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold tracking-wide text-amber-300">
                <FlaskConical className="h-3 w-3" aria-hidden="true" />
                DEMO DATA
              </span>
            ) : (
              <span className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[10px] font-semibold tracking-wide text-sky-300">
                LIVE RESULTS
              </span>
            )}
          </div>

          <div className="flex items-center gap-2">
            {hasFilters ? (
              <button
                type="button"
                onClick={clearFilters}
                className="inline-flex items-center gap-1 rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-2.5 py-1.5 text-xs text-slate-300 hover:border-[#2d3c56] hover:text-slate-100"
              >
                <X className="h-3.5 w-3.5" aria-hidden="true" />
                Clear filters
              </button>
            ) : null}
            <button
              type="button"
              onClick={() => setRefreshToken((n) => n + 1)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-[#2d3c56] hover:text-slate-100"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              Refresh
            </button>
          </div>
        </div>

        <div className="mt-4 grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="relative lg:col-span-2">
            <Search
              className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-slate-400"
              aria-hidden="true"
            />
            <input
              type="text"
              value={searchInput}
              onChange={(e) => setSearchInput(e.target.value)}
              placeholder="Search rule ID, title, or resource..."
              aria-label="Search findings"
              className="w-full rounded-lg border border-[#1f2a3e] bg-[#0b0f17] py-2 pl-9 pr-3 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>

          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value)}
            aria-label="Filter by severity"
            className="rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-3 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="">All Severities</option>
            {SEVERITY_ORDER.map((sev) => (
              <option key={sev} value={sev}>
                {sev}
              </option>
            ))}
          </select>

          <select
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            aria-label="Filter by domain"
            className="rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-3 py-2 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            {DOMAIN_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>

          <input
            type="text"
            value={resourceInput}
            onChange={(e) => setResourceInput(e.target.value)}
            placeholder="Filter by resource ID..."
            aria-label="Filter by resource ID"
            className="rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
          />
        </div>

        <div className="mt-3 flex flex-wrap items-center justify-end gap-2 text-xs">
          <span className="text-slate-400">Sort by:</span>
          <select
            value={sortBy}
            onChange={(e) => setSortBy(e.target.value)}
            aria-label="Sort field"
            className="rounded-md border border-[#1f2a3e] bg-[#0b0f17] px-2.5 py-1 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="severity">Severity</option>
            <option value="title">Title</option>
          </select>
          <select
            value={sortOrder}
            onChange={(e) => setSortOrder(e.target.value)}
            aria-label="Sort order"
            className="rounded-md border border-[#1f2a3e] bg-[#0b0f17] px-2.5 py-1 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
          >
            <option value="asc">Ascending</option>
            <option value="desc">Descending</option>
          </select>
        </div>
      </section>

      {/* Results Table */}
      {loading ? (
        <LoadingState message="Loading security findings..." />
      ) : error ? (
        <ErrorState
          title="Unable to load findings"
          message={error}
          onRetry={() => setRefreshToken((n) => n + 1)}
        />
      ) : findings.length === 0 ? (
        <EmptyState
          icon={ShieldCheck}
          title={hasFilters ? 'No findings match your filters' : 'No security findings available'}
          description={
            hasFilters
              ? 'Try widening your search query or clearing active severity/domain filters.'
              : response?.data_source === 'none'
              ? 'No completed live scan results are available yet. Run a scan in Scan Control or switch to Demo Mode.'
              : 'Zero findings were returned for the selected assessment.'
          }
          action={
            hasFilters ? (
              <button
                type="button"
                onClick={clearFilters}
                className="rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-300 hover:bg-sky-500/20"
              >
                Reset filters
              </button>
            ) : null
          }
        />
      ) : (
        <section className="cs-card overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full min-w-[820px] border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-[#1f2a3e] bg-[#0e1420] text-[11px] uppercase tracking-wider text-slate-400">
                  <th className="px-4 py-3 font-medium">Check ID</th>
                  <th className="px-4 py-3 font-medium">Title</th>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Domain</th>
                  <th className="px-4 py-3 font-medium">Service</th>
                  <th className="px-4 py-3 font-medium">Resource ID</th>
                  <th className="px-4 py-3 font-medium">Source</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1f2a3e]">
                {findings.map((finding) => (
                  <tr
                    key={finding.finding_id}
                    onClick={() => setSelectedFinding(finding)}
                    className="cursor-pointer transition-colors hover:bg-[#141c2e]"
                  >
                    <td className="whitespace-nowrap px-4 py-3 font-mono font-semibold text-sky-400">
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
                    <td className="whitespace-nowrap px-4 py-3 font-mono text-[11px] uppercase text-slate-400">
                      {finding.service}
                    </td>
                    <td className="max-w-[260px] truncate px-4 py-3 font-mono text-[11px] text-slate-300">
                      {finding.resource_id}
                    </td>
                    <td className="whitespace-nowrap px-4 py-3">
                      <span
                        className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${
                          finding.is_demo
                            ? 'border-amber-500/30 bg-amber-500/10 text-amber-300'
                            : 'border-sky-500/30 bg-sky-500/10 text-sky-300'
                        }`}
                      >
                        {finding.is_demo ? 'Demo' : 'Live'}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <FindingDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
