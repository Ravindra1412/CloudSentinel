import { useEffect, useMemo, useState } from 'react';
import { AlertCircle, CheckCircle2, Info, RefreshCw } from 'lucide-react';
import { apiClient } from '../api/client';
import { EmptyState } from '../components/EmptyState';
import { ErrorState } from '../components/ErrorState';
import { FindingDrawer } from '../components/FindingDrawer';
import { LoadingState } from '../components/LoadingState';
import { SeverityBadge } from '../components/SeverityBadge';
import { useMode } from '../context/ModeContext';

/**
 * Reusable layout for S3, IAM, CloudTrail, and Network domain pages.
 * Reads authoritative rule metadata from GET /api/domains and findings from
 * GET /api/findings?mode=<mode>&domain=<domain> — zero hardcoded rules or counts.
 */
export function DomainSecurityView({
  domainKey,
  icon: Icon,
  accentColor = '#38bdf8',
  contextTitle,
  contextNotes = [],
  topSlot = null,
}) {
  const { mode, isDemoMode } = useMode();
  const [domainInfo, setDomainInfo] = useState(null);
  const [findingsData, setFindingsData] = useState(null);
  const [overviewData, setOverviewData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [selectedRuleId, setSelectedRuleId] = useState('');
  const [selectedFinding, setSelectedFinding] = useState(null);
  const [refreshToken, setRefreshToken] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    setLoading(true);
    setError(null);

    Promise.all([
      apiClient.getDomains({ signal: controller.signal }),
      apiClient.getFindings({ mode, domain: domainKey, signal: controller.signal }),
      apiClient.getOverview({ mode, signal: controller.signal }),
    ])
      .then(([catalog, findings, overview]) => {
        if (!active) return;
        const matched = catalog?.domains?.find((d) => d.domain === domainKey) || null;
        setDomainInfo(matched);
        setFindingsData(findings);
        setOverviewData(overview);
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        setError(err?.message || `Failed to load ${domainKey} security data.`);
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [domainKey, mode, refreshToken]);

  const findings = useMemo(() => findingsData?.findings || [], [findingsData]);

  const findingsByRule = useMemo(() => {
    const map = {};
    for (const f of findings) {
      if (!map[f.rule_id]) map[f.rule_id] = [];
      map[f.rule_id].push(f);
    }
    return map;
  }, [findings]);

  const visibleFindings = useMemo(() => {
    if (!selectedRuleId) return findings;
    return findingsByRule[selectedRuleId] || [];
  }, [findings, findingsByRule, selectedRuleId]);

  if (loading) {
    return <LoadingState message={`Loading ${domainKey.toUpperCase()} checks and findings...`} />;
  }

  if (error) {
    return (
      <ErrorState
        title={`Unable to load ${domainKey.toUpperCase()} security view`}
        message={error}
        onRetry={() => setRefreshToken((n) => n + 1)}
      />
    );
  }

  const rules = domainInfo?.rules || [];
  const hasScanData = Boolean(overviewData?.has_scan_data);

  return (
    <div className="space-y-6">
      {/* Domain Overview Header */}
      <section className="cs-card p-5 sm:p-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="flex items-start gap-4">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-xl border border-[#1f2a3e] bg-[#0b0f17]">
              {Icon ? <Icon className="h-5 w-5" style={{ color: accentColor }} aria-hidden="true" /> : null}
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h2 className="text-base font-semibold text-slate-100">
                  {domainInfo?.display_name || domainKey.toUpperCase()}
                </h2>
                <span className="rounded-full border border-[#1f2a3e] bg-[#0b0f17] px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
                  {rules.length} checks
                </span>
                <span className="rounded-full border border-[#1f2a3e] bg-[#0b0f17] px-2.5 py-0.5 font-mono text-[11px] text-slate-300">
                  {findings.length} finding{findings.length === 1 ? '' : 's'}
                </span>
                {isDemoMode ? (
                  <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                    DEMO DATA
                  </span>
                ) : null}
              </div>
              <p className="mt-1.5 max-w-3xl text-xs leading-relaxed text-slate-400">
                {domainInfo?.description}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={() => setRefreshToken((n) => n + 1)}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-[#2d3c56] hover:text-slate-100"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            Refresh
          </button>
        </div>

        {/* Honest Domain Context / Scope Notes */}
        {contextNotes.length > 0 ? (
          <div className="mt-5 rounded-lg border border-sky-500/20 bg-sky-500/5 p-4">
            <div className="flex items-center gap-2 text-xs font-semibold text-sky-300">
              <Info className="h-4 w-4 shrink-0" aria-hidden="true" />
              <span>{contextTitle || 'Security Assessment Scope Notes'}</span>
            </div>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs leading-relaxed text-slate-300">
              {contextNotes.map((note) => (
                <li key={note}>{note}</li>
              ))}
            </ul>
          </div>
        ) : null}
      </section>

      {/* Optional Domain-Specific Visualizer Slot (used by Network for NET-005) */}
      {typeof topSlot === 'function'
        ? topSlot({ findings, findingsByRule, onSelectFinding: setSelectedFinding })
        : topSlot}

      {/* Registered Check Cards */}
      <section aria-label="Security checks">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-slate-200">
            Security Checks ({rules.length})
          </h3>
          {selectedRuleId ? (
            <button
              type="button"
              onClick={() => setSelectedRuleId('')}
              className="text-xs font-medium text-sky-400 hover:text-sky-300"
            >
              Show findings for all checks
            </button>
          ) : null}
        </div>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {rules.map((rule) => {
            const ruleFindings = findingsByRule[rule.rule_id] || [];
            const isSelected = selectedRuleId === rule.rule_id;
            const hasFindings = ruleFindings.length > 0;

            return (
              <article
                key={rule.rule_id}
                onClick={() =>
                  setSelectedRuleId((prev) => (prev === rule.rule_id ? '' : rule.rule_id))
                }
                role="button"
                tabIndex={0}
                onKeyDown={(e) => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    setSelectedRuleId((prev) => (prev === rule.rule_id ? '' : rule.rule_id));
                  }
                }}
                className={`cs-card cursor-pointer p-4 text-left transition-colors ${
                  isSelected
                    ? 'border-sky-500/60 bg-[#141e32]'
                    : 'hover:border-[#2d3c56] hover:bg-[#141c2e]'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-semibold text-sky-400">
                      {rule.rule_id}
                    </span>
                    <SeverityBadge severity={rule.default_severity} />
                    {rule.cis_id ? (
                      <span className="rounded border border-[#1f2a3e] bg-[#0b0f17] px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                        {rule.cis_id}
                      </span>
                    ) : null}
                  </div>
                  {hasScanData ? (
                    hasFindings ? (
                      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-amber-300">
                        <AlertCircle className="h-3.5 w-3.5" aria-hidden="true" />
                        {ruleFindings.length} finding{ruleFindings.length === 1 ? '' : 's'}
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-[11px] font-medium text-emerald-400">
                        <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                        0 findings
                      </span>
                    )
                  ) : (
                    <span className="text-[11px] text-slate-500">Not scanned</span>
                  )}
                </div>

                <h4 className="mt-2.5 text-sm font-semibold text-slate-100">{rule.title}</h4>
                <p className="mt-1.5 text-xs leading-relaxed text-slate-400">
                  {rule.description}
                </p>

                {rule.caveat ? (
                  <p className="mt-2.5 rounded-md border border-amber-500/20 bg-amber-500/5 px-2.5 py-1.5 text-[11px] leading-relaxed text-amber-200/90">
                    <span className="font-semibold">Scope note:</span> {rule.caveat}
                  </p>
                ) : null}
              </article>
            );
          })}
        </div>
      </section>

      {/* Domain Findings Table */}
      <section className="space-y-3">
        <h3 className="text-sm font-semibold text-slate-200">
          {selectedRuleId ? `Findings for ${selectedRuleId}` : 'Domain Findings'} (
          {visibleFindings.length})
        </h3>
        {visibleFindings.length === 0 ? (
          <EmptyState
            icon={CheckCircle2}
            title={
              hasScanData
                ? 'No findings detected for this selection'
                : 'No scan data available'
            }
            description={
              hasScanData
                ? selectedRuleId
                  ? `No findings were produced for check ${selectedRuleId} in this assessment.`
                  : `All evaluated ${domainKey.toUpperCase()} checks produced zero findings.`
                : 'Run a scan in Scan Control or switch to Demo Mode to inspect simulated findings.'
            }
          />
        ) : (
          <div className="cs-card overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] border-collapse text-left text-xs">
                <thead>
                  <tr className="border-b border-[#1f2a3e] bg-[#0e1420] text-[11px] uppercase tracking-wider text-slate-400">
                    <th className="px-4 py-3 font-medium">Check</th>
                    <th className="px-4 py-3 font-medium">Title</th>
                    <th className="px-4 py-3 font-medium">Severity</th>
                    <th className="px-4 py-3 font-medium">Resource</th>
                    <th className="px-4 py-3 font-medium">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1f2a3e]">
                  {visibleFindings.map((finding) => (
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
                      <td className="max-w-[280px] truncate px-4 py-3 font-mono text-[11px] text-slate-300">
                        {finding.resource_id}
                      </td>
                      <td className="whitespace-nowrap px-4 py-3 font-medium text-sky-400">
                        Inspect
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>

      <FindingDrawer finding={selectedFinding} onClose={() => setSelectedFinding(null)} />
    </div>
  );
}
