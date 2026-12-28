import { useEffect, useState } from 'react';
import { Download, FileJson2, FlaskConical, RefreshCw } from 'lucide-react';
import { apiClient } from '../api/client';
import { EmptyState } from '../components/EmptyState';
import { ErrorState } from '../components/ErrorState';
import { LoadingState } from '../components/LoadingState';
import { StatusBadge } from '../components/StatusBadge';
import { useMode } from '../context/ModeContext';
import { formatTimestamp, SEVERITY_META, SEVERITY_ORDER } from '../utils/severity';

export function ReportsPage() {
  const { mode, isDemoMode } = useMode();
  const [reports, setReports] = useState([]);
  const [selectedId, setSelectedId] = useState(null);
  const [detail, setDetail] = useState(null);
  const [loadingList, setLoadingList] = useState(true);
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [error, setError] = useState(null);
  const [detailError, setDetailError] = useState(null);
  const [refreshToken, setRefreshToken] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;

    setLoadingList(true);
    setError(null);
    setDetail(null);
    setSelectedId(null);

    apiClient
      .getReports({ mode, signal: controller.signal })
      .then((res) => {
        if (!active) return;
        const list = res?.reports || [];
        setReports(list);
        if (list.length > 0) {
          setSelectedId(list[0].report_id);
        }
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        setReports([]);
        setError(err?.message || 'Failed to load reports.');
      })
      .finally(() => {
        if (active) setLoadingList(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [mode, refreshToken]);

  useEffect(() => {
    if (!selectedId) {
      setDetail(null);
      return undefined;
    }
    const controller = new AbortController();
    let active = true;

    setLoadingDetail(true);
    setDetailError(null);

    apiClient
      .getReportById(selectedId, { mode, signal: controller.signal })
      .then((res) => {
        if (!active) return;
        setDetail(res);
      })
      .catch((err) => {
        if (!active || err?.name === 'AbortError') return;
        setDetail(null);
        setDetailError(err?.message || 'Failed to load report details.');
      })
      .finally(() => {
        if (active) setLoadingDetail(false);
      });

    return () => {
      active = false;
      controller.abort();
    };
  }, [selectedId, mode]);

  if (loadingList) {
    return <LoadingState message="Loading available JSON reports..." />;
  }

  if (error) {
    return (
      <ErrorState
        title="Unable to load reports"
        message={error}
        onRetry={() => setRefreshToken((n) => n + 1)}
      />
    );
  }

  if (reports.length === 0) {
    return (
      <EmptyState
        icon={FileJson2}
        title={isDemoMode ? 'No demo report available' : 'No saved live reports found'}
        description={
          isDemoMode
            ? 'The backend returned no simulated demo reports.'
            : 'Saved JSON reports created by live scans inside the controlled reports/ directory will appear here.'
        }
      />
    );
  }

  const reportPayload = detail?.report || null;
  const summary = reportPayload?.summary || {};
  const metadata = reportPayload?.scan_metadata || {};
  const sevCounts = summary.severity_counts || {};
  const downloadUrl = selectedId ? apiClient.getReportDownloadUrl(selectedId, { mode }) : '#';

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Report List */}
        <section className="cs-card flex flex-col lg:col-span-4">
          <header className="flex items-center justify-between border-b border-[#1f2a3e] px-5 py-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">Available Reports</h2>
              <p className="mt-0.5 text-xs text-slate-400">
                {reports.length} {isDemoMode ? 'simulated demo' : 'live'} JSON report
                {reports.length === 1 ? '' : 's'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => setRefreshToken((n) => n + 1)}
              aria-label="Refresh reports"
              className="rounded-lg border border-[#1f2a3e] bg-[#0b0f17] p-1.5 text-slate-400 hover:border-[#2d3c56] hover:text-slate-100"
            >
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            </button>
          </header>

          <ul className="divide-y divide-[#1f2a3e]">
            {reports.map((item) => {
              const active = item.report_id === selectedId;
              return (
                <li key={item.report_id}>
                  <button
                    type="button"
                    onClick={() => setSelectedId(item.report_id)}
                    className={`w-full px-5 py-4 text-left transition-colors ${
                      active ? 'bg-[#141e32]' : 'hover:bg-[#141c2e]'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs font-semibold text-sky-400">
                        {item.filename}
                      </span>
                      {item.is_demo ? (
                        <span className="inline-flex items-center gap-1 rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold text-amber-300">
                          <FlaskConical className="h-2.5 w-2.5" aria-hidden="true" />
                          DEMO
                        </span>
                      ) : null}
                    </div>
                    <div className="mt-2 flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                      <StatusBadge status={item.scan_status} />
                      <span>{item.total_findings} findings</span>
                    </div>
                    {item.timestamp ? (
                      <p className="mt-1.5 text-[11px] text-slate-500">
                        {formatTimestamp(item.timestamp)}
                      </p>
                    ) : null}
                  </button>
                </li>
              );
            })}
          </ul>
        </section>

        {/* Report Viewer */}
        <section className="cs-card flex flex-col lg:col-span-8">
          <header className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1f2a3e] px-5 py-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100">
                {detail?.filename || 'Report Preview'}
              </h2>
              {metadata.account_id ? (
                <p className="mt-0.5 font-mono text-[11px] text-slate-400">
                  Account: {metadata.account_id} · Region: {metadata.region || 'all'}
                </p>
              ) : null}
            </div>
            {selectedId ? (
              <a
                href={downloadUrl}
                download
                className="inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-medium text-sky-300 transition-colors hover:bg-sky-500/20"
              >
                <Download className="h-3.5 w-3.5" aria-hidden="true" />
                Download JSON
              </a>
            ) : null}
          </header>

          <div className="flex-1 space-y-5 p-5">
            {loadingDetail ? (
              <LoadingState message="Loading JSON report contents..." />
            ) : detailError ? (
              <ErrorState title="Unable to load report" message={detailError} />
            ) : reportPayload ? (
              <>
                {detail.is_demo ? (
                  <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 px-3.5 py-2 text-xs font-medium text-amber-200">
                    DEMO REPORT — Generated from simulated collector fixtures via CloudSentinel&apos;s 19 rules.
                  </div>
                ) : null}

                {/* Summary grid */}
                <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                  {SEVERITY_ORDER.map((sev) => (
                    <div
                      key={sev}
                      className="rounded-lg border border-[#1f2a3e] bg-[#0b0f17] p-3 text-center"
                    >
                      <p className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                        {sev}
                      </p>
                      <p className={`mt-1 font-mono text-lg font-semibold ${SEVERITY_META[sev].textClass}`}>
                        {sevCounts[sev] ?? 0}
                      </p>
                    </div>
                  ))}
                </div>

                {/* Metadata summary */}
                <dl className="grid grid-cols-1 gap-3 rounded-lg border border-[#1f2a3e] bg-[#0b0f17] p-4 text-xs sm:grid-cols-3">
                  <div>
                    <dt className="text-slate-400">Scanner Version</dt>
                    <dd className="mt-0.5 font-mono text-slate-200">
                      {metadata.scanner || 'CloudSentinel'} {metadata.version || ''}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Total Findings</dt>
                    <dd className="mt-0.5 font-mono text-slate-200">
                      {summary.total_findings ?? 0}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-slate-400">Services Affected</dt>
                    <dd className="mt-0.5 font-mono text-slate-200">
                      {(summary.services_affected || []).join(', ') || 'None'}
                    </dd>
                  </div>
                </dl>

                {/* JSON Preview */}
                <div>
                  <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                    JSON Preview
                  </h3>
                  <pre className="max-h-[420px] overflow-auto rounded-lg border border-[#1f2a3e] bg-[#0b0f17] p-4 font-mono text-[11px] leading-relaxed text-slate-200">
                    {JSON.stringify(reportPayload, null, 2)}
                  </pre>
                </div>
              </>
            ) : null}
          </div>
        </section>
      </div>
    </div>
  );
}
