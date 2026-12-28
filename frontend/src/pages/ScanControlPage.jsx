import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  FlaskConical,
  PlayCircle,
  ShieldAlert,
} from 'lucide-react';
import { apiClient } from '../api/client';
import { ConfirmScanModal } from '../components/ConfirmScanModal';
import { ErrorState } from '../components/ErrorState';
import { StatusBadge } from '../components/StatusBadge';
import { useMode } from '../context/ModeContext';

const ALL_DOMAINS = [
  { key: 's3', label: 'S3 Storage (3 checks)' },
  { key: 'iam', label: 'IAM (4 checks)' },
  { key: 'cloudtrail', label: 'CloudTrail (4 checks)' },
  { key: 'network', label: 'Network & VPC (8 checks)' },
];

const ACTIVE_STATES = new Set(['WAITING', 'RUNNING']);

export function ScanControlPage() {
  const { mode, isDemoMode, setMode } = useMode();
  const [selectedDomains, setSelectedDomains] = useState(['s3', 'iam', 'cloudtrail', 'network']);
  const [region, setRegion] = useState('');
  const [saveReport, setSaveReport] = useState(true);
  const [confirmOpen, setConfirmOpen] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [submitError, setSubmitError] = useState(null);
  const [jobStatus, setJobStatus] = useState(null);
  const [demoSnapshot, setDemoSnapshot] = useState(null);

  const toggleDomain = (domainKey) => {
    setSelectedDomains((prev) =>
      prev.includes(domainKey) ? prev.filter((d) => d !== domainKey) : [...prev, domainKey]
    );
  };

  const selectAllDomains = () => {
    setSelectedDomains(ALL_DOMAINS.map((d) => d.key));
  };

  // Poll active live scan status honestly until terminal state (no fake percentage!)
  useEffect(() => {
    if (!jobStatus?.scan_id || !ACTIVE_STATES.has(jobStatus.state)) {
      return undefined;
    }

    const controller = new AbortController();
    const interval = setInterval(() => {
      apiClient
        .getScanStatus(jobStatus.scan_id, { signal: controller.signal })
        .then((updated) => setJobStatus(updated))
        .catch(() => {
          // Stop polling if backend becomes unreachable; user sees last status
        });
    }, 1000);

    return () => {
      clearInterval(interval);
      controller.abort();
    };
  }, [jobStatus?.scan_id, jobStatus?.state]);

  const handleLoadDemoEvaluation = async () => {
    setSubmitting(true);
    setSubmitError(null);
    setJobStatus(null);
    try {
      const overview = await apiClient.getOverview({ mode: 'demo' });
      setDemoSnapshot(overview);
    } catch (err) {
      setSubmitError(err?.message || 'Failed to load demo evaluation.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleStartLiveScan = async () => {
    setConfirmOpen(false);
    setSubmitting(true);
    setSubmitError(null);
    setDemoSnapshot(null);

    try {
      const created = await apiClient.createScan({
        domains: selectedDomains,
        region: region.trim() || null,
        saveReport,
      });
      setJobStatus(created);
    } catch (err) {
      setSubmitError(err?.message || 'Failed to start live scan.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Mode Selection Card */}
      <section className="cs-card p-5 sm:p-6">
        <h2 className="text-sm font-semibold text-slate-100">Assessment Mode</h2>
        <p className="mt-1 text-xs text-slate-400">
          Choose explicitly between offline simulated demo data and a live read-only AWS scan.
          Demo and live results are strictly isolated.
        </p>

        <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
          <button
            type="button"
            onClick={() => setMode('demo')}
            className={`flex flex-col items-start rounded-xl border p-4 text-left transition-colors ${
              isDemoMode
                ? 'border-amber-500/50 bg-amber-500/10'
                : 'border-[#1f2a3e] bg-[#0b0f17] hover:border-[#2d3c56]'
            }`}
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="inline-flex items-center gap-2 text-sm font-semibold text-amber-200">
                <FlaskConical className="h-4 w-4 text-amber-400" aria-hidden="true" />
                Demo Mode (Default)
              </span>
              {isDemoMode ? (
                <span className="rounded-full bg-amber-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase text-amber-200">
                  Active
                </span>
              ) : null}
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
              Evaluates simulated collector fixtures through all 19 real CloudSentinel rules.
              Requires zero AWS credentials and makes zero network requests to AWS.
            </p>
          </button>

          <button
            type="button"
            onClick={() => setMode('live')}
            className={`flex flex-col items-start rounded-xl border p-4 text-left transition-colors ${
              !isDemoMode
                ? 'border-sky-500/50 bg-sky-500/10'
                : 'border-[#1f2a3e] bg-[#0b0f17] hover:border-[#2d3c56]'
            }`}
          >
            <div className="flex w-full items-center justify-between gap-2">
              <span className="inline-flex items-center gap-2 text-sm font-semibold text-sky-200">
                <ShieldAlert className="h-4 w-4 text-sky-400" aria-hidden="true" />
                Live AWS Mode
              </span>
              {!isDemoMode ? (
                <span className="rounded-full bg-sky-500/20 px-2 py-0.5 text-[10px] font-semibold uppercase text-sky-200">
                  Active
                </span>
              ) : null}
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-300">
              Invokes CloudSentinel&apos;s read-only engine via the backend&apos;s standard AWS
              credential chain. Never stores credentials in the browser or falls back to demo data.
            </p>
          </button>
        </div>
      </section>

      {/* Configuration & Execution Card */}
      <section className="cs-card p-5 sm:p-6">
        <h2 className="text-sm font-semibold text-slate-100">
          {isDemoMode ? 'Demo Evaluation Summary' : 'Live Scan Configuration'}
        </h2>

        {isDemoMode ? (
          <div className="mt-3 space-y-4">
            <p className="text-xs leading-relaxed text-slate-400">
              Demo Mode is active. Click below to fetch the latest offline rule-evaluated snapshot
              from the FastAPI backend (<code className="font-mono text-slate-300">mode=demo</code>).
            </p>
            <button
              type="button"
              onClick={handleLoadDemoEvaluation}
              disabled={submitting}
              className="inline-flex items-center gap-2 rounded-lg border border-amber-500/40 bg-amber-500/15 px-4 py-2 text-xs font-semibold text-amber-200 transition-colors hover:bg-amber-500/25 disabled:opacity-50"
            >
              <PlayCircle className="h-4 w-4" aria-hidden="true" />
              {submitting ? 'Loading demo snapshot…' : 'Load Demo Posture Snapshot'}
            </button>

            {demoSnapshot ? (
              <div className="rounded-lg border border-amber-500/30 bg-[#0b0f17] p-4 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <StatusBadge status={demoSnapshot.scan_status} />
                  <span className="font-mono text-slate-300">
                    {demoSnapshot.total_findings} simulated findings ·{' '}
                    {demoSnapshot.completed_checks}/{demoSnapshot.total_catalog_checks} checks
                  </span>
                </div>
                <div className="mt-3 flex flex-wrap gap-4">
                  <Link
                    to="/"
                    className="inline-flex items-center gap-1 font-medium text-sky-400 hover:text-sky-300"
                  >
                    Open Overview <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Link>
                  <Link
                    to="/findings"
                    className="inline-flex items-center gap-1 font-medium text-sky-400 hover:text-sky-300"
                  >
                    Explore Findings <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Link>
                </div>
              </div>
            ) : null}
          </div>
        ) : (
          <div className="mt-4 space-y-5">
            <div className="rounded-lg border border-sky-500/20 bg-sky-500/5 p-3.5 text-xs leading-relaxed text-slate-300">
              <strong className="text-sky-300">Prerequisites:</strong> Live scans require valid
              read-only AWS credentials configured on the <strong>backend server host</strong> (e.g.
              via <code className="font-mono">aws configure</code>, IAM role, or environment
              variables). CloudSentinel recommends least-privilege policies such as{' '}
              <code className="font-mono">SecurityAudit</code>.
            </div>

            <div>
              <div className="mb-2 flex items-center justify-between">
                <span className="text-xs font-medium text-slate-300">Domains to Scan</span>
                <button
                  type="button"
                  onClick={selectAllDomains}
                  className="text-xs font-medium text-sky-400 hover:text-sky-300"
                >
                  Select all
                </button>
              </div>
              <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                {ALL_DOMAINS.map((dom) => {
                  const checked = selectedDomains.includes(dom.key);
                  return (
                    <label
                      key={dom.key}
                      className={`flex cursor-pointer items-center gap-2.5 rounded-lg border px-3 py-2.5 text-xs transition-colors ${
                        checked
                          ? 'border-sky-500/40 bg-sky-500/10 text-slate-100'
                          : 'border-[#1f2a3e] bg-[#0b0f17] text-slate-400 hover:border-[#2d3c56]'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleDomain(dom.key)}
                        className="accent-sky-500"
                      />
                      <span>{dom.label}</span>
                    </label>
                  );
                })}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="scan-region-input"
                  className="mb-1.5 block text-xs font-medium text-slate-300"
                >
                  AWS Region (optional)
                </label>
                <input
                  id="scan-region-input"
                  type="text"
                  value={region}
                  onChange={(e) => setRegion(e.target.value)}
                  placeholder="e.g. us-east-1 (defaults to server config)"
                  className="w-full rounded-lg border border-[#1f2a3e] bg-[#0b0f17] px-3 py-2 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
                />
              </div>

              <div className="flex items-end pb-1.5">
                <label className="flex cursor-pointer items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={saveReport}
                    onChange={(e) => setSaveReport(e.target.checked)}
                    className="accent-sky-500"
                  />
                  <span>Save JSON report to server reports/ directory</span>
                </label>
              </div>
            </div>

            <button
              type="button"
              onClick={() => setConfirmOpen(true)}
              disabled={submitting || selectedDomains.length === 0 || (jobStatus && ACTIVE_STATES.has(jobStatus.state))}
              className="inline-flex items-center gap-2 rounded-lg border border-sky-500/40 bg-sky-500/20 px-4 py-2 text-xs font-semibold text-sky-200 transition-colors hover:bg-sky-500/30 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <PlayCircle className="h-4 w-4" aria-hidden="true" />
              Start Live Scan
            </button>
          </div>
        )}

        {submitError ? (
          <div className="mt-4">
            <ErrorState title="Scan request failed" message={submitError} />
          </div>
        ) : null}

        {/* Truthful Live Scan Lifecycle Status (NO fake percentages!) */}
        {jobStatus ? (
          <div className="mt-5 rounded-xl border border-[#1f2a3e] bg-[#0b0f17] p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <StatusBadge status={jobStatus.state} />
                <span className="font-mono text-slate-300">{jobStatus.scan_id}</span>
              </div>
              <span className="text-slate-400">
                Domains: {(jobStatus.domains || []).join(', ')}
              </span>
            </div>

            {jobStatus.state === 'FAILED' ? (
              <div className="mt-3 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-red-200">
                <div className="flex items-center gap-2 font-semibold">
                  <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{jobStatus.error_code || 'SCAN_FAILED'}</span>
                </div>
                <p className="mt-1 leading-relaxed">{jobStatus.error_message}</p>
                <p className="mt-2 text-[11px] text-red-300/80">
                  Live scan failure is reported truthfully — CloudSentinel never substitutes demo
                  data for a failed AWS scan.
                </p>
              </div>
            ) : null}

            {(jobStatus.state === 'COMPLETE' || jobStatus.state === 'PARTIAL') &&
            jobStatus.execution ? (
              <div className="mt-3 space-y-2 text-slate-300">
                <p>
                  Total findings:{' '}
                  <strong className="font-mono text-slate-100">{jobStatus.total_findings}</strong> ·
                  Successful checks:{' '}
                  <strong className="font-mono text-emerald-400">
                    {jobStatus.execution.successful_checks}
                  </strong>{' '}
                  · Failed:{' '}
                  <strong className="font-mono text-red-400">
                    {jobStatus.execution.failed_checks}
                  </strong>{' '}
                  · Skipped:{' '}
                  <strong className="font-mono text-amber-400">
                    {jobStatus.execution.skipped_checks}
                  </strong>
                </p>
                <div className="flex flex-wrap gap-4 pt-1">
                  <Link
                    to="/findings"
                    className="inline-flex items-center gap-1 font-medium text-sky-400 hover:text-sky-300"
                  >
                    Inspect Findings <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                  </Link>
                  {jobStatus.report_id ? (
                    <Link
                      to="/reports"
                      className="inline-flex items-center gap-1 font-medium text-sky-400 hover:text-sky-300"
                    >
                      Open Reports <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                    </Link>
                  ) : null}
                </div>
              </div>
            ) : null}
          </div>
        ) : null}
      </section>

      <ConfirmScanModal
        open={confirmOpen}
        domains={selectedDomains}
        region={region.trim()}
        onCancel={() => setConfirmOpen(false)}
        onConfirm={handleStartLiveScan}
      />
    </div>
  );
}
