import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { ModeProvider } from '../context/ModeContext';

const MOCK_HEALTH = {
  status: 'ok',
  service: 'CloudSentinel API',
  scanner_version: '0.1.0',
  supported_domains: ['s3', 'iam', 'cloudtrail', 'network'],
  total_security_checks: 19,
  active_scan_id: null,
  active_scan_running: false,
  demo_mode_available: true,
};

const MOCK_OVERVIEW = {
  has_scan_data: true,
  data_source: 'demo',
  is_demo: true,
  scan_id: 'demo-session',
  scan_status: 'DEMO_SIMULATED',
  last_scan_timestamp: '2026-12-28T11:30:00+00:00',
  account_id: 'DEMO-000000000000',
  region: 'us-east-1',
  total_catalog_checks: 19,
  completed_checks: 19,
  failed_checks: 0,
  skipped_checks: 0,
  total_findings: 7,
  severity_counts: {
    CRITICAL: 1,
    HIGH: 3,
    MEDIUM: 2,
    LOW: 1,
    INFO: 0,
  },
  domain_breakdown: [
    { domain: 's3', display_name: 'Amazon S3 Storage', total_checks: 3, findings_count: 2, severity_counts: {} },
    { domain: 'iam', display_name: 'AWS IAM', total_checks: 4, findings_count: 2, severity_counts: {} },
    { domain: 'cloudtrail', display_name: 'AWS CloudTrail', total_checks: 4, findings_count: 1, severity_counts: {} },
    { domain: 'network', display_name: 'VPC & EC2 Network', total_checks: 8, findings_count: 2, severity_counts: {} },
  ],
  recent_findings: [
    {
      finding_id: 'fnd-test-0001',
      rule_id: 'NET-005',
      title: 'EC2 Instance Publicly Exposed via Correlated Network Path',
      service: 'ec2',
      domain: 'network',
      resource_id: 'arn:aws:ec2:us-east-1::network-interface/eni-demo-test-01',
      severity: 'HIGH',
      description: 'Static correlation finding for testing.',
      evidence: { eni_id: 'eni-demo-test-01', exposed_service_ports: [22] },
      remediation: 'Restrict inbound security group access.',
      cis_id: null,
      timestamp: '2026-12-28T11:30:00+00:00',
      data_source: 'demo',
      is_demo: true,
    },
  ],
  message: 'DEMO DATA – SIMULATED AWS FINDINGS',
};

function renderWithRouter(initialEntry = '/', initialMode = 'demo') {
  return render(
    <ModeProvider initialMode={initialMode}>
      <MemoryRouter initialEntries={[initialEntry]}>
        <AppRoutes />
      </MemoryRouter>
    </ModeProvider>
  );
}

function mockFetchHandlers({ overview = MOCK_OVERVIEW, health = MOCK_HEALTH, overviewError = null } = {}) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation((input) => {
    const url = String(input);
    if (url.includes('/api/health')) {
      return Promise.resolve({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => health,
      });
    }
    if (url.includes('/api/dashboard/overview')) {
      if (overviewError) {
        return Promise.reject(overviewError);
      }
      return Promise.resolve({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => overview,
      });
    }
    return Promise.resolve({
      ok: false,
      status: 404,
      headers: new Headers({ 'content-type': 'application/json' }),
      json: async () => ({ detail: 'Not found' }),
    });
  });
}

describe('CloudSentinel Frontend Foundation (Phase 3)', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders persistent demo banner and binds overview KPIs strictly to API data', async () => {
    mockFetchHandlers();
    renderWithRouter('/');

    // Persistent demo banner visible immediately
    expect(screen.getByTestId('demo-banner')).toHaveTextContent(
      'DEMO DATA – SIMULATED AWS FINDINGS'
    );

    // Wait for API-backed Overview metrics (using non-26 count to prove zero hardcoding)
    await waitFor(() => {
      expect(screen.getByText('Total Findings')).toBeInTheDocument();
    });

    const summary = screen.getByLabelText('Security posture summary');
    expect(within(summary).getByText('7')).toBeInTheDocument();
    expect(within(summary).getByText('19/19')).toBeInTheDocument();
    expect(screen.getByText('Severity Distribution')).toBeInTheDocument();
    expect(screen.getByText('Findings by Security Domain')).toBeInTheDocument();
    expect(screen.getByText('DEMO-000000000000')).toBeInTheDocument();
    expect(screen.getByText('v0.1.0')).toBeInTheDocument();
  });

  it('opens finding detail drawer when clicking a recent finding row', async () => {
    mockFetchHandlers();
    const user = userEvent.setup();
    renderWithRouter('/');

    const rowTitle = await screen.findByText(
      'EC2 Instance Publicly Exposed via Correlated Network Path'
    );
    await user.click(rowTitle);

    const dialog = screen.getByRole('dialog');
    expect(dialog).toBeInTheDocument();
    expect(within(dialog).getByText('DEMO DATA')).toBeInTheDocument();
    expect(within(dialog).getByText('Restrict inbound security group access.')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Close finding details' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('displays loading state while overview request is pending', () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation(() => new Promise(() => {}));
    renderWithRouter('/');

    expect(
      screen.getByText('Fetching security posture overview from FastAPI...')
    ).toBeInTheDocument();
  });

  it('displays empty state when backend has no scan data', async () => {
    mockFetchHandlers({
      overview: {
        has_scan_data: false,
        data_source: 'none',
        is_demo: false,
        scan_status: 'NO_SCAN',
        message: 'No completed live scan results are available yet.',
      },
    });
    renderWithRouter('/', 'live');

    expect(await screen.findByText('No scan data available')).toBeInTheDocument();
    expect(
      screen.getByText('No completed live scan results are available yet.')
    ).toBeInTheDocument();
    expect(screen.queryByTestId('demo-banner')).not.toBeInTheDocument();
  });

  it('displays error state and retries when backend API is unreachable', async () => {
    const fetchSpy = mockFetchHandlers({ overviewError: new TypeError('Failed to fetch') });
    const user = userEvent.setup();
    renderWithRouter('/');

    expect(await screen.findByText('Backend API connection failed')).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Unable to reach the CloudSentinel API');

    // Now simulate backend recovering on retry
    fetchSpy.mockImplementation((input) => {
      const url = String(input);
      return Promise.resolve({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => (url.includes('/api/health') ? MOCK_HEALTH : MOCK_OVERVIEW),
      });
    });

    await user.click(screen.getByRole('button', { name: 'Retry' }));
    expect(await screen.findByText('Severity Distribution')).toBeInTheDocument();
  });

  it('navigates across all 8 implemented routes', async () => {
    mockFetchHandlers();
    const user = userEvent.setup();
    renderWithRouter('/');

    const nav = screen.getByRole('navigation', { name: 'Primary navigation' });
    const routeChecks = [
      ['Security Findings', 'Security Findings'],
      ['S3 Security', 'S3 Security'],
      ['IAM Security', 'IAM Security'],
      ['CloudTrail Security', 'CloudTrail Security'],
      ['Network Security', 'Network Security'],
      ['Reports', 'Reports'],
      ['Scan Control', 'Scan Control'],
    ];

    for (const [linkLabel, expectedHeading] of routeChecks) {
      await user.click(within(nav).getByRole('link', { name: linkLabel }));
      expect(
        await screen.findByRole('heading', { level: 1, name: expectedHeading })
      ).toBeInTheDocument();
    }
  });

  it('supports desktop sidebar collapse and mobile navigation drawer', async () => {
    mockFetchHandlers();
    const user = userEvent.setup();
    renderWithRouter('/');

    const collapseBtn = screen.getByRole('button', { name: 'Collapse sidebar' });
    await user.click(collapseBtn);
    expect(screen.getByRole('button', { name: 'Expand sidebar' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Open navigation menu' }));
    const mobileDialog = screen.getByRole('dialog', { name: 'Mobile navigation' });
    expect(mobileDialog).toBeInTheDocument();
    await user.click(within(mobileDialog).getByRole('button', { name: 'Close navigation menu' }));
    expect(screen.queryByRole('dialog', { name: 'Mobile navigation' })).not.toBeInTheDocument();
  });
});
