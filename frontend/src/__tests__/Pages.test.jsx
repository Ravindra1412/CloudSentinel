import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App';
import { ModeProvider } from '../context/ModeContext';

const CATALOG = {
  total_domains: 4,
  total_checks: 19,
  domains: [
    {
      domain: 's3',
      display_name: 'Amazon S3 Storage',
      description: 'Evaluates S3 PAB, encryption, and HTTPS.',
      service_names: ['s3'],
      collector_name: 'S3Collector',
      check_count: 3,
      rules: [
        { rule_id: 'S3-001', title: 'Effective S3 Block Public Access Protection Incomplete', service: 's3', domain: 's3', default_severity: 'HIGH', cis_id: 'CIS 2.1.4', description: 'PAB check.', remediation: 'Enable PAB.', caveat: null },
        { rule_id: 'S3-002', title: 'S3 Bucket Default Encryption Not Explicitly Configured', service: 's3', domain: 's3', default_severity: 'LOW', cis_id: null, description: 'Encryption check.', remediation: 'Enable SSE.', caveat: null },
        { rule_id: 'S3-003', title: 'S3 Bucket Policy Does Not Enforce Secure Transport (HTTPS)', service: 's3', domain: 's3', default_severity: 'MEDIUM', cis_id: 'CIS 2.1.1', description: 'TLS check.', remediation: 'Deny HTTP.', caveat: null },
      ],
    },
    {
      domain: 'iam',
      display_name: 'AWS IAM',
      description: 'Evaluates IAM posture.',
      service_names: ['iam'],
      collector_name: 'IAMCollector',
      check_count: 4,
      rules: [
        { rule_id: 'IAM-001', title: 'Root Account MFA Not Enabled', service: 'iam', domain: 'iam', default_severity: 'HIGH', cis_id: '1.5', description: 'Root MFA.', remediation: 'Enable MFA.', caveat: null },
        { rule_id: 'IAM-002', title: 'Root Account Active Access Key Detected', service: 'iam', domain: 'iam', default_severity: 'CRITICAL', cis_id: '1.4', description: 'Root keys.', remediation: 'Delete key.', caveat: null },
        { rule_id: 'IAM-003', title: 'IAM User Has Direct Policy Attachments', service: 'iam', domain: 'iam', default_severity: 'MEDIUM', cis_id: '1.15', description: 'Group perms.', remediation: 'Use groups.', caveat: null },
        { rule_id: 'IAM-004', title: 'Identity Granted Full Administrative Privileges Policy (*:*)', service: 'iam', domain: 'iam', default_severity: 'HIGH', cis_id: '1.16', description: 'Admin grant.', remediation: 'Restrict policy.', caveat: 'Does not calculate complete effective permissions.' },
      ],
    },
    {
      domain: 'cloudtrail',
      display_name: 'AWS CloudTrail',
      description: 'Evaluates CloudTrail posture.',
      service_names: ['cloudtrail'],
      collector_name: 'CloudTrailCollector',
      check_count: 4,
      rules: [
        { rule_id: 'CT-001', title: 'CloudTrail Not Enabled in All Regions', service: 'cloudtrail', domain: 'cloudtrail', default_severity: 'HIGH', cis_id: 'CIS 3.1', description: 'Multi-region.', remediation: 'Enable trail.', caveat: null },
        { rule_id: 'CT-002', title: 'CloudTrail Log File Validation Disabled', service: 'cloudtrail', domain: 'cloudtrail', default_severity: 'MEDIUM', cis_id: 'CIS 3.2', description: 'Digest.', remediation: 'Enable validation.', caveat: null },
        { rule_id: 'CT-003', title: 'CloudTrail CloudWatch Logs Integration Disabled', service: 'cloudtrail', domain: 'cloudtrail', default_severity: 'LOW', cis_id: 'CIS 3.4', description: 'CW logs.', remediation: 'Connect CW.', caveat: null },
        { rule_id: 'CT-004', title: 'CloudTrail Not Encrypted with Customer-Managed KMS Key', service: 'cloudtrail', domain: 'cloudtrail', default_severity: 'MEDIUM', cis_id: 'CIS 3.7', description: 'KMS.', remediation: 'Set CMK.', caveat: null },
      ],
    },
    {
      domain: 'network',
      display_name: 'VPC & EC2 Network',
      description: 'Evaluates VPC/EC2 network posture.',
      service_names: ['ec2'],
      collector_name: 'NetworkCollector',
      check_count: 8,
      rules: [
        { rule_id: 'NET-001', title: 'SSH Exposure', service: 'ec2', domain: 'network', default_severity: 'HIGH', cis_id: null, description: 'Port 22.', remediation: 'Restrict.', caveat: null },
        { rule_id: 'NET-002', title: 'RDP Exposure', service: 'ec2', domain: 'network', default_severity: 'HIGH', cis_id: null, description: 'Port 3389.', remediation: 'Restrict.', caveat: null },
        { rule_id: 'NET-003', title: 'All Traffic Exposure', service: 'ec2', domain: 'network', default_severity: 'HIGH', cis_id: null, description: 'All traffic.', remediation: 'Restrict.', caveat: null },
        { rule_id: 'NET-004', title: 'Sensitive Ports', service: 'ec2', domain: 'network', default_severity: 'HIGH', cis_id: null, description: 'DB ports.', remediation: 'Restrict.', caveat: null },
        { rule_id: 'NET-005', title: 'EC2 Instance Publicly Exposed via Correlated Network Path', service: 'ec2', domain: 'network', default_severity: 'HIGH', cis_id: null, description: 'Correlated path.', remediation: 'Isolate.', caveat: 'Static correlation only.' },
        { rule_id: 'NET-006', title: 'IMDSv2 Not Enforced', service: 'ec2', domain: 'network', default_severity: 'HIGH', cis_id: null, description: 'IMDSv2.', remediation: 'Require tokens.', caveat: null },
        { rule_id: 'NET-007', title: 'Unrestricted Egress', service: 'ec2', domain: 'network', default_severity: 'INFO', cis_id: null, description: 'Egress.', remediation: 'Restrict.', caveat: null },
        { rule_id: 'NET-008', title: 'Broad NACL', service: 'ec2', domain: 'network', default_severity: 'HIGH', cis_id: '5.1', description: 'NACL.', remediation: 'Tighten NACL.', caveat: null },
      ],
    },
  ],
};

const FINDINGS = [
  {
    finding_id: 'fnd-s3-1',
    rule_id: 'S3-001',
    title: 'Effective S3 Block Public Access Protection Incomplete',
    service: 's3',
    domain: 's3',
    resource_id: 'arn:aws:s3:::demo-public-analytics-logs',
    severity: 'HIGH',
    description: 'PAB disabled.',
    evidence: { bucket_name: 'demo-public-analytics-logs' },
    remediation: 'Enable all 4 PAB settings.',
    cis_id: 'CIS 2.1.4',
    timestamp: '2026-12-28T11:30:00+00:00',
    data_source: 'demo',
    is_demo: true,
  },
  {
    finding_id: 'fnd-iam-2',
    rule_id: 'IAM-002',
    title: 'Root Account Active Access Key Detected',
    service: 'iam',
    domain: 'iam',
    resource_id: 'arn:aws:iam:::root',
    severity: 'CRITICAL',
    description: 'Active root access key.',
    evidence: { AccountAccessKeysPresent: 1 },
    remediation: 'Delete root access key.',
    cis_id: '1.4',
    timestamp: '2026-12-28T11:30:00+00:00',
    data_source: 'demo',
    is_demo: true,
  },
  {
    finding_id: 'fnd-net-5',
    rule_id: 'NET-005',
    title: 'EC2 Instance Publicly Exposed via Correlated Network Path',
    service: 'ec2',
    domain: 'network',
    resource_id: 'arn:aws:ec2:us-east-1::network-interface/eni-demo-bastion-01',
    severity: 'HIGH',
    description: 'Correlated path.',
    evidence: {
      instance_id: 'i-demo-bastion-01',
      instance_state: 'running',
      eni_id: 'eni-demo-bastion-01',
      vpc_id: 'vpc-demo-0001',
      subnet_id: 'subnet-demo-pub-01',
      route_table_id: 'rtb-demo-pub-01',
      network_acl_id: 'acl-demo-pub-01',
      security_group_ids: ['sg-demo-bastion'],
      public_ips: ['54.210.1.10'],
      exposed_service_ports: [22],
      exposed_port_ranges: [],
      confirmed_client_cidrs: ['1.0.0.0/8'],
      reachable_flows: [{ ephemeral_port_range: [1024, 65535] }],
    },
    remediation: 'Restrict SSH.',
    cis_id: null,
    timestamp: '2026-12-28T11:30:00+00:00',
    data_source: 'demo',
    is_demo: true,
  },
];

const DEMO_OVERVIEW = {
  has_scan_data: true,
  data_source: 'demo',
  is_demo: true,
  scan_status: 'DEMO_SIMULATED',
  total_catalog_checks: 19,
  completed_checks: 19,
  failed_checks: 0,
  skipped_checks: 0,
  total_findings: FINDINGS.length,
  severity_counts: { CRITICAL: 1, HIGH: 2, MEDIUM: 0, LOW: 0, INFO: 0 },
  domain_breakdown: [],
  recent_findings: FINDINGS,
};

const DEMO_REPORT_LIST = {
  total: 1,
  reports: [
    {
      report_id: 'demo-simulated-posture-report',
      filename: 'demo-simulated-posture-report.json',
      data_source: 'demo',
      is_demo: true,
      scanner: 'CloudSentinel',
      version: '0.1.0',
      account_id: 'DEMO-000000000000',
      region: 'us-east-1',
      timestamp: '2026-12-28T11:30:00+00:00',
      scan_status: 'DEMO_SIMULATED',
      total_findings: 3,
      severity_counts: { CRITICAL: 1, HIGH: 2, MEDIUM: 0, LOW: 0, INFO: 0 },
      services_affected: ['ec2', 'iam', 's3'],
      size_bytes: 1200,
    },
  ],
};

const DEMO_REPORT_DETAIL = {
  report_id: 'demo-simulated-posture-report',
  filename: 'demo-simulated-posture-report.json',
  data_source: 'demo',
  is_demo: true,
  report: {
    scan_metadata: {
      scanner: 'CloudSentinel',
      version: '0.1.0',
      account_id: 'DEMO-000000000000',
      region: 'us-east-1',
      is_demo: true,
      data_source: 'demo',
    },
    summary: {
      total_findings: 3,
      severity_counts: { CRITICAL: 1, HIGH: 2, MEDIUM: 0, LOW: 0, INFO: 0 },
      services_affected: ['ec2', 'iam', 's3'],
    },
    findings: FINDINGS,
  },
};

function installMockFetch(overrides = {}) {
  return vi.spyOn(globalThis, 'fetch').mockImplementation((input, init) => {
    const urlStr = String(input);
    const jsonOk = (body, status = 200) =>
      Promise.resolve({
        ok: status >= 200 && status < 300,
        status,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => body,
      });

    if (overrides.handler) {
      const custom = overrides.handler(urlStr, init, jsonOk);
      if (custom) return custom;
    }

    if (urlStr.includes('/api/health')) {
      return jsonOk({ status: 'ok', scanner_version: '0.1.0', demo_mode_available: true });
    }
    if (urlStr.includes('/api/domains')) {
      return jsonOk(CATALOG);
    }
    if (urlStr.includes('/api/dashboard/overview')) {
      return jsonOk(DEMO_OVERVIEW);
    }
    if (urlStr.includes('/api/findings')) {
      const u = new URL(urlStr);
      let list = [...FINDINGS];
      const domain = u.searchParams.get('domain');
      const severity = u.searchParams.get('severity');
      const search = u.searchParams.get('search');
      if (domain) list = list.filter((f) => f.domain === domain);
      if (severity) list = list.filter((f) => f.severity === severity);
      if (search) {
        const q = search.toLowerCase();
        list = list.filter(
          (f) => f.title.toLowerCase().includes(q) || f.rule_id.toLowerCase().includes(q)
        );
      }
      return jsonOk({ data_source: 'demo', is_demo: true, total: list.length, findings: list });
    }
    if (urlStr.includes('/api/reports/demo-simulated-posture-report')) {
      return jsonOk(DEMO_REPORT_DETAIL);
    }
    if (urlStr.includes('/api/reports')) {
      return jsonOk(DEMO_REPORT_LIST);
    }
    return jsonOk({ detail: 'Not found' }, 404);
  });
}

function renderPage(route, initialMode = 'demo') {
  return render(
    <ModeProvider initialMode={initialMode}>
      <MemoryRouter initialEntries={[route]}>
        <AppRoutes />
      </MemoryRouter>
    </ModeProvider>
  );
}

describe('Phase 4 Pages & Integrations', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('Findings page filters via backend params and opens FindingDrawer', async () => {
    const spy = installMockFetch();
    const user = userEvent.setup();
    renderPage('/findings');

    expect(await screen.findByText('Root Account Active Access Key Detected')).toBeInTheDocument();
    await user.selectOptions(screen.getByLabelText('Filter by severity'), 'CRITICAL');

    await waitFor(() => {
      expect(spy.mock.calls.some(([u]) => String(u).includes('severity=CRITICAL'))).toBe(true);
    });
    expect(screen.queryByText('Effective S3 Block Public Access Protection Incomplete')).not.toBeInTheDocument();

    await user.click(screen.getByText('Root Account Active Access Key Detected'));
    expect(screen.getByRole('dialog')).toBeInTheDocument();
    expect(screen.getByText('Delete root access key.')).toBeInTheDocument();
  });

  it('S3 page displays all 3 checks and Public Access Block caveat', async () => {
    installMockFetch();
    renderPage('/s3');

    const checks = await screen.findByLabelText('Security checks');
    expect(within(checks).getByText('S3-001')).toBeInTheDocument();
    expect(within(checks).getByText('S3-002')).toBeInTheDocument();
    expect(within(checks).getByText('S3-003')).toBeInTheDocument();
    expect(
      screen.getByText(/does not independently prove that an S3 bucket is actively publicly accessible/i)
    ).toBeInTheDocument();
  });

  it('IAM page displays 4 checks and IAM-004 effective-permissions limitation', async () => {
    installMockFetch();
    renderPage('/iam');

    expect(await screen.findByText('IAM-001')).toBeInTheDocument();
    expect(screen.getByText('IAM-004')).toBeInTheDocument();
    expect(screen.getByText(/does NOT simulate complete effective permissions/i)).toBeInTheDocument();
  });

  it('CloudTrail page distinguishes logging from CloudWatch and notes data events', async () => {
    installMockFetch();
    renderPage('/cloudtrail');

    expect(await screen.findByText('CT-001')).toBeInTheDocument();
    expect(screen.getByText('CT-004')).toBeInTheDocument();
    expect(screen.getByText(/Data events .* are NOT automatically logged/i)).toBeInTheDocument();
  });

  it('Network page renders all 8 checks and interactive NET-005 visualizer', async () => {
    installMockFetch();
    const user = userEvent.setup();
    renderPage('/network');

    const viz = await screen.findByLabelText('NET-005 reachability correlation visualizer');
    expect(within(viz).getByText('From Demo Evidence')).toBeInTheDocument();
    expect(within(viz).getByText('eni-demo-bastion-01')).toBeInTheDocument();
    expect(within(viz).getByText(/does not perform a live port scan/i)).toBeInTheDocument();

    // Switch to illustrative private isolation example
    await user.click(within(viz).getByRole('button', { name: 'Private Isolation Example' }));
    expect(within(viz).getByText('Illustrative Explanation')).toBeInTheDocument();
    expect(within(viz).getByText('Blocked (No IGW)')).toBeInTheDocument();
  });

  it('Reports page displays demo report summary, JSON preview, and download link', async () => {
    installMockFetch();
    renderPage('/reports');

    expect(await screen.findByText('demo-simulated-posture-report.json')).toBeInTheDocument();
    expect(await screen.findByText(/DEMO REPORT — Generated from simulated collector fixtures/i)).toBeInTheDocument();
    const dlLink = screen.getByRole('link', { name: 'Download JSON' });
    expect(dlLink.getAttribute('href')).toContain('/api/reports/demo-simulated-posture-report/download?mode=demo');
  });

  it('Scan Control supports explicit live confirmation and truthful FAILED missing-credentials state', async () => {
    installMockFetch({
      handler: (urlStr, _init, jsonOk) => {
        if (urlStr.endsWith('/api/scans')) {
          return jsonOk(
            {
              scan_id: 'scan-live-test-1',
              state: 'WAITING',
              data_source: 'live',
              is_demo: false,
              domains: ['s3', 'iam', 'cloudtrail', 'network'],
            },
            202
          );
        }
        if (urlStr.includes('/api/scans/scan-live-test-1')) {
          return jsonOk({
            scan_id: 'scan-live-test-1',
            state: 'FAILED',
            data_source: 'live',
            is_demo: false,
            domains: ['s3', 'iam', 'cloudtrail', 'network'],
            error_code: 'MISSING_CREDENTIALS',
            error_message: 'No valid AWS credentials found on the server.',
          });
        }
        return null;
      },
    });
    const user = userEvent.setup();
    renderPage('/scans');

    // Demo mode active by default
    expect(screen.getByTestId('demo-banner')).toBeInTheDocument();

    // Switch explicitly to Live mode
    await user.click(screen.getByRole('button', { name: /Live AWS Mode/i }));
    expect(screen.queryByTestId('demo-banner')).not.toBeInTheDocument();

    // Open confirmation modal before starting scan
    await user.click(screen.getByRole('button', { name: 'Start Live Scan' }));
    const modal = screen.getByRole('dialog');
    expect(within(modal).getByText('Confirm Live AWS Scan')).toBeInTheDocument();
    await user.click(within(modal).getByRole('button', { name: 'Start Live Scan' }));

    // Truthful WAITING state shown, then polled to FAILED without demo fallback
    expect(await screen.findByText('scan-live-test-1')).toBeInTheDocument();
    expect(await screen.findByText('MISSING_CREDENTIALS', {}, { timeout: 2500 })).toBeInTheDocument();
    expect(screen.getByText(/never substitutes demo data/i)).toBeInTheDocument();
  });

  it('switching between Demo and Live mode refreshes data from the correct API mode', async () => {
    const spy = installMockFetch({
      handler: (urlStr, _init, jsonOk) => {
        if (urlStr.includes('/api/dashboard/overview?mode=live')) {
          return jsonOk({
            has_scan_data: false,
            data_source: 'none',
            is_demo: false,
            scan_status: 'NO_SCAN',
            total_catalog_checks: 19,
            completed_checks: 0,
            failed_checks: 0,
            skipped_checks: 0,
            total_findings: 0,
            severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 },
            domain_breakdown: [],
            recent_findings: [],
            message: 'No completed live scan results are available yet.',
          });
        }
        return null;
      },
    });
    const user = userEvent.setup();
    renderPage('/scans');

    // Switch to Live mode and navigate to Overview -> verifies live endpoint queried
    await user.click(screen.getByRole('button', { name: /Live AWS Mode/i }));
    const nav = screen.getByRole('navigation', { name: 'Primary navigation' });
    await user.click(within(nav).getByRole('link', { name: 'Overview' }));

    expect(await screen.findByText('No scan data available')).toBeInTheDocument();
    expect(spy.mock.calls.some(([u]) => String(u).includes('mode=live'))).toBe(true);
    expect(screen.queryByTestId('demo-banner')).not.toBeInTheDocument();

    // Switch back to Demo mode -> verifies demo endpoint queried and banner returns
    await user.click(within(nav).getByRole('link', { name: 'Scan Control' }));
    await user.click(screen.getByRole('button', { name: /Demo Mode \(Default\)/i }));
    await user.click(within(nav).getByRole('link', { name: 'Overview' }));

    expect(await screen.findByText('Severity Distribution')).toBeInTheDocument();
    expect(spy.mock.calls.some(([u]) => String(u).includes('mode=demo'))).toBe(true);
    expect(screen.getByTestId('demo-banner')).toBeInTheDocument();
  });
});
