import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Cpu,
  Globe,
  Layers,
  Lock,
  Network,
  Route,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { SeverityBadge } from './SeverityBadge';

const ILLUSTRATIVE_PRIVATE_VIEW = {
  id: 'illustrative-private',
  label: 'Illustrative: Private Subnet Isolation',
  isIllustrative: true,
  instanceId: 'i-demo-private-db-01 (example)',
  instanceState: 'running',
  eniId: 'eni-demo-db-01',
  publicIps: [],
  subnetId: 'subnet-demo-priv-01',
  routeTableId: 'rtb-demo-priv-01 (local route only)',
  networkAclId: 'acl-demo-priv-01 (denies public 22/3389)',
  securityGroupIds: ['sg-demo-db-exposed (open SG rule, isolated by routing)'],
  exposedPorts: [],
  exposedRanges: [],
  protocols: [],
  ephemeralNote: 'No IGW route — bidirectional internet return path cannot complete.',
};

function formatPorts(ev) {
  const ports = Array.isArray(ev?.exposed_service_ports) ? ev.exposed_service_ports : [];
  const ranges = Array.isArray(ev?.exposed_port_ranges)
    ? ev.exposed_port_ranges.map(([start, end]) => `${start}-${end}`)
    : [];
  return [...ports.map(String), ...ranges];
}

function buildSteps(model) {
  const isExposed = !model.isIllustrative;
  const portsText = model.exposedPorts.length
    ? model.exposedPorts.join(', ')
    : model.exposedRanges.length
    ? model.exposedRanges.map(([s, e]) => `${s}-${e}`).join(', ')
    : 'None';

  return [
    {
      key: 'internet',
      label: 'Internet',
      icon: Globe,
      status: isExposed ? 'warning' : 'blocked',
      value: isExposed ? `${model.addressFamily || 'Public'} clients` : 'Blocked at boundary',
      detail: isExposed
        ? model.cidrCount
          ? `${model.cidrCount} globally routable client CIDR segment(s) after excluding RFC 1918 / reserved ranges.`
          : 'Public client address space evaluated excluding private/reserved CIDRs.'
        : 'Traffic cannot reach the instance from the public internet.',
    },
    {
      key: 'igw',
      label: 'Internet Gateway',
      icon: Network,
      status: isExposed ? 'warning' : 'blocked',
      value: isExposed ? 'Attached (available)' : 'No route to IGW',
      detail: isExposed
        ? `VPC ${model.vpcId || '—'} has an active Internet Gateway enabling bidirectional internet routing.`
        : 'Private subnet route table contains local VPC routing only (no active IGW target).',
    },
    {
      key: 'route',
      label: 'Route Table (LPM)',
      icon: Route,
      status: isExposed ? 'warning' : 'blocked',
      value: model.routeTableId || '—',
      detail: isExposed
        ? 'Longest-Prefix-Match (LPM) resolves external destinations to the active Internet Gateway.'
        : 'Winning LPM route does not target an active Internet Gateway.',
    },
    {
      key: 'subnet',
      label: isExposed ? 'Public Subnet' : 'Private Subnet',
      icon: Layers,
      status: isExposed ? 'warning' : 'safe',
      value: model.subnetId || '—',
      detail: isExposed
        ? 'Subnet is associated with the IGW-backed route table and evaluated Network ACL.'
        : 'Subnet has no internet gateway route, isolating workloads from direct public ingress.',
    },
    {
      key: 'nacl',
      label: 'Network ACL',
      icon: Shield,
      status: isExposed ? 'warning' : 'safe',
      value: model.networkAclId || '—',
      detail: isExposed
        ? `Stateless inbound rule allows service port(s) [${portsText}]; outbound rule permits return ephemeral traffic (${model.ephemeralNote}).`
        : model.ephemeralNote,
    },
    {
      key: 'eni',
      label: 'Network Interface',
      icon: Cpu,
      status: isExposed ? 'warning' : 'safe',
      value: model.eniId || '—',
      detail: isExposed
        ? `Public IP(s): ${(model.publicIps || []).join(', ') || model.elasticIp || 'assigned'}.`
        : 'Private IP only — no public IPv4, Elastic IP, or global IPv6 assigned.',
    },
    {
      key: 'sg',
      label: 'Security Group',
      icon: isExposed ? ShieldAlert : Lock,
      status: isExposed ? 'danger' : 'warning',
      value: (model.securityGroupIds || []).join(', ') || '—',
      detail: isExposed
        ? `Stateful ingress permits public access on port(s): ${portsText}.`
        : 'Even if an SG allows broad ingress, private routing & addressing prevent NET-005 exposure.',
    },
    {
      key: 'ec2',
      label: 'EC2 Instance',
      icon: Server,
      status: isExposed ? 'danger' : 'safe',
      value: model.instanceId || '—',
      detail: isExposed
        ? `Lifecycle state: '${model.instanceState || 'running'}'. Potential public reachability estimated.`
        : `Lifecycle state: '${model.instanceState || 'running'}'. No correlated public exposure path.`,
    },
  ];
}

const NODE_STYLES = {
  danger: 'border-red-500/40 bg-red-500/10 text-red-300',
  warning: 'border-amber-500/40 bg-amber-500/10 text-amber-300',
  safe: 'border-emerald-500/35 bg-emerald-500/10 text-emerald-300',
  blocked: 'border-slate-600/40 bg-slate-500/10 text-slate-300',
};

export function Net005Topology({ findings = [], onSelectFinding }) {
  const [selectedId, setSelectedId] = useState(() => findings[0]?.finding_id || 'illustrative-private');
  const [activeStepKey, setActiveStepKey] = useState('nacl');

  const activeModel = useMemo(() => {
    if (selectedId === 'illustrative-private' || findings.length === 0) {
      return ILLUSTRATIVE_PRIVATE_VIEW;
    }
    const found = findings.find((f) => f.finding_id === selectedId) || findings[0];
    const ev = found.evidence || {};
    const firstFlow = Array.isArray(ev.reachable_flows) ? ev.reachable_flows[0] : null;
    const ephRange = firstFlow?.ephemeral_port_range;
    return {
      id: found.finding_id,
      finding: found,
      isIllustrative: false,
      instanceId: ev.instance_id,
      instanceState: ev.instance_state,
      eniId: ev.eni_id,
      vpcId: ev.vpc_id,
      subnetId: ev.subnet_id,
      routeTableId: ev.route_table_id,
      networkAclId: ev.network_acl_id,
      securityGroupIds: ev.security_group_ids || [],
      publicIps: ev.public_ips || [],
      elasticIp: ev.elastic_ip,
      addressFamily: ev.address_family,
      exposedPorts: ev.exposed_service_ports || [],
      exposedRanges: ev.exposed_port_ranges || [],
      protocols: ev.exposed_protocols || [],
      cidrCount: Array.isArray(ev.confirmed_client_cidrs) ? ev.confirmed_client_cidrs.length : 0,
      ephemeralNote: Array.isArray(ephRange)
        ? `ephemeral ports ${ephRange[0]}-${ephRange[1]}`
        : 'ephemeral ports 1024-65535',
    };
  }, [findings, selectedId]);

  const steps = useMemo(() => buildSteps(activeModel), [activeModel]);
  const activeStep = steps.find((s) => s.key === activeStepKey) || steps[0];
  const exposedPortsLabel = activeModel.isIllustrative
    ? 'None'
    : formatPorts(activeModel.finding?.evidence).join(', ') || 'None';

  return (
    <section
      aria-label="NET-005 reachability correlation visualizer"
      className="cs-card overflow-hidden"
    >
      <header className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1f2a3e] px-5 py-4">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs font-semibold text-orange-400">NET-005</span>
            <h3 className="text-sm font-semibold text-slate-100">
              End-to-End Static Reachability Correlation
            </h3>
            {activeModel.isIllustrative ? (
              <span className="rounded-full border border-slate-500/40 bg-slate-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-slate-300">
                Illustrative Explanation
              </span>
            ) : activeModel.finding?.is_demo ? (
              <span className="rounded-full border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-amber-300">
                From Demo Evidence
              </span>
            ) : (
              <span className="rounded-full border border-sky-500/30 bg-sky-500/10 px-2 py-0.5 text-[10px] font-semibold uppercase text-sky-300">
                From Finding Evidence
              </span>
            )}
          </div>
          <p className="mt-1 text-xs text-slate-400">
            Estimates <strong className="text-slate-200">potential public reachability</strong> from
            static AWS control-plane configuration — does not perform a live port scan or prove a
            service is actively listening.
          </p>
        </div>

        {/* Selector between real NET-005 findings & illustrative private example */}
        <div className="flex flex-wrap items-center gap-2">
          {findings.map((finding) => {
            const label = finding.evidence?.instance_id || finding.resource_id;
            const active = selectedId === finding.finding_id;
            return (
              <button
                key={finding.finding_id}
                type="button"
                onClick={() => setSelectedId(finding.finding_id)}
                className={`rounded-lg border px-2.5 py-1.5 font-mono text-[11px] transition-colors ${
                  active
                    ? 'border-orange-500/50 bg-orange-500/15 text-orange-200'
                    : 'border-[#1f2a3e] bg-[#0b0f17] text-slate-400 hover:border-[#2d3c56] hover:text-slate-200'
                }`}
              >
                {label}
              </button>
            );
          })}
          <button
            type="button"
            onClick={() => setSelectedId('illustrative-private')}
            className={`rounded-lg border px-2.5 py-1.5 text-[11px] font-medium transition-colors ${
              activeModel.isIllustrative
                ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-200'
                : 'border-[#1f2a3e] bg-[#0b0f17] text-slate-400 hover:border-[#2d3c56] hover:text-slate-200'
            }`}
          >
            Private Isolation Example
          </button>
        </div>
      </header>

      {/* 8-Layer Correlation Pipeline (fits cleanly without horizontal scroll on desktop) */}
      <div className="p-5">
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 xl:grid-cols-8">
          {steps.map((step, idx) => {
            const Icon = step.icon;
            const isSelected = activeStep.key === step.key;
            return (
              <button
                key={step.key}
                type="button"
                onClick={() => setActiveStepKey(step.key)}
                className={`relative flex min-w-0 flex-col items-start rounded-xl border p-2.5 text-left transition-all ${
                  NODE_STYLES[step.status]
                } ${isSelected ? 'ring-2 ring-sky-400/60' : 'opacity-90 hover:opacity-100'}`}
              >
                <div className="flex w-full items-center justify-between gap-1">
                  <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span className="inline-flex items-center gap-0.5 font-mono text-[10px] opacity-75">
                    {idx + 1}/8
                    {idx < steps.length - 1 ? (
                      <ArrowRight className="hidden h-2.5 w-2.5 opacity-60 xl:inline" aria-hidden="true" />
                    ) : null}
                  </span>
                </div>
                <p className="mt-2 w-full text-[11px] font-semibold leading-tight text-slate-100">
                  {step.label}
                </p>
                <p
                  className="mt-1 w-full truncate font-mono text-[10px] opacity-85"
                  title={step.value}
                >
                  {step.value}
                </p>
              </button>
            );
          })}
        </div>

        {/* Selected Layer Detail Panel */}
        <div className="mt-4 grid grid-cols-1 gap-4 rounded-xl border border-[#1f2a3e] bg-[#0b0f17] p-4 lg:grid-cols-3">
          <div className="lg:col-span-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
              {activeModel.isIllustrative ? (
                <ShieldCheck className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              ) : (
                <AlertTriangle className="h-4 w-4 text-amber-400" aria-hidden="true" />
              )}
              <span>Layer Detail: {activeStep.label}</span>
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{activeStep.detail}</p>
          </div>

          <div className="space-y-2 border-t border-[#1f2a3e] pt-3 text-xs lg:border-l lg:border-t-0 lg:pl-4 lg:pt-0">
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Exposed Ports</span>
              <span className="font-mono font-semibold text-slate-100">{exposedPortsLabel}</span>
            </div>
            <div className="flex items-center justify-between gap-2">
              <span className="text-slate-400">Return Path</span>
              <span className="text-slate-200">
                {activeModel.isIllustrative ? 'Blocked (No IGW)' : 'NACL Ephemeral Allow'}
              </span>
            </div>
            {activeModel.finding ? (
              <div className="flex items-center justify-between gap-2 pt-1">
                <SeverityBadge severity={activeModel.finding.severity} />
                {onSelectFinding ? (
                  <button
                    type="button"
                    onClick={() => onSelectFinding(activeModel.finding)}
                    className="text-xs font-medium text-sky-400 hover:text-sky-300"
                  >
                    Inspect full evidence →
                  </button>
                ) : null}
              </div>
            ) : null}
          </div>
        </div>
      </div>
    </section>
  );
}
