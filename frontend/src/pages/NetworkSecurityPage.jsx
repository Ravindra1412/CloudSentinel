import { Network } from 'lucide-react';
import { DomainSecurityView } from '../components/DomainSecurityView';
import { Net005Topology } from '../components/Net005Topology';

export function NetworkSecurityPage() {
  return (
    <DomainSecurityView
      domainKey="network"
      icon={Network}
      accentColor="#fb923c"
      contextTitle="Network Security & NET-005 Static Correlation Scope"
      contextNotes={[
        'NET-005 correlates EC2 lifecycle state, public IP/ENI addressing, route table Longest-Prefix-Match (LPM), attached Internet Gateway, stateful Security Groups, and stateless inbound + ephemeral return Network ACL rules.',
        'NET-005 estimates potential public reachability based on AWS configuration only — it is NOT a live port scan, active connectivity test, or proof that a service is listening on the instance.',
        'Security Group rules flagged by NET-001 through NET-004 identify overly permissive firewall rules even when an instance is isolated inside a private subnet.',
      ]}
      topSlot={({ findingsByRule, onSelectFinding }) => (
        <Net005Topology
          findings={findingsByRule['NET-005'] || []}
          onSelectFinding={onSelectFinding}
        />
      )}
    />
  );
}
