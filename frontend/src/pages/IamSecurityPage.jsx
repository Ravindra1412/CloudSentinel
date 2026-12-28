import { KeyRound } from 'lucide-react';
import { DomainSecurityView } from '../components/DomainSecurityView';

export function IamSecurityPage() {
  return (
    <DomainSecurityView
      domainKey="iam"
      icon={KeyRound}
      accentColor="#a78bfa"
      contextTitle="AWS IAM Assessment Scope & Limitations"
      contextNotes={[
        'IAM-001 and IAM-002 assess root account hygiene (MFA enablement and active programmatic access keys) from iam:GetAccountSummary.',
        'IAM-003 flags IAM users with direct inline or managed policy attachments rather than group-inherited permissions.',
        'IAM-004 limitation: It detects broad statement-level administrative grants (*:*) and does NOT simulate complete effective permissions across AWS Organizations SCPs, Permissions Boundaries, session policies, explicit Deny statements, or resource-based policies.',
      ]}
    />
  );
}
