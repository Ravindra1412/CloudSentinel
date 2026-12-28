import { ScrollText } from 'lucide-react';
import { DomainSecurityView } from '../components/DomainSecurityView';

export function CloudTrailSecurityPage() {
  return (
    <DomainSecurityView
      domainKey="cloudtrail"
      icon={ScrollText}
      accentColor="#34d399"
      contextTitle="CloudTrail Logging vs. CloudWatch Monitoring"
      contextNotes={[
        'CloudTrail records AWS control-plane API activity into S3 audit trails, whereas CloudWatch Logs integration (CT-003) enables real-time metric filters, monitoring, and alerting on those events.',
        'CloudTrail findings represent missing or incomplete logging configurations — not evidence of a confirmed security incident or log tampering.',
        'Data events (such as individual S3 GetObject or Lambda Invoke calls) are NOT automatically logged by default management-event trails and must be configured explicitly via event selectors.',
      ]}
    />
  );
}
