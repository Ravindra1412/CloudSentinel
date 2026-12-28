import { Database } from 'lucide-react';
import { DomainSecurityView } from '../components/DomainSecurityView';

export function S3SecurityPage() {
  return (
    <DomainSecurityView
      domainKey="s3"
      icon={Database}
      accentColor="#38bdf8"
      contextTitle="Amazon S3 Security Scope Notes"
      contextNotes={[
        'Missing Public Access Block configuration (S3-001) indicates a preventive control gap — it does not independently prove that an S3 bucket is actively publicly accessible.',
        'Since January 2023, AWS automatically applies SSE-S3 encryption to new uploads; S3-002 checks for explicit bucket-level encryption configuration for defense-in-depth and legacy object awareness.',
        'S3-003 verifies whether bucket policies explicitly deny cleartext HTTP requests (aws:SecureTransport = false).',
      ]}
    />
  );
}
