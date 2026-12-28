# Security Policy and Model — CloudSentinel

## 1. Security Overview

CloudSentinel is an analytical, defensive AWS Cloud Security Posture Analyzer. Its engineering purpose is to discover, parse, and evaluate control-plane configurations and network topologies across Amazon S3, AWS Identity and Access Management (IAM), AWS CloudTrail, and Amazon Virtual Private Cloud (VPC) infrastructure.

CloudSentinel identifies security risks, compliance drifts, and network exposure paths using evidence-based evaluation rules. Because it operates within cloud environments containing sensitive infrastructure metadata, this document outlines the security architecture, credential-handling principles, least-privilege permission models, offline testing mechanisms, and responsible disclosure expectations governing this project.

---

## 2. Read-Only Design Architecture

CloudSentinel is explicitly designed as a read-only assessment framework.

### A. Read-Only API Code Contract
All resource collectors in [`cloudsentinel/collectors/`](cloudsentinel/collectors) inherit from `BaseCollector` and are programmed to invoke only non-mutating AWS API operations:
- **Session & Identity:** `sts:GetCallerIdentity`.
- **Amazon S3 Storage:** `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketAcl`, `s3:GetBucketPolicy`, `s3:GetBucketPolicyStatus`, `s3:GetEncryptionConfiguration`, `s3:GetBucketPublicAccessBlock`, `s3control:GetPublicAccessBlock`.
- **AWS IAM:** `iam:GetAccountSummary`, `iam:GetAccountAuthorizationDetails`, `iam:GetPolicy`, `iam:GetPolicyVersion`.
- **AWS CloudTrail:** `ec2:DescribeRegions`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors`, `kms:DescribeKey`.
- **Amazon VPC & EC2 Networking:** `ec2:DescribeVpcs`, `ec2:DescribeSubnets`, `ec2:DescribeInstances`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeSecurityGroups`, `ec2:DescribeRouteTables`, `ec2:DescribeInternetGateways`, `ec2:DescribeNetworkAcls`.

CloudSentinel contains **zero code for resource creation, configuration mutation, state manipulation, or resource deletion**. It does not perform active probing, port scanning, packet injection, or automated remediation.

### B. Application Design vs. IAM-Enforced Security
> **Important Distinction:**  
> The read-only nature of CloudSentinel's Python source code is an application-level design contract. The application itself cannot enforce read-only boundaries if the underlying runtime environment or code is modified. True read-only protection in AWS is enforced exclusively by AWS Identity and Access Management (IAM) at the API gateway layer. Users must always execute CloudSentinel using IAM credentials that restrict permissions to read-only actions.

---

## 3. AWS Credential Handling

CloudSentinel delegates credential resolution to the official AWS SDK for Python (`boto3`) and does not implement custom credential storage or parsing.

### A. Credential Provider Chain
The [`SessionManager`](cloudsentinel/session.py) initializes sessions via standard `boto3.Session`, honoring the AWS standard credential provider chain:
1. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`).
2. Shared credentials file (`~/.aws/credentials`).
3. AWS config file (`~/.aws/config`, supporting CLI profiles via `profile_name`).
4. Assume role configurations and process credentials.
5. Amazon ECS container credentials or Amazon EC2 instance metadata (IMDS) IAM roles.

### B. Secret Protection Invariants
- **No Hardcoded Credentials:** CloudSentinel source files, tests, and configuration files contain zero hardcoded AWS access keys, secret keys, or API tokens.
- **No Secret Values in Findings or Logs:** The finding models ([`Finding`](cloudsentinel/models/finding.py)) and summary objects ([`ExecutionSummary`](cloudsentinel/models/summary.py)) record resource identifiers (ARNs, IDs, CIDRs, port numbers, and policy statement structures). They never capture, log, or export secret keys, passwords, session tokens, or private payload data.
- **Local Configuration Safety:** CloudSentinel does not write credentials, temporary sessions, or access keys to disk.

---

## 4. Least-Privilege AWS Access Model

To operate CloudSentinel safely and adhere to the principle of least privilege, operators must use dedicated read-only credentials.

### Recommended IAM Policy Structure
Do not grant `AdministratorAccess` or broad write privileges to CloudSentinel. The operator should attach a policy that grants access strictly to the required read-only operations.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudSentinelReadOnlyAssessment",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "s3:ListAllMyBuckets",
        "s3:GetBucketLocation",
        "s3:GetBucketAcl",
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "s3:GetEncryptionConfiguration",
        "s3:GetBucketPublicAccessBlock",
        "s3control:GetPublicAccessBlock",
        "iam:GetAccountSummary",
        "iam:GetAccountAuthorizationDetails",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "cloudtrail:DescribeTrails",
        "cloudtrail:GetTrailStatus",
        "cloudtrail:GetEventSelectors",
        "kms:DescribeKey",
        "ec2:DescribeRegions",
        "ec2:DescribeVpcs",
        "ec2:DescribeSubnets",
        "ec2:DescribeInstances",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeRouteTables",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeNetworkAcls"
      ],
      "Resource": "*"
    }
  ]
}
```

### AWS Managed Policies
- **`arn:aws:iam::aws:policy/SecurityAudit`:** This AWS-managed policy covers the vast majority of CloudSentinel's read-only assessment requirements across IAM, S3, CloudTrail, KMS, and EC2. However, operators should confirm whether account-level S3 Control Public Access Block permissions (`s3control:GetPublicAccessBlock`) are permitted or restricted by organization SCPs.
- **`arn:aws:iam::aws:policy/ReadOnlyAccess`:** Provides comprehensive read access across all AWS services, covering all operations required by CloudSentinel.
- If specific read permissions are missing, CloudSentinel catches the `AccessDenied` exception, logs the limitation, and marks the scan status as `ScanStatus.PARTIAL` without terminating unexpectedly.

---

## 5. Safe Assessment Requirements

When executing CloudSentinel against AWS environments, operators must observe the following safeguards:

1. **Explicit Authorization:** Execute CloudSentinel only against AWS accounts, environments, and organizational units for which you have explicit, authorized permission to perform security posture assessments.
2. **Dedicated Audit Identities:** Run scans using a dedicated IAM role or IAM user provisioned strictly for security assessment purposes. Never run CloudSentinel using root account credentials.
3. **Scope Verification:** Verify the targeted AWS CLI profile (`profile_name`) and regional scope (`region_name`) prior to initiating collection.
4. **Interpretation of Incomplete Assessments:** If API calls return `AccessDenied`, `ThrottlingException`, or `UnauthorizedOperation`, CloudSentinel records these failures in `ExecutionSummary.errors` and sets the overall assessment status to **`ScanStatus.PARTIAL`**.  
   > **Critical Posture Rule:**  
   > An assessment resulting in `ScanStatus.PARTIAL` with zero findings must **never** be interpreted as a clean or compliant security state. It indicates that security checks could not be fully completed due to missing permissions or unavailable data.

---

## 6. Web Dashboard & FastAPI API Security Model

When operating CloudSentinel through the FastAPI backend (`backend/`) and React dashboard (`frontend/`), the following additional controls are enforced:

- **Restricted CORS:** FastAPI allows only local development frontend origins (`http://localhost:5173`, `http://127.0.0.1:5173`) with `allow_credentials=False` and methods restricted to `GET` and `POST`.
- **Strict Request Validation & Credential Rejection:** Request schemas use Pydantic with `ConfigDict(extra="forbid")`. Unexpected fields (such as AWS access keys or secret keys submitted in `POST /api/scans`) are rejected with HTTP `422`.
- **No Browser Credentials or Storage:** The React frontend never accepts AWS secret keys, never calls AWS APIs directly, and does not use `localStorage` or `sessionStorage`.
- **Secret & Traceback Redaction:** `backend/services/security.py` redacts AWS key ID patterns (`AKIA`/`ASIA`/`AROA`/`AIDA`) and secret/token key-value pairs and strips multi-line tracebacks from API errors. A global unhandled exception handler returns a generic HTTP `500` JSON response.
- **Report Path Traversal Protection:** `ReportRepository` restricts JSON report reads and downloads strictly to the configured `reports/` directory via allowlist ID regex validation and `Path.resolve().is_relative_to(...)` containment. Pre-existing root-level report files are never listed or served.
- **Demo / Live Data Isolation:** Demo fixtures use synthetic identifier `DEMO-000000000000`, carry `data_source: "demo"` and `is_demo: true`, and are strictly separated from live scan storage and reports (`404` on cross-mode requests). Failed live scans never fall back to demo data.
- **Concurrency Safety:** Only one live scan can run at a time (in-memory lock returning HTTP `409 Conflict` for concurrent attempts).

> **Validation Status:** Live AWS scanning has **not** yet been validated against an active AWS account. All automated tests and Demo Mode evaluations run offline.

---

## 7. Offline Testing and Network Safety

The automated test suite (**765 total passing tests**: **727** core engine tests across 17 test modules in `tests/`, **23** backend/Demo Mode tests in `backend/tests/`, and **15** React frontend tests in `frontend/src/__tests__/`) executes completely offline, preventing accidental network traffic to live AWS infrastructure.

### Test Isolation Architecture
1. **Mock AWS Credential Fixture ([`tests/conftest.py`](tests/conftest.py)):**  
   An automated pytest fixture (`aws_credentials_env`) sets dummy environment variables (`testing-access-key-id`, `testing-secret-access-key`) and sets `AWS_EC2_METADATA_DISABLED = "true"`. This prevents `boto3` from attempting to resolve credentials against local user configuration files or the EC2 Instance Metadata Service (IMDS).
2. **Botocore Client Stubbing:**  
   All AWS service interactions in tests are stubbed using `botocore.stub.Stubber`. API requests are intercepted in-memory by botocore event handlers, simulating both successful payloads and realistic AWS error codes (`AccessDenied`, `NoSuchEntity`, `ThrottlingException`).
3. **Socket-Level Blocking Guard ([`tests/test_network_guard.py`](tests/test_network_guard.py)):**  
   A mandatory fixture (`block_unmocked_network`) monkeypatches Python's standard `socket.socket.connect` to raise a `RuntimeError` if any test attempts to establish an external TCP connection.
   - *Verification Scope:* The socket guard prevents unexpected network egress initiated through Python's standard socket library. It does not inspect external system processes or non-Python network routines (none of which are used in this project).

---

## 8. Sensitive Information and Git Hygiene

Operators and contributors must ensure that sensitive operational data is never committed to version control.

### .gitignore Protections
The repository's [`.gitignore`](.gitignore) file explicitly blocks standard secret and credential artifacts:
- `.aws/` (local AWS CLI profiles and credential files)
- `credentials`
- `*.pem`, `*.key`, `*.token` (private keys, certificates, and authentication tokens)
- `.env`, `.env.*` (local environment variable definitions)
- `secrets.json`
- Python virtual environments (`.venv/`, `.venv_old/`, `venv/`, `env/`)
- Frontend dependencies & build outputs (`node_modules/`, `dist/`)
- Generated scan reports (`report.json`, `*.report.json`, `/*-report.json`, `reports/`)
- Bytecode caches (`__pycache__/`, `*.pyc`)

### Operator Best Practices
- Never commit terminal reports or JSON exports that contain real AWS account IDs, internal IP addressing, or customer resource names.
- Use sanitized, synthetic identifiers when creating documentation or test fixtures.

---

## 9. Vulnerability Reporting and Responsible Disclosure

Security assessments and security tooling must adhere to responsible disclosure principles.

### Reporting Process
If you identify a security defect, logic vulnerability, credential exposure risk, or unintended API behavior within CloudSentinel:
1. **Do Not Open Public Issues:** Do not disclose potential vulnerabilities or exploit details in public issue trackers, forums, or pull requests.
2. **Private Notification:** Because this project is currently maintained as a private portfolio and placement project, an official automated vulnerability reporting platform has not yet been integrated. Prior to public release or deployment, a dedicated private security contact channel will be established and published here.
3. **Remediation & Review:** Reports will be reviewed directly by the project developer (Ravindra Swami). Verified defects will be addressed through controlled, test-driven remediation before any code publication.

---

## 10. Scope and Technical Limitations

CloudSentinel is an analytical security scanner and possesses clear operational boundaries:

- **Not a Penetration-Testing or Exploitation Tool:** CloudSentinel does not attempt to exploit discovered vulnerabilities, bypass firewalls, brute-force credentials, or execute payload injections.
- **No Automated Remediation:** CloudSentinel does not modify user security groups, revoke policies, or alter AWS resources. Remediation must be reviewed and applied by authorized cloud administrators.
- **Control-Plane Perimeter Boundary:** Network reachability analysis (`NET-005`) evaluates infrastructure up to the Elastic Network Interface (ENI). It does not inspect operating system host firewalls (`iptables`, `nftables`, Windows Defender Firewall) or verify whether application daemon processes are actively bound and listening on exposed ports.
- **No Simulation of Effective IAM Permissions:** The `IAM-004` administrative access check flags policy statements granting wildcard `*:*` permissions. It does not compute effective runtime permissions across complex combinations of SCPs, Permissions Boundaries, session policies, or explicit Deny statements.
- **Defined Service Coverage:** CloudSentinel assesses Amazon S3, AWS IAM, AWS CloudTrail, and Amazon VPC/EC2. It does not provide complete coverage across all 200+ AWS services (e.g. Amazon RDS, AWS Lambda, Amazon EKS, and AWS Secrets Manager are outside the current assessment scope).
- **No Formal CIS Certification:** While individual rules map to CIS AWS Foundations Benchmark controls, CloudSentinel is an independent assessment project and has not been certified by the Center for Internet Security (CIS).

---

## 11. Proprietary Notice

**Copyright (c) 2026 Ravindra Swami. All rights reserved.**

CloudSentinel is the proprietary original intellectual property and security engineering project of Ravindra Swami. This document and the associated codebase are maintained for educational, technical evaluation, and portfolio placement purposes. No general license to copy, distribute, modify, reverse-engineer, or commercially utilize this software is granted.

Third-party dependencies utilized by this project (including `boto3`, `botocore`, and `pytest`) remain the property of their respective copyright holders and are governed by their respective licenses.
