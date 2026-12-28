# CloudSentinel — AWS Cloud Security Posture Analyzer

![Python 3.10+](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-REST%20API-009688?style=flat-square&logo=fastapi&logoColor=white)
![React 18 + Vite](https://img.shields.io/badge/React%2018-Vite%20+%20Tailwind-61DAFB?style=flat-square&logo=react&logoColor=black)
![boto3 >=1.34.0](https://img.shields.io/badge/boto3->=1.34.0-FF9900?style=flat-square&logo=amazonaws&logoColor=white)
![Engine Tests: 727 Passing](https://img.shields.io/badge/Engine%20Tests-727%20Passing-2EA44F?style=flat-square&logo=pytest&logoColor=white)
![API Tests: 23 Passing](https://img.shields.io/badge/API%20Tests-23%20Passing-2EA44F?style=flat-square&logo=pytest&logoColor=white)
![UI Tests: 15 Passing](https://img.shields.io/badge/UI%20Tests-15%20Passing-2EA44F?style=flat-square&logo=vitest&logoColor=white)
![Security: Read-Only Analysis](https://img.shields.io/badge/Security-Read--Only%20Analysis-6f42c1?style=flat-square&logo=securityscorecard&logoColor=white)

A modular, defensive Cloud Security Posture Management (CSPM) project engineered in Python and `boto3`, extended with a **FastAPI REST backend** and an interactive **React security dashboard**. CloudSentinel evaluates AWS configurations across Identity and Access Management (IAM), Amazon S3 storage, AWS CloudTrail audit logging, and Amazon VPC/EC2 networking against industry benchmarks (including controls mapped to the CIS AWS Foundations Benchmark).

The original **CLI scanner remains fully intact and independent**. The web dashboard wraps the exact same Python engine through FastAPI without duplicating any security rules, and includes a credential-free **Demo Mode** that evaluates simulated collector payloads through all **19 real CloudSentinel rules**.

> **Honesty & Validation Status:**
> - **Offline & Demo Verified:** All 727 core engine tests, 23 FastAPI/Demo tests, and 15 React Vitest tests run completely offline without AWS credentials or live network access.
> - **Live AWS Not Yet Validated:** Live AWS scanning has **not** yet been validated against an active AWS account. Do not treat simulated Demo Mode findings as real AWS scan results.
> - **Portfolio Project:** CloudSentinel is an independent security engineering project — it is not formally CIS-certified, not deployed as a production SaaS platform, and does not cover all AWS services.

---

## Table of Contents

- [1. Overview & Problem Statement](#1-overview--problem-statement)
- [2. Key Features](#2-key-features)
- [3. Security Coverage — 19 Implemented Rules](#3-security-coverage--19-implemented-rules)
  - [A. Amazon S3 Storage Security](#a-amazon-s3-storage-security)
  - [B. AWS Identity and Access Management (IAM)](#b-aws-identity-and-access-management-iam)
  - [C. AWS CloudTrail Audit Logging](#c-aws-cloudtrail-audit-logging)
  - [D. Amazon VPC & Network Security](#d-amazon-vpc--network-security)
- [4. Technology Stack](#4-technology-stack)
- [5. System Architecture](#5-system-architecture)
- [6. Scan Execution Lifecycle](#6-scan-execution-lifecycle)
- [7. Security Rule Evaluation & Accounting Workflow](#7-security-rule-evaluation--accounting-workflow)
- [8. Deep Dive: NET-005 Multi-Layer EC2 Exposure Analysis](#8-deep-dive-net-005-multi-layer-ec2-exposure-analysis)
  - [Why Single-Layer Checking Fails](#why-single-layer-checking-fails)
  - [Eight-Stage Network Exposure Assessment](#eight-stage-network-exposure-assessment)
  - [Continuous Port Interval Evaluation](#continuous-port-interval-evaluation)
  - [Scope Boundaries & Operational Limitations](#scope-boundaries--operational-limitations)
- [9. Project Directory Structure](#9-project-directory-structure)
- [10. Module Relationships](#10-module-relationships)
- [11. Installation & Development Setup](#11-installation--development-setup)
- [12. AWS Configuration & IAM Permissions](#12-aws-configuration--iam-permissions)
- [13. CLI Usage & Execution Examples](#13-cli-usage--execution-examples)
- [14. Interactive Web Dashboard & Demo Mode](#14-interactive-web-dashboard--demo-mode)
  - [Dashboard Pages (8 Routes)](#dashboard-pages-8-routes)
  - [Demo Mode vs. Live AWS Mode](#demo-mode-vs-live-aws-mode)
  - [Starting the Backend and Frontend (Windows PowerShell)](#starting-the-backend-and-frontend-windows-powershell)
- [15. FastAPI REST API Overview](#15-fastapi-rest-api-overview)
- [16. Understanding Scan Results & Exit Codes](#16-understanding-scan-results--exit-codes)
  - [Finding Schema](#finding-schema)
  - [Execution Summary & Accounting](#execution-summary--accounting)
  - [Standardized CLI Exit Codes](#standardized-cli-exit-codes)
- [17. Automated Testing Architecture](#17-automated-testing-architecture)
- [18. Security Design & Operational Boundaries](#18-security-design--operational-boundaries)
- [19. Documentation & Development Roadmap](#19-documentation--development-roadmap)
- [20. Author & Project Information](#20-author--project-information)

---

## 1. Overview & Problem Statement

In modern cloud computing, misconfigurations represent the leading cause of security breaches and compliance violations. Under the **AWS Shared Responsibility Model**:
- **AWS is responsible for security *OF* the cloud** (physical facilities, hardware hypervisors, and core utility infrastructure).
- **The Customer is responsible for security *IN* the cloud** (customer data, IAM credentials, access control policies, firewall rules, and operating systems).

Common cloud configuration mistakes include publicly exposed S3 buckets, root accounts lacking Multi-Factor Authentication (MFA), fragmented CloudTrail audit logs that fail to monitor all regions, and open management ports (SSH/RDP) on virtual firewalls.

### The Challenge: Single-Layer Alert Fatigue
Traditional cloud auditing tools frequently evaluate security boundaries in isolation. For example, flagging a Security Group rule simply because it permits inbound TCP port 22 from `0.0.0.0/0` often generates **false positives**:
- The associated EC2 instance may be stopped or terminated.
- The instance may reside in a private subnet with no route to an Internet Gateway.
- The instance may lack a public or Elastic IP address.
- An upstream stateless Network ACL (NACL) may explicitly deny traffic on port 22 or drop return packets on client ephemeral ports.

This single-layer approach creates noise and alert fatigue for security operations teams.

### CloudSentinel's Solution
**CloudSentinel** addresses this challenge through deterministic, evidence-based posture analysis. It connects to an AWS account, extracts factual control-plane configurations via read-only APIs, evaluates configurations against security best practices, and produces structured findings with actionable remediation steps. In the network domain, it correlates routing, gateways, firewalls, and addressing to evaluate potential end-to-end reachability.

> **Read-Only Safety Guarantee:**
> CloudSentinel is strictly a passive, non-destructive security auditing engine. It contains **zero** code for resource creation, configuration modification, state mutation, or resource deletion. All evaluations are performed in memory over data collected via read-only AWS APIs (`Get*`, `List*`, `Describe*`).

---

## 2. Key Features

- **Modular Python Architecture:** Decoupled design separating authentication, read-only data collection, mathematical evaluation, domain data modeling, and reporting.
- **Read-Only AWS Collection via `boto3`:** Programmed to invoke non-destructive AWS APIs (`Get*`, `List*`, `Describe*`), adhering to the principle of least privilege.
- **Dual-Layer S3 Storage Auditing:** Audits account-wide and bucket-level Public Access Block (PAB) settings, default server-side encryption (SSE-S3 / SSE-KMS), and in-transit TLS transport policy enforcement.
- **IAM Credential Hygiene & Policy Governance:** Detects missing root MFA, active root access keys, direct user policy attachments, and overly permissive administrative wildcard grants (`*:*`).
- **CloudTrail Multi-Region Governance:** Implements a formal 3-state qualification model (`QUALIFIED`, `DISQUALIFIED`, `INDETERMINATE`) across all enabled AWS regions, log file integrity validation, CloudWatch Logs streaming, and KMS CMK encryption at rest.
- **Perimeter & Network Security Auditing:** Flags unrestricted public access to SSH (22), RDP (3389), all-traffic rules (`-1`), 16+ sensitive database/management ports, unrestricted egress, and overly broad subnet Network ACLs.
- **End-to-End EC2 Network Exposure Analysis (`NET-005`):** Correlates instance states, public IPv4/IPv6 addresses, route table Longest-Prefix-Match (LPM) targets, active Internet Gateways, stateful Security Groups, and stateless 2D NACL return paths.
- **EC2 Instance Metadata Hardening (`NET-006`):** Audits EC2 IMDSv2 token requirements (`HttpTokens == 'required'`) to protect against Server-Side Request Forgery (SSRF) credential theft.
- **Execution Tracking & Partial Scan Accounting:** Tracks check execution status (`ScanStatus.COMPLETE` vs. `ScanStatus.PARTIAL`) to prevent false-negative compliance claims when AWS permissions are restricted.
- **Dual Reporting Engines:** Outputs formatted console tables with optional ANSI colors, or machine-readable JSON reports suitable for CI/CD pipelines and SIEM ingestion.
- **Offline Test Isolation and Network Safeguards:** Comprehensive test suite of 727 automated tests designed to avoid live AWS interactions, leveraging mock credentials, `botocore.stub.Stubber`, and an active socket-blocking test fixture.

---

## 3. Security Coverage — 19 Implemented Rules

CloudSentinel implements **19 verified security rules** across four AWS infrastructure domains. Every rule inherits from a common abstract base class ([`BaseRule`](cloudsentinel/rules/base.py)) and evaluates normalized in-memory configuration dictionaries.

### A. Amazon S3 Storage Security

| Rule ID | Rule Class | Assessment Scope | Security Risk Identified |
| :---: | :--- | :--- | :--- |
| **S3-001** | `S3PublicAccessBlockRule` | Evaluates account-level and bucket-level Public Access Block (PAB) configurations. | Accidental public exposure of object storage due to missing account-wide or bucket-specific access blocks (CIS AWS 2.1.4). |
| **S3-002** | `S3DefaultEncryptionRule` | Checks whether explicit default server-side encryption (SSE-S3 or SSE-KMS) is configured on the bucket. | Unencrypted data at rest; defense-in-depth verification for legacy buckets created prior to automatic SSE-S3 enforcement. |
| **S3-003** | `S3SecureTransportRule` | Audits bucket policies to confirm explicit denial of unencrypted HTTP requests (`aws:SecureTransport: false`). | Data interception, credential theft, and eavesdropping during transit over unencrypted cleartext HTTP (CIS AWS 2.1.1). |

### B. AWS Identity and Access Management (IAM)

| Rule ID | Rule Class | Assessment Scope | Security Risk Identified |
| :---: | :--- | :--- | :--- |
| **IAM-001** | `IAMRootMFARule` | Queries account summary to check if Multi-Factor Authentication (MFA) is active on the root account. | Complete account takeover via compromised root credentials without secondary verification (CIS AWS 1.5). |
| **IAM-002** | `IAMRootAccessKeyRule` | Queries account summary to verify that no active programmatic access keys exist for the root account. | Unrestricted, long-lived administrative API access susceptible to source code leaks and automated credential harvesting (CIS AWS 1.4). |
| **IAM-003** | `IAMUserGroupPermissionsRule` | Audits IAM user identities to ensure policies are attached via groups rather than directly to individual users. | Permission sprawl, privilege creep, and administrative overhead resulting from inconsistent direct policy assignments (CIS AWS 1.15). |
| **IAM-004** | `IAMAdminAccessRule` | Analyzes identity-based policies for full administrative wildcard statements (`Action: *`, `Resource: *`, `Effect: Allow`). | Violation of the principle of least privilege, enabling unmonitored lateral movement and unauthorized privilege escalation (CIS AWS 1.16). |

### C. AWS CloudTrail Audit Logging

| Rule ID | Rule Class | Assessment Scope | Security Risk Identified |
| :---: | :--- | :--- | :--- |
| **CT-001** | `CloudTrailMultiRegionRule` | Evaluates whether at least one active multi-region trail records read/write management events across all enabled regions. | Blind spots in unmonitored AWS regions where adversary activity or unauthorized resource creation occurs undetected (CIS AWS 3.1). |
| **CT-002** | `CloudTrailLogValidationRule` | Checks whether CloudTrail log file digest validation is enabled across discovered trails. | Undetected log tampering, log deletion, or audit record falsification following an infrastructure compromise (CIS AWS 3.2). |
| **CT-003** | `CloudTrailCloudWatchRule` | Verifies that CloudTrail trails are actively configured to stream events to an Amazon CloudWatch Logs log group. | Delayed detection of high-risk security events without real-time metric filtering and automated security alarms (CIS AWS 3.4). |
| **CT-004** | `CloudTrailKMSEncryptionRule` | Checks whether CloudTrail audit logs are encrypted at rest using a Customer-Managed KMS Key (CMK). | Inability to enforce independent key access policies, rotation requirements, and dual-authorization boundaries for audit logs (CIS AWS 3.7). |

### D. Amazon VPC & Network Security

| Rule ID | Rule Class | Assessment Scope | Security Risk Identified |
| :---: | :--- | :--- | :--- |
| **NET-001** | `NetworkSSHExposureRule` | Checks if Security Groups allow unrestricted inbound access (`0.0.0.0/0` or `::/0`) to SSH port TCP 22. | Automated brute-force attacks, credential stuffing, and remote administrative exploitation of Linux compute instances. |
| **NET-002** | `NetworkRDPExposureRule` | Checks if Security Groups allow unrestricted inbound access (`0.0.0.0/0` or `::/0`) to RDP port TCP 3389. | Remote Desktop Protocol attacks, ransomware deployment, and credential stuffing targeting Windows workloads. |
| **NET-003** | `NetworkAllTrafficRule` | Detects Security Groups allowing unrestricted inbound access across all protocols (`protocol: -1`) or complete port ranges (`0-65535`). | Total virtual perimeter bypass, exposing all running instance network listeners to the public internet. |
| **NET-004** | `NetworkSensitivePortsRule` | Checks Security Groups for public ingress to 16+ known database, directory, and cache ports (e.g. 3306, 5432, 6379, 27017, 445). | Database exposure, unauthenticated cache access, directory exploitation, and remote data exfiltration. |
| **NET-005** | `NetworkEC2ExposureRule` | Correlates instance states, public IPs, route table LPM routes, Internet Gateways, Security Groups, and bidirectional NACL return paths. | Identifies EC2 instances with configurations indicating potential bidirectional public internet reachability across routing, gateways, security groups, and network ACLs. |
| **NET-006** | `NetworkIMDSv2Rule` | Checks whether EC2 instances require IMDSv2 tokens (`HttpTokens: required`) and restrict hop limits. | SSRF-based credential exfiltration allowing application vulnerabilities to steal attached EC2 IAM instance profile credentials (CIS AWS 5.5). |
| **NET-007** | `NetworkUnrestrictedEgressRule` | Identifies Security Groups configured with unrestricted outbound internet egress (`0.0.0.0/0` or `::/0`) across all ports. | Uncontrolled outbound connectivity facilitating command-and-control (C2) beaconing and unmonitored data exfiltration. |
| **NET-008** | `NetworkBroadNaclRule` | Evaluates subnet Network ACL ingress rules in ascending numerical order for overly permissive access to management ports (22/3389). | Overly broad subnet perimeter filtering undermining downstream defense-in-depth firewall controls (CIS AWS 5.1). |

---

## 4. Technology Stack

### Core Security Engine & CLI
| Technology | Purpose in Project | Implementation Details |
| :--- | :--- | :--- |
| **Python (>= 3.10)** | Core programming language | Verified in `.venv` on Python `3.12.10`. Uses strict type annotations, dataclasses, and standard libraries. |
| **`boto3` (>= 1.34.0)** | AWS SDK for Python | Used exclusively for read-only API calls across S3, IAM, CloudTrail, EC2, STS, and KMS. |
| **`botocore` (>= 1.34.0)** | Underlying AWS client library | Powers client configuration, error parsing (`ClientError`), and offline stubbing via `botocore.stub.Stubber`. |
| **`ipaddress`** | Standard networking library | IPv4/IPv6 CIDR parsing, RFC 1918/reserved exclusion, subnet subtraction, and LPM routing. |
| **`dataclasses` & `enum`** | Domain modeling | Powers `Finding`, `Severity`, `ExecutionSummary`, and `ScanStatus`. |
| **`argparse`** | CLI parsing & routing | Implemented in [`cloudsentinel/cli.py`](cloudsentinel/cli.py) with standardized exit codes (`0`–`5`). |
| **`pytest` (>= 8.0.0)** | Core automated testing | Runs 727 offline engine, collector, rule, reporter, and CLI tests. |

### Web Backend (`backend/`)
| Technology | Purpose in Project | Implementation Details |
| :--- | :--- | :--- |
| **FastAPI** | REST integration layer | Wraps `DOMAIN_REGISTRY`, `invoke_rule()`, `SessionManager`, and `JsonReporter` with zero duplicated security logic. |
| **Uvicorn** | Local ASGI server | Serves the FastAPI backend on `http://127.0.0.1:8000` with interactive OpenAPI docs at `/api/docs`. |
| **Pydantic** | Request/response validation | Strict input schemas (`extra="forbid"` rejects unexpected credential fields on `POST /api/scans`). |
| **`httpx`** | API test client support | Used with FastAPI `TestClient` for offline endpoint and security boundary tests. |

### Interactive Dashboard (`frontend/`)
| Technology | Purpose in Project | Implementation Details |
| :--- | :--- | :--- |
| **React 18 + Vite 6** | Frontend UI & build tooling | Dark CSPM interface with vendor chunk splitting (`vendor-react`, `vendor-charts`, `vendor-icons`). |
| **Tailwind CSS 3** | Design system & layout | Responsive dark navy/charcoal enterprise-inspired interface for desktop (`1440×900`) and mobile (`390×844`). |
| **React Router 6** | Client-side routing | Navigation across 8 dedicated dashboard routes with active state and mobile slide-over drawer. |
| **Recharts 2** | Data visualization | API-bound Severity Distribution donut chart and Findings by Domain bar chart. |
| **Lucide React** | Iconography | Consistent vector icons across navigation, badges, domain cards, and the `NET-005` topology view. |
| **Native Fetch API** | HTTP API client | Zero-dependency REST client in `frontend/src/api/client.js` (no browser AWS SDK calls, no `localStorage` secrets). |
| **Vitest + React Testing Library** | Frontend testing | 15 component and integration tests running in `jsdom`. |

> **Database Decision:** CloudSentinel intentionally does **not** use PostgreSQL, MySQL, or SQLite. Scan job history is held safely in memory (resets on backend restart), and saved live JSON reports persist inside the controlled `reports/` directory.

---

## 5. System Architecture

CloudSentinel preserves the original standalone Python/Boto3 engine as the single source of truth and extends it with an optional **FastAPI + React** web interface. Both the CLI and the FastAPI backend invoke the exact same collectors, security rules, and reporting models.

```mermaid
flowchart TD
    subgraph WebUI["React Dashboard (frontend/, port 5173)"]
        UI_PAGES["8 Routes: Overview, Findings, S3, IAM, CloudTrail, Network (NET-005), Reports, Scan Control"]
        UI_CLIENT["Native Fetch API Client + ModeContext (Demo / Live)"]
        UI_PAGES --> UI_CLIENT
    end

    subgraph API["FastAPI Integration Layer (backend/, port 8000)"]
        ROUTES["REST Endpoints + Strict CORS + Pydantic Validation"]
        STORE["In-Memory ScanStore (single active live scan lock)"]
        REPOS["ReportRepository (strict reports/ confinement)"]
        DEMO_FIX["Isolated Demo Fixtures (DEMO-000000000000)"]
        ROUTES --> STORE
        ROUTES --> REPOS
        ROUTES --> DEMO_FIX
    end

    subgraph Engine["Existing CloudSentinel Engine (cloudsentinel/ — Unchanged)"]
        CLI["Standalone CLI (cli.py)"]
        SM["SessionManager (session.py) -> sts:GetCallerIdentity"]
        COLL["4 Read-Only Collectors (S3, IAM, CloudTrail, Network)"]
        EVAL["Network Evaluator (LPM Routes & 2D Stateless NACL)"]
        RULES["19 Security Rules (DOMAIN_REGISTRY + invoke_rule)"]
        MODELS["Finding & ExecutionSummary Models"]
        REPORTERS["TerminalReporter & JsonReporter"]

        CLI --> SM
        SM --> COLL
        COLL --> EVAL
        COLL --> RULES
        EVAL --> RULES
        RULES --> MODELS
        MODELS --> REPORTERS
    end

    subgraph AWS["AWS Read-Only APIs (Live Mode / CLI)"]
        AWS_SVC["S3 · S3Control · IAM · CloudTrail · KMS · EC2 · STS"]
    end

    UI_CLIENT -->|"HTTP REST (JSON)"| ROUTES
    STORE -->|"Threadpool execution"| SM
    DEMO_FIX -.->|"Evaluated offline by real rules (no AWS calls)"| RULES
    SM -->|"boto3 (Read-Only)"| AWS_SVC
```

### Layer Descriptions

1. **Authentication Layer (`cloudsentinel.session`):** The `SessionManager` utilizes the standard AWS credential chain. Before initiating a scan, it validates credentials via `sts:GetCallerIdentity` to retrieve caller identity attributes (`Account`, `Arn`, and `UserId`), or raises typed exceptions (`MissingCredentialsError`, `AccessDeniedAuthError`).
2. **Collection Layer (`cloudsentinel.collectors`):** Service-specific collectors inherit from `BaseCollector`. Collectors query AWS APIs using strictly read-only calls, manage pagination, and normalize raw API responses into structured Python dictionaries.
3. **Correlation Layer (`cloudsentinel.rules.network.evaluator`):** An in-memory evaluation engine that resolves route table Longest-Prefix-Match rules, performs 2D interval intersections across CIDRs and port ranges, and checks bidirectional packet flow.
4. **Security Rules Layer (`cloudsentinel.rules`):** Domain rules inherit from `BaseRule`. Rules evaluate normalized topologies in memory, assign deterministic severity ratings, and return structured findings.
5. **Model Layer (`cloudsentinel.models`):** Strongly typed dataclasses. `Finding` encapsulates rule ID, resource ARN, severity, evidence, remediation, and CIS benchmarks. `ExecutionSummary` records total, successful, failed, and skipped checks alongside scan completeness status (`COMPLETE` or `PARTIAL`).
6. **Reporting Layer (`cloudsentinel.reporters`):** Decoupled formatters that serialize findings and execution statistics into human-readable console tables or machine-readable JSON documents.

---

## 6. Scan Execution Lifecycle

The following diagram details the end-to-end execution lifecycle of a `cloudsentinel scan` command from invocation to exit code:

```mermaid
flowchart TD
    START(["User executes 'cloudsentinel scan'"]) --> PARSE["CLI: parse_args() & validate_args()"]

    PARSE -- "Invalid Flags / Domain" --> EXIT4["Exit Code 4 (EXIT_INVALID_ARGS)"]
    PARSE -- Valid Arguments --> INIT_SM["SessionManager: Initialize Boto3 Session"]

    INIT_SM --> VERIFY_STS["SessionManager: verify_caller_identity()"]
    VERIFY_STS -- "Auth Denied / No Credentials" --> EXIT3["Exit Code 3 (EXIT_AUTH_ERROR)"]

    VERIFY_STS -- Authenticated --> LOOP_DOM["Iterate Requested Domains (s3, iam, cloudtrail, network)"]

    LOOP_DOM --> COLL["Collector: collect()"]
    COLL -- "Collector Failed (AccessDenied / Error)" --> RECORD_FAIL["Record Collector Failure & Skip Domain Rules"]
    COLL -- Success --> SYNC_STAT["CLI: _sync_collector_status()"]

    SYNC_STAT --> EVAL_RULES["Iterate Rules in Domain: invoke_rule()"]

    EVAL_RULES -- "Rule Crashed" --> RECORD_ERR["Record Rule Error in ExecutionSummary"]
    EVAL_RULES -- "Rule Evaluated" --> RECORD_CHK["Update ExecutionSummary Check Counts"]

    RECORD_FAIL & RECORD_ERR & RECORD_CHK --> MORE_DOM{"More Domains?"}
    MORE_DOM -- Yes --> LOOP_DOM
    MORE_DOM -- No --> DEDUP_SORT["Deduplicate & Sort Findings by Severity"]

    DEDUP_SORT --> REPORT_FILE{"--report-file specified?"}
    REPORT_FILE -- Yes --> WRITE_JSON["JsonReporter: save_report()"]
    WRITE_JSON -- "I/O Disk Error" --> EXIT5["Exit Code 5 (EXIT_RUNTIME_ERROR)"]
    WRITE_JSON -- Success --> OUTPUT_DISP
    REPORT_FILE -- No --> OUTPUT_DISP["Emit Output: Terminal / JSON stdout"]

    OUTPUT_DISP --> RESOLVE_EXIT{"Resolve Exit Code Priority"}
    RESOLVE_EXIT -- "summary.status == PARTIAL" --> EXIT2["Exit Code 2 (EXIT_PARTIAL_SCAN)"]
    RESOLVE_EXIT -- "Findings > 0 and --fail-on-findings" --> EXIT1["Exit Code 1 (EXIT_SECURITY_FINDINGS)"]
    RESOLVE_EXIT -- Clean Complete Scan --> EXIT0["Exit Code 0 (EXIT_SUCCESS)"]
```

---

## 7. Security Rule Evaluation & Accounting Workflow

CloudSentinel distinguishes between:
1. **A Security Finding:** A successfully evaluated resource that violates a security rule (e.g. an S3 bucket lacking encryption).
2. **A Clean Evaluation:** A successfully evaluated resource that satisfies all security controls (compliant).
3. **A Partially Assessed Rule:** A rule that could not evaluate certain items due to missing evidence or permission denials.
4. **An Execution Error:** An unexpected API or runtime error that interrupted scanning.

```mermaid
flowchart TD
    DATA["Collected Domain Data (dict)"] --> DEF_VAL{"Defensive Evidence Validation<br/>(validate_*_evidence)"}

    DEF_VAL -- "Evidence Missing / Malformed" --> RECORD_PARTIAL["Record Unassessed Diagnostic<br/>Set summary.status = PARTIAL<br/>Mark Check as Failed/Skipped"]

    DEF_VAL -- "Evidence Well-Formed" --> RULE_EVAL["Rule Evaluation Logic (evaluate)"]

    RULE_EVAL --> COND{"Configuration Non-Compliant?"}
    COND -- Yes --> GEN_FIND["build_finding()<br/>Construct Finding with Evidence"]
    COND -- No --> CLEAN["Compliant Resource<br/>(No Finding Generated)"]

    GEN_FIND --> COLLECT_FIND["Append Finding to Rule Results"]
    CLEAN --> CHK_ACC["CLI Check Accounting"]
    COLLECT_FIND --> CHK_ACC

    CHK_ACC --> ACC_CHECK{"Did Rule Record Errors?"}
    ACC_CHECK -- "No Errors (Clean)" --> INCR_OK["summary.add_success()<br/>total_checks + 1, successful_checks + 1"]
    ACC_CHECK -- "Errors Recorded" --> INCR_FAIL["summary.total_checks + 1<br/>summary.failed_checks + 1<br/>summary.status = PARTIAL"]

    RECORD_PARTIAL --> FINALIZE["Finalize ExecutionSummary"]
    INCR_OK --> FINALIZE
    INCR_FAIL --> FINALIZE
```

> **Important Principle:** Missing evidence or an API `AccessDenied` error is **never** treated as proof that a resource is secure. When access is restricted, CloudSentinel records the error, flags the scan as `PARTIAL`, and returns Exit Code 2.

---

## 8. Deep Dive: NET-005 Multi-Layer EC2 Exposure Analysis

Located in [`cloudsentinel/rules/network/net_ec2_exposure.py`](cloudsentinel/rules/network/net_ec2_exposure.py).

### Why Single-Layer Checking Fails
Traditional security scanners commonly audit firewalls in isolation:
*"Security Group `sg-01` allows port 80 from `0.0.0.0/0`, so instance `i-01` is publicly exposed!"*

In real AWS environments, this is frequently **false**:
- The instance may be in a private subnet with no route to an Internet Gateway.
- The instance may lack a public IPv4 or Elastic IP address.
- The subnet Network ACL may block inbound port 80.
- The subnet Network ACL outbound rules may block return traffic on ephemeral ports (`1024-65535`).

### Eight-Stage Network Exposure Assessment
To identify configurations indicating potential public network reachability, `NET-005` evaluates whether all eight conditions are met simultaneously across the evaluated configuration stages:

```mermaid
flowchart TD
    EC2["EC2 Instance"] --> L1{"1. Lifecycle State == 'running'?"}
    L1 -- No --> P1["Compliant (Stopped/Terminated)"]
    L1 -- Yes --> L2{"2. Public Addressing on ENI?<br/>(Public IPv4, Elastic IP, or Global IPv6)"}

    L2 -- No --> P2["Compliant (Private IP Only)"]
    L2 -- Yes --> L3{"3. Subnet Route Table LPM?<br/>(Winning LPM Target resolves to active IGW)"}

    L3 -- No --> P3["Compliant (Private Subnet / NAT Route)"]
    L3 -- Yes --> L4{"4. Internet Gateway Attached?<br/>(IGW State == 'available' in VPC)"}

    L4 -- No --> P4["Compliant (Detached Gateway)"]
    L4 -- Yes --> L5{"5. Stateful Security Group Ingress?<br/>(Permits public ingress on service port)"}

    L5 -- No --> P5["Compliant (SG Drops Inbound Packets)"]
    L5 -- Yes --> L6{"6. Stateless Inbound NACL?<br/>(Permits traffic on candidate port interval)"}

    L6 -- No --> P6["Compliant (Inbound NACL Drops Packets)"]
    L6 -- Yes --> L7{"7. Stateless Outbound NACL Return?<br/>(Permits return traffic on client ephemeral ports)"}

    L7 -- No --> P7["Compliant (Outbound NACL Drops Return)"]
    L7 -- Yes --> L8{"8. Exclude Non-Global CIDRs?<br/>(RFC 1918, Loopback, Link-Local, VPC Local)"}

    L8 -- Internal Space --> P8["Compliant (Internal VPC Communication)"]
    L8 -- Public Space --> VULN["POTENTIAL EXPOSURE IDENTIFIED<br/>Finding Generated (NET-005)"]
```

### Continuous Port Interval Evaluation
Naive scanners often test discrete port samples (e.g., checking only ports `[22, 80, 443]`). This creates dangerous false negatives if a custom port (such as `5500`) is allowed by a Security Group rule covering range `5000–6000` and permitted by a NACL rule.

**CloudSentinel's Interval-Aware Solution:**
In [`cloudsentinel/rules/network/evaluator.py`](cloudsentinel/rules/network/evaluator.py), CloudSentinel extracts continuous candidate intervals `[start, end]` from Security Group rules and intersects them with Network ACL rules using a two-dimensional interval algorithm (`evaluate_nacl_2d`). The evaluator calculates the exact reachable sub-interval (e.g. `[5500, 5500]`), eliminating sampling blind spots.

### Scope Boundaries & Operational Limitations
- **Perimeter Boundary:** Evaluates network path up to the Elastic Network Interface (ENI). It does not inspect in-guest OS firewalls (`iptables`, `nftables`, Windows Defender Firewall).
- **Process Listening State:** Does not verify whether an operating system process or daemon is actively listening on the exposed port.
- **Protocol `-1` Expansion:** Security Group protocol `"-1"` (all traffic) expands into transport protocols TCP (`6`) and UDP (`17`). Non-transport protocols (ICMP, GRE, ESP) are excluded from bidirectional port interval correlation.
- **Evidence Capping:** Granular flow records in `evidence["reachable_flows"]` are capped at 50 records per finding to maintain concise report sizes.
- **Static Configuration Analysis:** NET-005 performs static analysis of AWS control-plane configurations. It identifies configurations indicating potential public network reachability based on routing tables, gateways, and firewall rules; it does not prove that an attacker can successfully connect to an active service, nor does it perform live packet injection or penetration testing.

---

## 9. Project Directory Structure

```text
CloudSentinel/
├── .gitignore                          # Git ignore definitions
├── pyproject.toml                      # PEP 517/621 project configuration & pytest settings
├── requirements.txt                    # Project runtime & testing dependencies
├── README.md                           # Main project documentation
├── SECURITY.md                         # Security policy, credential invariants & disclosure
├── CONTRIBUTING.md                     # Development guidelines & contribution policy
│
├── docs/                               # Architecture & technical documentation
│   └── ARCHITECTURE.md                 # Complete technical architecture specification
│
├── cloudsentinel/                      # Core application package
│   ├── __init__.py                     # Package version metadata (__version__ = "0.1.0")
│   ├── __main__.py                     # Module execution entrypoint (python -m cloudsentinel)
│   ├── cli.py                          # CLI argument parser, domain routing & scan orchestrator
│   ├── session.py                      # SessionManager: AWS credentials, profiles & STS validation
│   │
│   ├── collectors/                     # Read-only AWS resource collectors
│   │   ├── __init__.py
│   │   ├── base.py                     # BaseCollector abstract base class & CollectorError
│   │   ├── s3.py                       # S3Collector: buckets, encryption, PAB, policies, ACLs
│   │   ├── iam.py                      # IAMCollector: users, groups, roles, policy normalizer
│   │   ├── cloudtrail.py               # CloudTrailCollector: multi-region trails, KMS, CloudWatch
│   │   └── network.py                  # NetworkCollector: VPCs, subnets, EC2, ENIs, SGs, NACLs, routes
│   │
│   ├── models/                         # Domain models & execution tracking
│   │   ├── __init__.py
│   │   ├── finding.py                  # Finding dataclass & Severity enum (CRITICAL..INFO)
│   │   └── summary.py                  # ExecutionSummary dataclass & ScanStatus enum (COMPLETE/PARTIAL)
│   │
│   ├── reporters/                      # Output presentation & file serialization
│   │   ├── __init__.py
│   │   ├── terminal.py                 # TerminalReporter: ASCII tables & ANSI color highlighting
│   │   └── json_reporter.py            # JsonReporter: structured JSON export & atomic file writing
│   │
│   └── rules/                          # Security posture rules & mathematical evaluators
│       ├── __init__.py
│       ├── base.py                     # BaseRule abstract base class
│       ├── s3/                         # S3 Storage Security Rules
│       │   ├── s3_public_access_block.py   # S3-001: Public Access Block verification
│       │   ├── s3_default_encryption.py    # S3-002: Default server-side encryption (SSE)
│       │   └── s3_secure_transport.py     # S3-003: In-transit TLS policy enforcement
│       ├── iam/                        # IAM Governance Rules
│       │   ├── iam_root_mfa.py             # IAM-001: Root account MFA verification
│       │   ├── iam_root_access_key.py      # IAM-002: Root active access key check
│       │   ├── iam_user_group_permissions.py # IAM-003: User group privilege inheritance
│       │   └── iam_admin_access.py         # IAM-004: Wildcard admin access detection (*:*)
│       ├── cloudtrail/                 # CloudTrail Audit Logging Rules
│       │   ├── cloudtrail_multi_region.py  # CT-001: Multi-region active trail verification
│       │   ├── cloudtrail_log_validation.py # CT-002: Log file digest validation
│       │   ├── cloudtrail_cloudwatch.py    # CT-003: CloudWatch Logs real-time integration
│       │   └── cloudtrail_kms_encryption.py # CT-004: Customer-managed KMS encryption at rest
│       └── network/                    # VPC & EC2 Network Security Rules
│           ├── common.py               # Shared network validation & defensive helpers
│           ├── evaluator.py            # LPM route resolver & 2D NACL interval evaluator
│           ├── net_ssh_exposure.py     # NET-001: Unrestricted SSH (port 22) ingress
│           ├── net_rdp_exposure.py     # NET-002: Unrestricted RDP (port 3389) ingress
│           ├── net_all_traffic.py      # NET-003: Unrestricted all-traffic ingress (-1)
│           ├── net_sensitive_ports.py  # NET-004: Sensitive database & management ports
│           ├── net_ec2_exposure.py     # NET-005: End-to-end correlated EC2 public exposure
│           ├── net_imdsv2.py           # NET-006: IMDSv2 token & hop limit enforcement
│           ├── net_unrestricted_egress.py # NET-007: Unrestricted outbound egress
│           └── net_broad_nacl.py       # NET-008: Broad subnet Network ACL ingress rules
│
└── tests/                              # Automated test suite (727 tests across 17 modules)
    ├── __init__.py
    ├── conftest.py                     # Mock credentials & active socket-blocking fixture
    ├── test_base_interfaces.py         # BaseCollector & BaseRule contract tests
    ├── test_session.py                 # SessionManager & STS credential validation tests
    ├── test_finding_model.py           # Finding model validation & serialization tests
    ├── test_reporters.py               # Terminal & JSON reporter formatting tests
    ├── test_cli.py                     # CLI argument parsing, domain routing & exit code tests
    ├── test_s3_collector.py            # S3Collector mocked API tests
    ├── test_s3_rules.py                # S3-001 through S3-003 security rule tests
    ├── test_iam_collector.py           # IAMCollector & policy document normalization tests
    ├── test_iam_rules.py               # IAM-001 through IAM-004 security rule tests
    ├── test_cloudtrail_collector.py    # CloudTrailCollector multi-region discovery tests
    ├── test_cloudtrail_rules.py        # CT-001 through CT-004 security rule tests
    ├── test_network_collector.py       # NetworkCollector VPC topology tests
    ├── test_network_evaluator.py       # LPM route resolution & 2D NACL evaluator tests
    ├── test_network_evaluator_intervals.py # Continuous port interval correlation tests
    ├── test_network_guard.py           # Socket blocker guard verification test
    ├── test_network_rules.py           # NET-001 through NET-008 unit & reliability tests
    └── test_net_005_integration.py     # NET-005 multi-layer network integration tests
│
├── backend/                            # FastAPI integration layer (reuses cloudsentinel/)
│   ├── __init__.py
│   ├── requirements-api.txt            # Isolated API deps (fastapi, uvicorn, pydantic, httpx)
│   ├── config.py                       # CORS origins, controlled reports/ dir, settings
│   ├── schemas.py                      # Pydantic request/response models
│   ├── main.py                         # FastAPI app factory, CORS, exception handler, REST routes
│   ├── services/
│   │   ├── catalog.py                  # Builds 4-domain / 19-check catalog from DOMAIN_REGISTRY
│   │   ├── security.py                 # Secret/traceback redaction & deterministic finding_id
│   │   ├── reports.py                  # Path-traversal-safe ReportRepository (reports/ only)
│   │   ├── scan_store.py               # Thread-safe in-memory scan state & single-scan lock
│   │   ├── scanner.py                  # Programmatic scan orchestrator reusing existing engine
│   │   ├── demo_fixtures.py            # Simulated collector payloads (DEMO-000000000000)
│   │   └── demo_runner.py              # Runs demo fixtures through all 19 real rules
│   └── tests/                          # 23 offline FastAPI & Demo Mode tests
│       ├── conftest.py                 # Socket guard & botocore.stub.Stubber helpers
│       ├── test_api.py                 # API, auth, partial scan, CORS, traversal, redaction tests
│       └── test_demo_mode.py           # Demo/live isolation, 19-rule & NET-005 demo tests
│
└── frontend/                           # React 18 + Vite + Tailwind CSS dashboard
    ├── package.json
    ├── vite.config.js                  # Dev server, Vitest config, vendor manualChunks
    ├── tailwind.config.js
    ├── .env.example                    # Safe default VITE_API_BASE_URL=http://127.0.0.1:8000
    └── src/
        ├── api/client.js               # Native Fetch API wrapper
        ├── context/ModeContext.jsx     # Explicit demo vs. live mode state
        ├── utils/severity.js           # Shared severity colors & timestamp formatting
        ├── components/                 # Sidebar, Header, Layout, DemoBanner, FindingDrawer,
        │                               # SummaryCard, ChartCard, SeverityBadge, StatusBadge,
        │                               # DomainSecurityView, Net005Topology, ConfirmScanModal,
        │                               # LoadingState, EmptyState, ErrorState
        ├── pages/                      # OverviewPage, FindingsPage, S3SecurityPage,
        │                               # IamSecurityPage, CloudTrailSecurityPage,
        │                               # NetworkSecurityPage, ReportsPage, ScanControlPage
        └── __tests__/                  # 15 Vitest + React Testing Library tests
```

---

## 10. Module Relationships

The diagram below shows how the primary software modules interact:

```mermaid
flowchart LR
    subgraph CLI_Module["CLI & Orchestration"]
        CLI_PY["cloudsentinel.cli"]
    end

    subgraph Session_Module["Authentication"]
        SESS_PY["cloudsentinel.session"]
    end

    subgraph Collectors_Module["Data Ingestion"]
        BASE_COLL["collectors.base"]
        S3_COLL["collectors.s3"]
        IAM_COLL["collectors.iam"]
        CT_COLL["collectors.cloudtrail"]
        NET_COLL["collectors.network"]
        BASE_COLL --> S3_COLL & IAM_COLL & CT_COLL & NET_COLL
    end

    subgraph Rules_Module["Security Analysis"]
        BASE_RULE["rules.base"]
        EVAL_PY["rules.network.evaluator"]
        COMMON_PY["rules.network.common"]
        S3_RULES["rules.s3.*"]
        IAM_RULES["rules.iam.*"]
        CT_RULES["rules.cloudtrail.*"]
        NET_RULES["rules.network.*"]
        BASE_RULE --> S3_RULES & IAM_RULES & CT_RULES & NET_RULES
        EVAL_PY --> NET_RULES
        COMMON_PY --> NET_RULES
    end

    subgraph Models_Module["Data Contracts"]
        FINDING_PY["models.finding"]
        SUMMARY_PY["models.summary"]
    end

    subgraph Reporters_Module["Output Formatting"]
        TERM_PY["reporters.terminal"]
        JSON_PY["reporters.json_reporter"]
    end

    CLI_PY --> SESS_PY
    CLI_PY --> BASE_COLL
    CLI_PY --> BASE_RULE
    CLI_PY --> FINDING_PY & SUMMARY_PY
    CLI_PY --> TERM_PY & JSON_PY
    SESS_PY -.->|"Injects Boto3 Clients"| BASE_COLL
    BASE_COLL -.->|"Provides Normalized Data"| BASE_RULE
    BASE_RULE -.->|"Generates Findings"| FINDING_PY
    BASE_RULE -.->|"Updates Accounting"| SUMMARY_PY
```

---

## 11. Installation & Development Setup

### Prerequisites
- **Python 3.10 or higher** (verified on Python 3.12.4).
- AWS CLI configured with valid credentials (or an active IAM role).

### Step 1: Clone the Repository
```bash
git clone https://github.com/Ravindra1412/CloudSentinel.git
cd CloudSentinel
```

### Step 2: Create a Virtual Environment
```bash
# Windows (PowerShell):
python -m venv .venv

# Linux / macOS:
python3 -m venv .venv
```

### Step 3: Activate the Virtual Environment
```bash
# Windows (PowerShell):
.venv\Scripts\Activate.ps1

# Windows (Command Prompt):
.venv\Scripts\activate.bat

# Linux / macOS:
source .venv/bin/activate
```

### Step 4: Install Dependencies
Install runtime and testing dependencies from `requirements.txt`:
```bash
pip install -r requirements.txt
```

Optionally install CloudSentinel in editable development mode to register the `cloudsentinel` console script:
```bash
pip install -e .
```

### Step 5: Verify the Installation
```bash
# Check version output:
cloudsentinel --version
# Expected: cloudsentinel 0.1.0

# Or via Python module invocation:
python -m cloudsentinel --version
```

---

## 12. AWS Configuration & IAM Permissions

CloudSentinel utilizes the standard AWS credential provider chain through `boto3`. It never prompts for plaintext keys or writes credentials to disk.

### Configuring Credentials
Configure an AWS named profile using the official AWS CLI:
```bash
aws configure --profile audit-profile
```
You will be prompted for:
- `AWS Access Key ID`
- `AWS Secret Access Key`
- `Default region name` (e.g., `us-east-1`)
- `Default output format` (e.g., `json`)

Alternatively, configure standard environment variables:
```bash
export AWS_ACCESS_KEY_ID="AKIA..."
export AWS_SECRET_ACCESS_KEY="..."
export AWS_DEFAULT_REGION="us-east-1"
```

### Recommended IAM Least-Privilege Policies
CloudSentinel executes strictly read-only API calls. To maintain least-privilege security, AWS-managed policies such as **`SecurityAudit`** (`arn:aws:iam::aws:policy/SecurityAudit`) or **`ReadOnlyAccess`** serve as suggested starting points. However, attaching a managed policy does not guarantee that every CloudSentinel API call will succeed in all environments. Effective permissions in AWS depend on several factors, including:
- Explicit `Deny` statements in identity-based or resource-based policies
- AWS Organizations Service Control Policies (SCPs)
- IAM Permissions Boundaries
- Session policies on assumed roles
- Target service availability and regional permissions

If an API call is denied by policy, CloudSentinel records the limitation and flags the execution as `ScanStatus.PARTIAL` rather than failing silently.

#### Required Read-Only AWS APIs

| Service | Boto3 APIs Invoked by CloudSentinel |
| :--- | :--- |
| **AWS STS** | `sts:GetCallerIdentity` |
| **Amazon S3** | `s3:ListAllMyBuckets`, `s3:GetBucketLocation`, `s3:GetBucketAcl`, `s3:GetBucketPolicy`, `s3:GetBucketPolicyStatus`, `s3:GetEncryptionConfiguration`, `s3:GetBucketPublicAccessBlock`, `s3control:GetPublicAccessBlock` |
| **AWS IAM** | `iam:GetAccountSummary`, `iam:GetAccountAuthorizationDetails`, `iam:GetPolicy`, `iam:GetPolicyVersion` |
| **AWS CloudTrail** | `ec2:DescribeRegions`, `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus`, `cloudtrail:GetEventSelectors`, `kms:DescribeKey` |
| **Amazon EC2 / VPC** | `ec2:DescribeVpcs`, `ec2:DescribeSubnets`, `ec2:DescribeInstances`, `ec2:DescribeNetworkInterfaces`, `ec2:DescribeSecurityGroups`, `ec2:DescribeRouteTables`, `ec2:DescribeInternetGateways`, `ec2:DescribeNetworkAcls` |

---

## 13. CLI Usage & Execution Examples

The CLI provides a unified `scan` command:

```bash
cloudsentinel scan [options]
# Or:
python -m cloudsentinel scan [options]
```

### Supported CLI Options

| Option | Short | Description | Default |
| :--- | :---: | :--- | :--- |
| `--help` | `-h` | Display help message and exit. | — |
| `--version` | `-v` | Display program version (`0.1.0`) and exit. | — |
| `--profile PROFILE` | `-p` | AWS named profile from `~/.aws/credentials`. | Default profile |
| `--region REGION` | `-r` | Target AWS region (e.g. `us-east-1`). Overrides profile default. | Profile / session default |
| `--domain DOMAIN` | `-d` | Domain(s) to scan: `s3`, `iam`, `cloudtrail`, `network`, `all`. Repeatable. | `all` |
| `--output MODE` | `-o` | Output display mode: `terminal`, `json`, or `both`. | `terminal` |
| `--report-file PATH` | — | File path to save structured JSON report (required when `-o both`). | None |
| `--fail-on-findings` | — | Exit with code `1` if any security findings are detected. | Disabled (`False`) |
| `--no-color` | — | Disable ANSI color codes in terminal output. | Disabled (`False`) |

### Practical Execution Examples

#### 1. Full Account Scan (Terminal Output)
```bash
cloudsentinel scan
```
Performs a full audit across S3, IAM, CloudTrail, and Network domains using default AWS credentials and outputs a formatted terminal report.

#### 2. Specific Profile and Targeted Domains
```bash
cloudsentinel scan --profile sec-audit -d s3 -d iam
```
Scans only the S3 and IAM domains using the `sec-audit` named profile.

#### 3. Regional Network Scan with JSON Export
```bash
cloudsentinel scan -d network --region us-east-1 -o both --report-file network-report.json
```
Evaluates VPC network posture in `us-east-1`, displaying the terminal summary table while simultaneously writing the complete JSON report to `network-report.json`.

#### 4. Pure JSON Output for Scripting & CI/CD
```bash
cloudsentinel scan -d cloudtrail -o json
```
Emits raw, structured JSON directly to standard output, suitable for piping into `jq` or external processors.

#### 5. CI/CD Security Gating (Pull Request Enforcement)
```bash
cloudsentinel scan --fail-on-findings -o both --report-file audit.json
```
Exits with return code `1` if any security vulnerabilities are discovered, blocking pipeline progression if misconfigurations exist.

---

## 14. Interactive Web Dashboard & Demo Mode

CloudSentinel's React dashboard runs alongside the FastAPI backend and presents findings, check catalogs, reports, and scan controls across **8 routes**.

### Dashboard Pages (8 Routes)

| Route | Page | Capabilities |
| :--- | :--- | :--- |
| `/` | **Overview** | KPI summary cards, Severity Distribution donut chart, Findings by Domain bar chart, domain quick links, and Recent Findings table with slide-over detail drawer. |
| `/findings` | **Security Findings** | Backend-driven search (rule ID, title, resource), severity & domain filters, resource ID filter, sorting (severity/title), demo/live tags, and `FindingDrawer` evidence inspection. |
| `/s3` | **S3 Security** | `S3-001` through `S3-003` check cards, scoped findings, remediation guidance, and note clarifying missing Public Access Block alone does not prove public exposure. |
| `/iam` | **IAM Security** | `IAM-001` through `IAM-004` check cards and findings, including explicit `IAM-004` scope limitations (no full SCP/boundary/session-policy simulation). |
| `/cloudtrail` | **CloudTrail Security** | `CT-001` through `CT-004` check cards distinguishing CloudTrail logging from CloudWatch monitoring and noting data events are not automatically logged. |
| `/network` | **Network Security** | All 8 network checks (`NET-001`–`NET-008`) plus the interactive **`NET-005` 8-layer static reachability correlation visualizer** populated from finding evidence, with an explicitly labeled illustrative private-subnet isolation toggle. |
| `/reports` | **Reports** | Lists available JSON reports strictly from the controlled scope (`reports/` for live, simulated demo report for demo), severity counts, JSON preview, and safe download. |
| `/scans` | **Scan Control** | Explicit **Demo Mode** vs **Live AWS Mode** switcher, domain/region selectors, live-scan confirmation modal, and truthful lifecycle states (`WAITING`, `RUNNING`, `COMPLETE`, `PARTIAL`, `FAILED`) with no fake percentage progress. |

### Dashboard Screenshots (Demo Mode — Simulated Data)

> All screenshots below show **Demo Mode** (`DEMO-000000000000`) — simulated collector payloads evaluated offline by CloudSentinel's 19 real rules.

| Overview Dashboard | Security Findings & Evidence Drawer |
| :---: | :---: |
| ![Overview Dashboard](docs/screenshots/overview.png) | ![Security Findings Explorer](docs/screenshots/findings.png) |

| Network Security & NET-005 Correlation | JSON Reports Viewer |
| :---: | :---: |
| ![Network Security NET-005 Visualizer](docs/screenshots/network-net005.png) | ![JSON Reports Viewer](docs/screenshots/reports.png) |

| Scan Control (Demo / Live Mode Switcher) |
| :---: |
| ![Scan Control](docs/screenshots/scan-control.png) |

### Demo Mode vs. Live AWS Mode

- **Demo Mode (Default):** Requires **zero AWS credentials** and makes **zero AWS network calls**. Simulated collector-shaped payloads (using unmistakably simulated identifier `DEMO-000000000000`) are evaluated offline through the **exact same 19 real CloudSentinel rules**, producing internally consistent demo findings (including `NET-005` correlated public bastion/web paths vs. isolated private DB). A persistent `DEMO DATA – SIMULATED AWS FINDINGS` banner is displayed across every page, and every demo record carries `data_source: "demo"` and `is_demo: true`.
- **Live AWS Mode:** Uses the backend host's standard AWS credential chain via `SessionManager` (credentials are never sent from or stored in the browser). If credentials are missing or denied, the scan truthfully reports `FAILED` (`MISSING_CREDENTIALS` / `ACCESS_DENIED`) and **never falls back to demo data**.
- **Strict Separation:** Demo findings and reports return HTTP `404` when queried in `mode=live`, and live reports return `404` in `mode=demo`.

### Starting the Backend and Frontend (Windows PowerShell)

> **Windows Note:** If PowerShell execution policy blocks `npm.ps1`, use `npm.cmd` as shown below.

**1. Install optional API & frontend dependencies (first time only):**
```powershell
# Install isolated FastAPI backend dependencies into the existing .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements-api.txt

# Install React frontend dependencies locally inside frontend/
npm.cmd --prefix frontend install
```

**2. Start the FastAPI backend (Terminal 1):**
```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --reload
```

**3. Start the React dashboard (Terminal 2):**
```powershell
cd frontend
npm.cmd run dev
```

Open **`http://127.0.0.1:5173`** in your browser. Interactive OpenAPI documentation is available at **`http://127.0.0.1:8000/api/docs`**.

*(Optional)* Configure a custom API base URL by copying `frontend/.env.example` to `frontend/.env` and setting `VITE_API_BASE_URL`.

---

## 15. FastAPI REST API Overview

All endpoints are served under `http://127.0.0.1:8000` with CORS restricted to `http://localhost:5173` and `http://127.0.0.1:5173`. Interactive OpenAPI documentation: **`http://127.0.0.1:8000/api/docs`**.

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/health` | Service status, scanner version (`0.1.0`), domain count, check count (`19`), active scan state, `demo_mode_available`. |
| `GET` | `/api/domains` | Authoritative catalog of all 4 domains and 19 security rules loaded from `DOMAIN_REGISTRY`, including scope caveats. |
| `GET` | `/api/dashboard/overview?mode=demo\|live` | KPI totals, severity counts, domain breakdown, check counts, `rule_finding_counts`, and recent findings. |
| `GET` | `/api/findings?mode=demo\|live` | Filtered and sorted findings (`severity`, `domain`, `resource_id`, `search`, `sort_by`, `sort_order`). |
| `GET` | `/api/findings/{finding_id}?mode=demo\|live` | Single finding lookup by deterministic API-layer ID (`fnd-<hash>`). |
| `GET` | `/api/reports?mode=demo\|live` | Lists demo report (`mode=demo`) or validated JSON reports strictly inside `reports/` (`mode=live`). |
| `GET` | `/api/reports/{report_id}?mode=demo\|live` | Returns full structured JSON report with `data_source` / `is_demo` metadata. |
| `GET` | `/api/reports/{report_id}/download?mode=demo\|live` | Downloads validated JSON report with `X-CloudSentinel-Data-Source` header. |
| `POST` | `/api/scans` | Starts a non-blocking live scan in a worker thread (`202 Accepted`; rejects extra credential fields with `422` and concurrent scans with `409`). |
| `GET` | `/api/scans/{scan_id}` | Returns truthful job state (`WAITING`, `RUNNING`, `COMPLETE`, `PARTIAL`, `FAILED`), sanitized errors, and `ExecutionSummary`. |
| `GET` | `/api/scans/{scan_id}/results` | Returns completed scan metadata, summary, and findings (`409` while running). |

---

## 16. Understanding Scan Results & Exit Codes

### Finding Schema

The following illustrative example shows the structure of a serialized `Finding` dictionary produced by the analyzer:

```json
{
  "rule_id": "NET-005",
  "title": "EC2 Instance Directly Exposed to Internet via Correlated Network Path",
  "service": "network",
  "resource_id": "i-0123456789abcdef0",
  "severity": "HIGH",
  "description": "EC2 instance configuration indicates potential public internet reachability across evaluated network layers.",
  "evidence": {
    "instance_id": "i-0123456789abcdef0",
    "public_ip": "54.210.10.20",
    "route_table_id": "rtb-0a1b2c3d4e5f",
    "internet_gateway_id": "igw-0123456789abcdef0",
    "security_group_ids": ["sg-0a1b2c3d4e5f67890"],
    "network_acl_id": "acl-0a1b2c3d4e5f67890",
    "exposed_service_ports": [22],
    "exposed_port_ranges": []
  },
  "remediation": "Restrict security group ingress or adjust subnet route tables.",
  "cis_id": null,
  "timestamp": "2026-11-03T20:40:58.123456+00:00"
}
```

#### Finding Fields
- **`rule_id`**: Identifier of the security check (e.g. `S3-001`, `IAM-004`, `NET-005`).
- **`title`**: Human-readable title of the security check.
- **`service`**: Lowercase AWS service name (`s3`, `iam`, `cloudtrail`, `network`).
- **`resource_id`**: Unique ARN or resource identifier of the affected entity.
- **`severity`**: Strongly typed severity rating (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
- **`description`**: Explanation of the evaluated control and security context.
- **`evidence`**: Concrete configuration data proving why the rule flagged the resource.
- **`remediation`**: Actionable guidance or AWS CLI commands to remediate the risk.
- **`cis_id`**: Associated CIS AWS Foundations Benchmark control ID, if applicable.
- **`timestamp`**: ISO 8601 UTC timestamp of detection.

### Execution Summary & Accounting
Every scan tracks execution statistics in [`ExecutionSummary`](cloudsentinel/models/summary.py):
- **`total_checks`**: Total number of checks evaluated or attempted.
- **`successful_checks`**: Checks that evaluated to completion without API or permission errors.
- **`failed_checks`**: Checks that could not evaluate due to API errors, permission denials, or malformed data.
- **`skipped_checks`**: Checks skipped due to missing prerequisites (e.g., collector initialization failure).
- **`status`**: Overall status: `ScanStatus.COMPLETE` (all checks ran cleanly) or `ScanStatus.PARTIAL` (one or more checks encountered errors).
- **`errors`**: Detailed list of diagnostic messages recording operational failures.

### Standardized CLI Exit Codes

CloudSentinel implements a standardized exit-code convention:

| Exit Code | Constant | Meaning & Operational Context |
| :---: | :--- | :--- |
| **`0`** | `EXIT_SUCCESS` | Clean scan completed with `ScanStatus.COMPLETE` and either zero findings, or `--fail-on-findings` was not set. Also returned for `--help` and `--version`. |
| **`1`** | `EXIT_SECURITY_FINDINGS` | Complete scan detected $\ge 1$ security findings AND `--fail-on-findings` was specified. Ideal for CI/CD test failure. |
| **`2`** | `EXIT_PARTIAL_SCAN` | Scan completed with `ScanStatus.PARTIAL` (degraded coverage due to API permission limits, missing dependencies, or unassessed items). **Takes precedence over Code 1.** |
| **`3`** | `EXIT_AUTH_ERROR` | AWS authentication failure, missing credentials, invalid AWS profile, or STS caller verification failure. |
| **`4`** | `EXIT_INVALID_ARGS` | Invalid CLI arguments, missing required options, or domain validation error. |
| **`5`** | `EXIT_RUNTIME_ERROR` | Fatal runtime error (e.g. unable to write report file to disk due to OS filesystem permissions). |

> **Exit Code Precedence:**
> When both partial scan conditions and security findings are present, `EXIT_PARTIAL_SCAN` (code 2) takes explicit precedence over `EXIT_SECURITY_FINDINGS` (code 1). This ensures that automated pipelines are alerted to degraded or incomplete audit coverage rather than falsely evaluating a partial scan as a definitive assessment.

---

## 17. Automated Testing Architecture

CloudSentinel maintains three offline automated test suites (**765 total passing tests** — zero live AWS calls):

| Suite | Command (Windows PowerShell) | Verified Result |
| :--- | :--- | :--- |
| **Core Engine & CLI** (`tests/`) | `.\.venv\Scripts\python.exe -m pytest tests -q` | **`727 passed`** (`0` failed, `0` skipped) |
| **FastAPI Backend & Demo Mode** (`backend/tests/`) | `.\.venv\Scripts\python.exe -m pytest backend/tests -v` | **`23 passed`** (`1` harmless Starlette `httpx` deprecation warning) |
| **React Frontend** (`frontend/src/__tests__/`) | `npm.cmd --prefix frontend test` | **`15 passed`** across 2 test files |
| **Frontend Production Build** | `npm.cmd --prefix frontend run build` | **`✓ built`** (clean vendor chunk splitting, zero chunk-size warnings) |

### Running Tests & Build (PowerShell)
```powershell
# 1. Original 727 CloudSentinel engine & CLI tests
.\.venv\Scripts\python.exe -m pytest tests -q

# 2. FastAPI backend & Demo Mode tests
.\.venv\Scripts\python.exe -m pytest backend/tests -v

# 3. React frontend tests (Vitest + React Testing Library)
npm.cmd --prefix frontend test

# 4. Production Vite build
npm.cmd --prefix frontend run build
```

### Offline Test Isolation and Network Safeguards
The test suite in [`tests/conftest.py`](tests/conftest.py) implements safeguards to prevent accidental live network calls during test execution:

1. **Mock AWS Credentials (`aws_credentials_env`)**:
   An autouse fixture injects dummy AWS environment variables (`AWS_ACCESS_KEY_ID="testing-access-key-id"`, `AWS_EC2_METADATA_DISABLED="true"`), preventing `boto3` from reading local credentials or querying AWS IMDS.
2. **Socket-Blocking Guard (`block_unmocked_network`)**:
   ```python
   @pytest.fixture(autouse=True)
   def block_unmocked_network(monkeypatch):
       def guarded_connect(self, *args, **kwargs):
           raise RuntimeError(
               "Unexpected network connection attempted during unit test! "
               "All AWS API interactions must be mocked with botocore.stub.Stubber."
           )
       monkeypatch.setattr(socket.socket, "connect", guarded_connect)
   ```
   As an additional safeguard, the test fixture monkeypatches `socket.socket.connect` to raise a `RuntimeError` if an unmocked network connection is attempted.

These safeguards help ensure that unit and integration tests run offline without accessing real AWS endpoints or active AWS credentials.

### How Tests Verify the Application
- **Collector Tests:** Use `botocore.stub.Stubber` to simulate exact AWS API request parameters and return simulated JSON response payloads or API errors (`AccessDenied`, `NoSuchEntity`).
- **Rule Tests:** Security rules accept normalized in-memory dictionaries. Tests pass synthetic topology fixtures (VPCs, Security Groups, IAM policy documents, CloudTrail trails) directly to `rule.evaluate()`, enabling deterministic testing of edge cases and malformed inputs at high speed.
- **CLI Tests:** Verify argument parsing, output formatting, report file creation, and exit code resolution across all success and error paths.

---

## 18. Security Design & Operational Boundaries

### Read-Only Assessment Contract
CloudSentinel's collectors are restricted to read-only API calls (`Get*`, `List*`, `Describe*`). However, client-side code contracts cannot substitute for cloud-side authorization. Users must always execute CloudSentinel using IAM credentials restricted to read-only policies (e.g. `SecurityAudit`).

### Credential Handling Invariants
- **No Hardcoded Secrets:** Zero access keys, secret keys, or passwords are stored in code, fixtures, or tests.
- **No Secrets in Reports or Logs:** Findings record resource identifiers, policy statements, and firewall rules; they never log access keys, session tokens, or private payload data.
- **No On-Disk Secret Storage:** CloudSentinel does not persist temporary credentials to disk.

### Web Layer Security Controls
- **No Browser Credentials or Storage:** The React frontend never stores credentials in `localStorage`/`sessionStorage`, never sends AWS keys to FastAPI (`extra="forbid"` rejects unknown fields on `POST /api/scans` with HTTP `422`), and never calls AWS endpoints directly.
- **Restricted CORS & Safe Errors:** FastAPI restricts CORS to local development origins (`http://localhost:5173`, `http://127.0.0.1:5173`), suppresses raw tracebacks behind a generic `500` handler, and redacts AWS key IDs/secret-like tokens from error messages.
- **Report Path Safety:** `ReportRepository` serves JSON reports strictly from the dedicated `reports/` directory using allowlist ID regex validation and `Path.resolve().is_relative_to(...)` containment to block path traversal and exclude unrelated local files.
- **Concurrency Safety:** An in-memory lock ensures only one live scan can run at a time (HTTP `409 Conflict` for concurrent requests).

### Operational Boundaries & Assumptions
1. **Live AWS Not Yet Validated:** While all collectors, rules, and API orchestration paths are verified offline using `botocore.stub.Stubber`, CloudSentinel has **not** yet been validated against an active live AWS account.
2. **Four-Domain Scope (19 Rules):** Covers S3, IAM, CloudTrail, and VPC/EC2 networking only. Does not audit other AWS services such as RDS, EKS, Lambda, ECS, or Secrets Manager.
3. **Single Account / Regional Scope:** Evaluates a single target account and configured region per execution. Cross-account automated role assumption is not yet implemented.
4. **Policy Statements vs. Effective Permissions (`IAM-004`):** `IAM-004` detects statement-level wildcard administrative grants (`*:*`). It does **not** calculate complete effective permissions across AWS Organizations SCPs, Permissions Boundaries, session policies, explicit `Deny` statements, or resource-based policies.
5. **Control-Plane Network Correlation (`NET-005`):** `NET-005` estimates *potential* public reachability from static AWS configuration up to the ENI. It does **not** perform live port scans, transmit packets, inspect in-guest OS firewalls (`iptables`, Windows Firewall), or verify whether a service daemon is actively listening.
6. **CloudTrail Data Events:** Default management-event trails do **not** automatically log data events (such as individual S3 `GetObject` or Lambda `Invoke` calls); data events must be explicitly configured via event selectors.
7. **No Persistent Database:** Scan job state is stored in memory and resets when the FastAPI server restarts. Saved live JSON reports persist inside `reports/`.
8. **No Certifications or Guarantees:** CloudSentinel is an independent educational/portfolio project — not formally CIS-certified, not a penetration-testing tool, and not a guarantee of complete cloud security.

---

## 19. Documentation & Development Roadmap

### Related Documentation
- Technical Architecture Specification: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md)
- Security Policy & Disclosure: [`SECURITY.md`](SECURITY.md)
- Development Guidelines: [`CONTRIBUTING.md`](CONTRIBUTING.md)

### Development Roadmap
- [x] **Stage 1 — Core Framework:** Session management, domain models, CLI parser, and terminal/JSON reporters.
- [x] **Stage 2 — Storage, Identity & Logging:** S3, IAM, and CloudTrail collectors and 11 security rules.
- [x] **Stage 3 — Network Security & Correlation:** VPC network collector, 2D NACL evaluator, LPM router, `NET-005` multi-layer EC2 exposure correlation, and CLI orchestration.
- [x] **Stage 4 — Full-Stack Web Dashboard & Demo Mode:** FastAPI REST integration layer, offline Demo Mode executing all 19 real rules, React/Vite/Tailwind dashboard (8 routes, interactive `NET-005` visualizer, reports viewer, truthful scan control), automated tests, and vendor chunk-split build.
- [ ] **Future — Live AWS Sandbox Validation:** End-to-end validation against an authorized read-only AWS sandbox account.
- [ ] **Future — Persistent Scan History:** Optional SQLite/PostgreSQL storage proposal for historical scan trending.
- [ ] **Future — Multi-Account Assessment:** Automated cross-account scanning using AWS Organizations and `sts:AssumeRole`.
- [ ] **Future — Expanded Service Coverage & SARIF:** Additional rules (e.g., RDS, KMS key rotation) and SARIF export for GitHub Security tabs.

---

## 20. Author & Project Information

**Author:** Ravindra Swami
**GitHub Profile:** [https://github.com/Ravindra1412](https://github.com/Ravindra1412)
**Repository:** [https://github.com/Ravindra1412/CloudSentinel](https://github.com/Ravindra1412/CloudSentinel)

### Copyright & Ownership Notice
Copyright (c) 2026 Ravindra Swami. All rights reserved.

This project is developed and maintained as an independent cloud security engineering portfolio project. Third-party dependencies utilized by this project (including `boto3`, `botocore`, and `pytest`) remain the intellectual property of their respective copyright holders.
