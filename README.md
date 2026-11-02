# CloudSentinel — AWS Cloud Security Posture Analyzer

A defensive, read-only cloud security posture analyzer engineered in Python and `boto3`. CloudSentinel discovers and assesses AWS configurations across Identity and Access Management (IAM), Amazon S3 storage, AWS CloudTrail audit logging, and VPC network perimeters, identifying critical misconfigurations and generating evidence-based security findings mapped to industry benchmarks.

---

## 1. Introduction

Securing cloud infrastructure requires continuous, rigorous auditing of control-plane configurations and network boundaries. In real-world AWS environments, security posture degradation commonly stems from systemic misconfigurations:
- Publicly accessible object storage containing sensitive assets.
- Unhardened root accounts lacking Multi-Factor Authentication (MFA) or retaining active access keys.
- Inactive or fragmented CloudTrail audit trails that fail to record administrative activity across all active regions.
- Permissive Security Groups and Network ACLs that inadvertently expose compute workloads to the public internet.

Traditional security scanning often relies on siloed, single-layer inspections. For example, flagging a Security Group simply because port 22 is open to `0.0.0.0/0` frequently generates false positives if the associated instance is stopped, resides in an isolated private subnet without an Internet Gateway route, or is shielded by an upstream Network ACL. Such alert fatigue diminishes the actionable value of security assessments.

**CloudSentinel** addresses this challenge through evidence-based, multi-layer security analysis. It does not simply flag isolated attributes; it evaluates the contextual relationships between infrastructure components. Specifically, its VPC network assessment engine correlates instance lifecycle states, public addressing, route table Longest-Prefix-Match (LPM) routing, stateful Security Groups, and stateless bidirectional Network ACLs to definitively prove whether a workload is reachable from the public internet.

> **Read-Only Defensive Guarantee:**  
> CloudSentinel is strictly an analytical assessment engine. It contains zero code for resource creation, modification, or deletion. All operations are non-destructive and perform in-memory evaluation over data collected via read-only AWS APIs.

---

## 2. Project Objectives

- **Automated Resource Discovery:** Query AWS APIs across configured accounts and regions using strictly read-only AWS SDK (`boto3`) calls.
- **Multi-Service Security Auditing:** Assess configurations across Amazon S3, AWS IAM, AWS CloudTrail, and Amazon VPC against established security best practices.
- **Multi-Layer Network Path Correlation:** Eliminate false positives in EC2 exposure detection by mathematically correlating route table LPM, Internet Gateways, Security Groups, and bidirectional Network ACLs.
- **Evidence-Based Findings:** Provide concrete technical proof (e.g., exact port intervals, client CIDRs, policy statements, and route targets) in every finding rather than arbitrary pass/fail indicators.
- **Contextual Severity Assignment:** Assign deterministic severity ratings (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`) based on verifiable risk exposure (e.g., administrative database ports vs. standard web ports).
- **Actionable Remediation Guidance:** Supply precise remediation instructions and AWS CLI commands for every detected vulnerability.
- **Defensive Error & Limitation Propagation:** Explicitly track API access denials, regional throttling, and uncollected evidence using `ScanStatus.PARTIAL`, ensuring an incomplete scan is never misrepresented as a clean bill of health.

---

## 3. Key Features

- **Amazon S3 Security Posture:**
  - Evaluates dual-layer Public Access Block (PAB) settings across account and bucket scopes (CIS 2.1.4).
  - Audits explicit default server-side encryption configurations (SSE-S3 / SSE-KMS).
  - Checks for in-transit TLS/HTTPS enforcement via bucket policy conditions (CIS 2.1.1).
- **AWS IAM Governance:**
  - Detects missing Multi-Factor Authentication (MFA) on the AWS root account (CIS 1.5).
  - Flags active programmatic access keys on the root account (CIS 1.4).
  - Identifies direct policy attachments on IAM users, enforcing group-based access inheritance (CIS 1.15).
  - Flags overly permissive administrative wildcard grants (`*:*`) in identity policies (CIS 1.16).
- **AWS CloudTrail Audit Logging:**
  - Evaluates multi-Region trail coverage recording management events across 100% of enabled regions using a formal 3-state qualification model (`QUALIFIED`, `DISQUALIFIED`, `INDETERMINATE`) (CIS 3.1).
  - Audits log file integrity validation to detect log tampering (CIS 3.2).
  - Verifies integration with Amazon CloudWatch Logs for real-time alerting (CIS 3.4).
  - Verifies encryption at rest using Customer-Managed KMS Keys (CMKs) (CIS 3.7).
- **Amazon VPC & Network Perimeter Security:**
  - Detects public ingress to remote management ports: SSH (TCP 22) and RDP (TCP 3389).
  - Detects unrestricted all-traffic and full-port ingress rules (`0-65535` / protocol `-1`).
  - Audits exposure of 16+ sensitive database, directory, and cache service ports (e.g., MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017, SMB 445).
  - Detects unrestricted outbound egress rules (`NET-007`).
  - Audits subnet Network ACL perimeters for unrestricted management ingress in ascending rule order (`NET-008`).
  - Checks EC2 Instance Metadata Service Version 2 (IMDSv2) token enforcement to mitigate SSRF credential theft (`NET-006`).
  - **NET-005 End-to-End Correlated EC2 Exposure:** Multi-layer mathematical path correlation combining public IPs, route table LPM, IGW attachments, stateful SGs, and stateless 2D NACL return paths.
- **Reporting & Telemetry:**
  - Formatted terminal console output with color-coded severity breakdowns and operational health warnings.
  - Standardized JSON reporting conforming to CI/CD and SIEM ingestion specifications.
- **Zero Live Network Calls in Testing:**
  - 100% offline unit and integration test suite (recorded audit baseline of 571 passed tests across 17 test modules: 571 passed, 0 failed, 0 errors, 0 skipped) enforced by an active socket-blocking test guard.

> **Command-Line Interface & Library:** CloudSentinel provides both a standalone Command-Line Interface (`cloudsentinel scan` or `python -m cloudsentinel scan`) and an importable Python security analysis library.

---

## 4. Architecture

CloudSentinel follows a modular, pipeline-oriented architecture designed to decouple credential acquisition, resource data collection, mathematical security evaluation, and report serialization.

```mermaid
flowchart TD
    subgraph Auth["1. Authentication & Session"]
        SM["SessionManager (session.py)"]
        STS["AWS STS Caller Identity Verification"]
        SM --> STS
    end

    subgraph Collection["2. Read-Only Resource Collectors"]
        S3C["S3Collector (collectors/s3.py)"]
        IAMC["IAMCollector (collectors/iam.py)"]
        CTC["CloudTrailCollector (collectors/cloudtrail.py)"]
        NETC["NetworkCollector (collectors/network.py)"]
        SM --> S3C
        SM --> IAMC
        SM --> CTC
        SM --> NETC
    end

    subgraph Engine["3. Analysis & Correlation Engine"]
        LPM["Route Table LPM Resolver"]
        NACL2D["2D Stateless NACL Evaluator"]
        CORR["Interval Traffic Correlator (evaluator.py)"]
        NETC --> LPM
        NETC --> NACL2D
        LPM --> CORR
        NACL2D --> CORR
    end

    subgraph Rules["4. Security Rules (19 Checks)"]
        RS3["S3 Rules (S3-001..003)"]
        RIAM["IAM Rules (IAM-001..004)"]
        RCT["CloudTrail Rules (CT-001..004)"]
        RNET["Network Rules (NET-001..008)"]
        S3C --> RS3
        IAMC --> RIAM
        CTC --> RCT
        CORR --> RNET
        NETC --> RNET
    end

    subgraph Models["5. Findings & Execution Tracking"]
        FINDINGS["Finding Dataclass (models/finding.py)"]
        SUMMARY["ExecutionSummary (models/summary.py)"]
        RS3 & RIAM & RCT & RNET --> FINDINGS
        RS3 & RIAM & RCT & RNET --> SUMMARY
    end

    subgraph Reporting["6. Reporters"]
        TERM["TerminalReporter (reporters/terminal.py)"]
        JSONR["JsonReporter (reporters/json_reporter.py)"]
        FINDINGS --> TERM & JSONR
        SUMMARY --> TERM & JSONR
    end
```

### Architectural Pipeline Components

1. **Authentication (`cloudsentinel.session`):**  
   The `SessionManager` utilizes the standard AWS credential provider chain (environment variables, AWS CLI profiles, or IAM assumed roles). It verifies caller identity via AWS STS (`GetCallerIdentity`) and generates service clients on demand while guaranteeing that credentials are never logged or stored.
2. **Resource Collectors (`cloudsentinel.collectors`):**  
   Independent collectors inherit from `BaseCollector`. Each collector targets a specific AWS domain, executes strictly read-only API calls (`get_*`, `list_*`, `describe_*`), manages API pagination, normalizes AWS responses into standard dictionaries, and catches API exceptions to avoid crashing the pipeline.
3. **Network Evaluator (`cloudsentinel.rules.network.evaluator`):**  
   An in-memory mathematical evaluation engine that implements route table Longest-Prefix-Match resolution, 2D stateless NACL segment intersection across CIDRs and port intervals, and cross-direction traffic correlation.
4. **Security Rules (`cloudsentinel.rules`):**  
   Domain-specific rule classes inheriting from `BaseRule`. Each rule evaluates collected data in memory, assigns justified severity ratings, and returns structured `Finding` objects.
5. **Findings & Summary Models (`cloudsentinel.models`):**  
   Strongly typed dataclasses providing standardized schema definitions. `Finding` encapsulates rule ID, affected resource ARN, severity, evidence dictionary, remediation steps, and CIS benchmark IDs. `ExecutionSummary` tracks check execution status, failed categories, and whether the scan was marked `ScanStatus.PARTIAL`.
6. **Reporters (`cloudsentinel.reporters`):**  
   Decoupled formatters that serialize findings and scan summaries into human-readable console terminal outputs or machine-readable JSON files.

---

## 5. Implemented Security Checks

CloudSentinel implements **19 verified security checks** across 4 AWS domains.

### A. Amazon S3 Storage Security

| Rule ID | Check Name | Detection Purpose | Important Technical Limitation |
| :---: | :--- | :--- | :--- |
| **S3-001** | `S3PublicAccessBlockRule` | Evaluates dual-layer Public Access Block (PAB) protection across account and bucket scopes (CIS 2.1.4). | Evaluates preventive configuration controls. Does not simulate active public HTTP reachability if bucket policies/ACLs are clean. Marks scan `PARTIAL` if account PAB is `AccessDenied`. |
| **S3-002** | `S3DefaultEncryptionRule` | Checks whether an explicit default server-side encryption configuration (SSE-S3 or SSE-KMS) is configured. | AWS automatically applies SSE-S3 to new uploads since Jan 5, 2023. This rule checks explicit configuration for defense-in-depth and legacy pre-2023 objects; assigns `Severity.LOW`. |
| **S3-003** | `S3SecureTransportRule` | Checks whether the bucket policy explicitly denies unencrypted HTTP requests (`aws:SecureTransport == false`) (CIS 2.1.1). | Inspects bucket policies only. Does not detect Organization Service Control Policies (SCPs) or VPC endpoint policies that may enforce TLS globally. |

### B. AWS Identity and Access Management (IAM)

| Rule ID | Check Name | Detection Purpose | Important Technical Limitation |
| :---: | :--- | :--- | :--- |
| **IAM-001** | `IAMRootMFARule` | Checks whether Multi-Factor Authentication (MFA) is enabled on the AWS root account (CIS 1.5). | Relies on `iam:GetAccountSummary`. Does not inspect the physical strength or type of MFA device (virtual TOTP vs. hardware FIDO2 key). |
| **IAM-002** | `IAMRootAccessKeyRule` | Checks whether active programmatic access keys exist for the AWS root account (CIS 1.4). | Reports the count of active root access keys from account summary. Does not identify individual key IDs or creation dates. |
| **IAM-003** | `IAMUserGroupPermissionsRule` | Checks whether IAM users receive permissions directly via inline/attached policies rather than group inheritance (CIS 1.15). | Detects direct user policy attachments. Does not evaluate whether group policies themselves adhere to least privilege. |
| **IAM-004** | `IAMAdminAccessRule` | Detects broad administrative wildcard policy statements (`Action: '*', Resource: '*', Effect: 'Allow'`) attached to identities (CIS 1.16). | Evaluates policy statement grants. Does **not** compute effective permissions (does not simulate SCPs, Permissions Boundaries, session policies, or explicit Deny statements). |

### C. AWS CloudTrail Audit Logging

| Rule ID | Check Name | Detection Purpose | Important Technical Limitation |
| :---: | :--- | :--- | :--- |
| **CT-001** | `CloudTrailMultiRegionRule` | Evaluates whether CloudTrail has a multi-Region trail actively recording Read & Write management events across 100% of enabled regions (CIS 3.1). | Uses a formal 3-state qualification model (`QUALIFIED`, `DISQUALIFIED`, `INDETERMINATE`). When discovery is partial or permissions are denied, fails closed to `INDETERMINATE` without falsely assuming compliance. |
| **CT-002** | `CloudTrailLogValidationRule` | Checks whether log file integrity validation is enabled across discovered trails to prevent unauthorized log tampering (CIS 3.2). | Inspects discovered trails. If regional discovery was partial, records an unassessed limitation and marks scan `PARTIAL`. Does not audit S3 digest file delivery. |
| **CT-003** | `CloudTrailCloudWatchRule` | Verifies that CloudTrail trails are integrated with an Amazon CloudWatch Logs log group and delivery role for real-time monitoring (CIS 3.4). | Verifies configuration linkage. Does not verify whether the CloudWatch log stream is actively receiving events, log retention periods, or metric filter rules. |
| **CT-004** | `CloudTrailKMSEncryptionRule` | Checks whether CloudTrail log files are encrypted at rest using a Customer-Managed KMS Key (CMK) (CIS 3.7). | If `kms:DescribeKey` returns `AccessDenied`, the key is treated as an unassessed limitation and recorded in the scan summary; it is never falsely reported as unencrypted. |

### D. Amazon VPC & Network Security

| Rule ID | Check Name | Detection Purpose | Important Technical Limitation |
| :---: | :--- | :--- | :--- |
| **NET-001** | `NetworkSSHExposureRule` | Checks whether Security Groups allow unrestricted public ingress (`0.0.0.0/0` or `::/0`) to SSH port TCP 22. | Evaluates Security Group configuration at rest. Does not verify whether associated EC2 instances are running or routable. |
| **NET-002** | `NetworkRDPExposureRule` | Checks whether Security Groups allow unrestricted public ingress (`0.0.0.0/0` or `::/0`) to RDP port TCP 3389. | Evaluates Security Group configuration at rest. |
| **NET-003** | `NetworkAllTrafficRule` | Detects Security Groups allowing unrestricted public ingress across all protocols (`protocol == -1`) or complete port ranges (`0-65535`). | Detects complete perimeter bypass rules. Does not flag wide but bounded sub-ranges (e.g. 1000–5000), which are evaluated by NET-004/NET-005. |
| **NET-004** | `NetworkSensitivePortsRule` | Checks whether Security Groups allow public ingress to known database, directory, and cache ports (e.g., MySQL 3306, Postgres 5432, Redis 6379, MongoDB 27017, SMB 445). | Matches against `SENSITIVE_PORT_REGISTRY`. Excludes port 22 (NET-001) and port 3389 (NET-002) to prevent duplicate findings. Does not check if services are listening. |
| **NET-005** | `NetworkEC2ExposureRule` | Evaluates running EC2 instances directly exposed to the public internet across all network layers simultaneously. | Evaluates VPC perimeter up to the ENI boundary. Does not inspect in-guest OS firewalls (`iptables`, Windows Firewall) or process listening state. Granular flow evidence capped at 50 records. Protocol `-1` expands to TCP and UDP. |
| **NET-006** | `NetworkIMDSv2Rule` | Checks whether EC2 instances enforce IMDSv2 (`HttpTokens == 'required'`) to protect against SSRF-based metadata credential theft (CIS 5.5). | Control-plane metadata configuration check. Does not determine whether hosted applications actually make IMDS API calls. |
| **NET-007** | `NetworkUnrestrictedEgressRule` | Identifies Security Groups configured with unrestricted outbound internet egress (`0.0.0.0/0` or `::/0`) across all ports/protocols (`Severity.INFO`). | Informational check. AWS Security Groups are stateful; return traffic from authorized inbound sessions is unaffected by outbound egress rules. |
| **NET-008** | `NetworkBroadNaclRule` | Checks whether subnet Network ACLs allow unrestricted inbound access (`0.0.0.0/0`) to remote management ports 22/3389 in rule order (CIS 5.1). | Subnet perimeter check. Evaluates NACL ingress rules in ascending numerical order, respecting first-match deny rules. Does not evaluate bidirectional cross-direction flow correlation (handled by NET-005). |

---

## 6. Special Network Assessment: NET-005 Correlated Exposure

The `NET-005` rule (`NetworkEC2ExposureRule`) represents a significant engineering component of CloudSentinel. Rather than auditing network configuration in isolation, `NET-005` performs multi-layer cross-direction correlation to determine whether an EC2 instance can actually send and receive traffic to and from the public internet.

```
       [ Public Client: 0.0.0.0/0 or ::/0 ]
                       │
                       ▼
        [ Internet Gateway: Attached & Available ]
                       │
                       ▼
        [ Route Table LPM: 0.0.0.0/0 -> igw-xxxx ]
                       │
                       ▼
      [ Subnet Inbound NACL: 2D Port/CIDR Match ]
                       │
                       ▼
     [ Stateful Security Group Ingress: Permitted ]
                       │
                       ▼
         [ Elastic Network Interface (ENI) ]
             (Public IPv4 / EIP / Global IPv6)
                       │
                       ▼
    [ Subnet Outbound NACL: Return Path Ephemeral ]
             (Ephemeral Ports: 1024-65535)
                       │
                       ▼
            [ Public Internet Return ]
```

### The 7-Step Correlated Exposure Pipeline

To generate a confirmed public exposure finding, an EC2 instance must satisfy all of the following conditions simultaneously:

1. **Instance Lifecycle Filter:** The instance must be in the `running` state. Stopped, stopping, or terminated instances cannot process network packets.
2. **Public Addressing Validation:** The attached Elastic Network Interface (ENI) must possess a valid, globally routable address:
   - Public IPv4 address or Elastic IP (validated via `is_publicly_routable_ipv4` to exclude private RFC 1918, loopback, link-local, multicast, documentation RFC 5737, and reserved blocks).
   - Globally routable IPv6 address (validated to reside strictly within `2000::/3`, excluding ULA `fc00::/7`, link-local `fe80::/10`, documentation RFC 3849, and special-purpose prefixes).
3. **Subnet Route Table Longest-Prefix-Match (LPM):** The subnet's associated route table must contain an active default route (`0.0.0.0/0` or `::/0`) or destination route whose winning LPM target resolves to an attached Internet Gateway. If more specific local routes, blackhole routes, or NAT Gateways win the LPM resolution, the candidate public traffic is excluded.
4. **Internet Gateway Attachment State:** The target Internet Gateway must exist and be in the `available` state attached to the instance's VPC.
5. **Stateful Security Group Ingress:** At least one Security Group attached to the ENI must contain an inbound rule permitting ingress on the service port from public client CIDRs (`0.0.0.0/0`, `::/0`, or specific globally routable public subnets).
6. **Stateless 2D Network ACL Ingress:** The subnet's inbound Network ACL must permit traffic on the candidate port interval from the client network. Evaluated in strict ascending numerical rule order (1 to 32766) with first-match semantics.
7. **Stateless Network ACL Egress Return Path:** Because AWS Network ACLs are stateless, return response traffic must be permitted outbound. The subnet's outbound Network ACL must permit return traffic back to the client IP on the client ephemeral port range (`1024–65535`).

### Continuous Port Intervals vs. Discrete Port Sampling

Early implementations of network exposure analyzers commonly rely on discrete port sampling: extracting a list of known service ports (e.g. `[22, 80, 443]`) and evaluating whether any of those specific individual ports are allowed. 

This approach introduces dangerous **false negatives**:
- *Scenario:* A Security Group permits custom application port range TCP `5000–6000`.
- The subnet Network ACL permits only TCP port `5500`.
- Outbound Network ACLs permit ephemeral return traffic.
- Under discrete port sampling, port `5500` is never tested because it is not in the predefined sample set, resulting in a false-negative assessment.

**CloudSentinel's Interval-Aware Solution:**  
CloudSentinel extracts the full continuous candidate interval `(cand_s, cand_e)` from the Security Group rule (e.g. `5000` to `6000`). It passes this interval into the 2D NACL evaluator (`evaluate_nacl_2d`), which mathematically intersects the Security Group interval with the Network ACL rule ranges. The evaluator returns the exact reachable sub-interval `[5500, 5500]`, successfully identifying port 5500 as reachable.

### Evidence Structure & Severity Resolution

Findings generated by `NET-005` provide comprehensive, deterministic evidence:
- **`exposed_port_ranges`:** Consolidated multi-port intervals (`[[start, end], ...]`) where `start < end`, merged across contiguous and overlapping segments.
- **`exposed_service_ports`:** Sorted list of distinct individual exposed ports, including single-port flows (`start == end`), range endpoints, and known sensitive or web ports found inside reachable ranges.
- **`reachable_flows`:** Granular flow dictionaries preserving `address_family`, `protocol`, `service_port`, `service_port_end`, `client_network`, and `ephemeral_port_range` (capped at 50 records for report performance).
- **Severity Resolution:**
  - `Severity.HIGH`: If any exposed port matches `ADMIN_SENSITIVE_PORTS` (e.g., SSH 22, RDP 3389, MS SQL 1433, MySQL 3306, Postgres 5432, Redis 6379, MongoDB 27017).
  - `Severity.MEDIUM`: If only standard web ports (`80, 443, 8080, 8443`) or custom non-administrative ports are reachable.

---

## 7. Technology Stack

- **Core Language:** Python 3.10+ (tested on Python 3.12.4).
- **AWS SDK:** `boto3` (>=1.34.0), `botocore` (>=1.34.0).
- **Core Standard Libraries:**
  - `ipaddress`: CIDR parsing, network intersection, and RFC exclusion filtering.
  - `dataclasses`: Strongly typed domain models (`Finding`, `ExecutionSummary`).
  - `enum`: Standardized severity and status enumerations.
  - `json`: Report serialization and policy document normalization.
- **Test Infrastructure:**
  - `pytest` (>=8.0.0).
  - `botocore.stub.Stubber`: Deterministic, offline AWS API mocking.
  - Custom socket blocker (`tests/test_network_guard.py`): Enforces zero external network calls during testing.
- **Packaging:** PEP 517 / PEP 621 build definition (`pyproject.toml`, `setuptools`).

---

## 8. Project Structure

```text
CloudSentil_Project/
├── .gitignore                          # Git ignore definitions
├── pyproject.toml                      # Build metadata & pytest configuration
├── requirements.txt                    # Project dependencies
├── cloudsentinel/                      # Core package
│   ├── __init__.py                     # Package metadata (__version__ = "0.1.0")
│   ├── __main__.py                     # Module execution entry point (python -m cloudsentinel)
│   ├── cli.py                          # CLI parser, orchestration & exit codes
│   ├── session.py                      # AWS SessionManager & STS credential verification
│   ├── collectors/                     # Read-only resource collectors
│   │   ├── __init__.py
│   │   ├── base.py                     # BaseCollector interface & exceptions
│   │   ├── s3.py                       # S3 bucket & PAB collector
│   │   ├── iam.py                      # IAM user, group, role, policy collector
│   │   ├── cloudtrail.py               # CloudTrail multi-region collector
│   │   └── network.py                  # VPC & EC2 network collector
│   ├── models/                         # Domain models
│   │   ├── __init__.py
│   │   ├── finding.py                  # Finding model & Severity enum
│   │   └── summary.py                  # ExecutionSummary & ScanStatus enum
│   ├── reporters/                      # Output formatters
│   │   ├── __init__.py
│   │   ├── terminal.py                 # Terminal ASCII reporter
│   │   └── json_reporter.py            # Structured JSON reporter
│   └── rules/                          # Security rules & evaluators
│       ├── __init__.py
│       ├── base.py                     # BaseRule abstract class
│       ├── s3/                         # S3-001..S3-003 rules
│       ├── iam/                        # IAM-001..IAM-004 rules
│       ├── cloudtrail/                 # CT-001..CT-004 rules
│       └── network/                    # NET-001..NET-008 rules & evaluator.py
└── tests/                              # Automated test suite (571 tests across 17 modules)
    ├── __init__.py
    ├── conftest.py                     # Pytest fixtures & mock helpers
    ├── test_network_guard.py           # Socket blocker fixture (1 test)
    ├── test_base_interfaces.py         # Base interfaces tests (10 tests)
    ├── test_session.py                 # SessionManager tests (11 tests)
    ├── test_finding_model.py           # Finding model tests (10 tests)
    ├── test_reporters.py               # Reporter tests (10 tests)
    ├── test_cli.py                     # CLI parser & orchestration tests (53 tests)
    ├── test_s3_collector.py            # S3Collector tests (8 tests)
    ├── test_s3_rules.py                # S3 rules tests (18 tests)
    ├── test_iam_collector.py           # IAMCollector tests (19 tests)
    ├── test_iam_rules.py               # IAM rules tests (24 tests)
    ├── test_cloudtrail_collector.py    # CloudTrailCollector tests (40 tests)
    ├── test_cloudtrail_rules.py        # CloudTrail rules tests (52 tests)
    ├── test_network_collector.py       # NetworkCollector tests (52 tests)
    ├── test_network_evaluator.py       # 2D NACL & LPM evaluator tests (40 tests)
    ├── test_network_evaluator_intervals.py # Interval correlation tests (13 tests)
    ├── test_network_rules.py           # Network rules tests (193 tests)
    └── test_net_005_integration.py     # NET-005 integration suite (17 tests)
```

---

## 9. Installation and Development Setup

### Prerequisites
- Python 3.10 or higher.
- AWS CLI configured with valid read-only credentials (e.g., using the AWS-managed `SecurityAudit` policy).

### 1. Clone the Repository
Clone the repository using HTTPS (requires GitHub authentication for authorized access to this private repository):
```bash
git clone https://github.com/Ravindra1412/CloudSentinel.git
cd CloudSentinel
```

### 2. Create and Activate a Virtual Environment
```bash
# macOS/Linux:
python3 -m venv .venv
source .venv/bin/activate

# Windows (PowerShell):
python -m venv .venv
.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies and Package
Install runtime and testing dependencies:
```bash
pip install -r requirements.txt
```

Optionally, install CloudSentinel in editable development mode to register the `cloudsentinel` console executable:
```bash
pip install -e .
```

---

## 10. Usage & Execution Modes

CloudSentinel can be executed through its standalone Command-Line Interface (CLI) or integrated programmatically as an importable Python library.

### 10.1 Command-Line Interface (CLI)

CloudSentinel provides a unified `scan` command accessible via the console executable or Python module:

```bash
# Invocation via installed console script:
cloudsentinel scan [options]

# Invocation via Python module:
python -m cloudsentinel scan [options]
```

#### CLI Command-Line Options
| Option | Short | Description | Default |
| :--- | :---: | :--- | :--- |
| `--help` | `-h` | Display command help and exit. | — |
| `--version` | `-v` | Display program version (`0.1.0`) and exit. | — |
| `--profile PROFILE` | `-p` | AWS named profile to use for credentials. | Default AWS profile |
| `--region REGION` | `-r` | Target AWS region (e.g. `us-east-1`). Overrides profile default. | Profile / session default |
| `--domain DOMAIN` | `-d` | Domain(s) to scan: `s3`, `iam`, `cloudtrail`, `network`, or `all`. Repeatable. | `all` |
| `--output MODE` | `-o` | Output display mode: `terminal`, `json`, or `both`. | `terminal` |
| `--report-file PATH` | — | File path to save structured JSON report (required when `-o both`). | None |
| `--fail-on-findings` | — | Exit with return code `1` if any security findings are detected. | Disabled (`False`) |
| `--no-color` | — | Disable ANSI color sequences in terminal output. | Disabled (`False`) |

#### CLI Invocation Examples
```bash
# 1. Complete scan across all domains with terminal report:
cloudsentinel scan

# 2. Targeted scan of S3 and IAM using a specific AWS profile:
cloudsentinel scan --profile audit-profile --domain s3 --domain iam

# 3. Regional network assessment with JSON report written to disk:
cloudsentinel scan --domain network --region us-east-1 --output both --report-file report.json

# 4. Pure JSON stdout emission for piping into jq or downstream tooling:
cloudsentinel scan --domain cloudtrail --output json | jq .

# 5. CI/CD pipeline enforcement (exits code 1 if findings are detected):
cloudsentinel scan --fail-on-findings
```

#### CLI Standardized Exit Codes
| Exit Code | Constant | Meaning |
| :---: | :--- | :--- |
| **`0`** | `EXIT_SUCCESS` | Clean scan completed without findings trigger, or `--help`/`--version`. |
| **`1`** | `EXIT_SECURITY_FINDINGS` | Complete scan detected at least one finding and `--fail-on-findings` was set. |
| **`2`** | `EXIT_PARTIAL_SCAN` | Scan completed with partial coverage (`ScanStatus.PARTIAL`). Precedes findings. |
| **`3`** | `EXIT_AUTH_ERROR` | AWS authentication or STS identity verification failure. |
| **`4`** | `EXIT_INVALID_ARGS` | Invalid CLI arguments, unknown flags, or domain validation error. |
| **`5`** | `EXIT_RUNTIME_ERROR` | Fatal runtime error or report file I/O failure. |

### 10.2 Programmatic Library Usage

CloudSentinel components can also be imported directly into Python applications:

```python
from cloudsentinel.session import SessionManager
from cloudsentinel.models.summary import ExecutionSummary
from cloudsentinel.collectors.s3 import S3Collector
from cloudsentinel.rules.s3 import S3PublicAccessBlockRule
from cloudsentinel.reporters.terminal import TerminalReporter

# 1. Initialize session using AWS profile or environment credentials
session_mgr = SessionManager(profile_name="default", region_name="us-east-1")

# 2. Collect AWS resource configuration (read-only)
s3_collector = S3Collector(session_manager=session_mgr)
collected_s3_data = s3_collector.collect()

# 3. Initialize execution tracker and evaluate security rules
summary = ExecutionSummary()
pab_rule = S3PublicAccessBlockRule()
findings = pab_rule.evaluate(collected_s3_data, execution_summary=summary)

# 4. Generate report
reporter = TerminalReporter(use_color=True)
console_report = reporter.generate_report(
    findings=findings,
    account_id="123456789012",
    region="us-east-1",
    execution_summary=summary,
)
print(console_report)
```

---

## 11. Testing & Verification

The CloudSentinel test suite consists of **571 automated tests** across 17 test modules (recorded audit baseline: 571 passed, 0 failed, 0 errors, 0 skipped) delivering comprehensive coverage across all collectors, evaluation algorithms, rules, reporters, and CLI scan orchestration.

### Running Tests
Execute the test suite from the project root using the active virtual environment:

```bash
python -m pytest tests/
```

### 100% Offline Test Safety
All tests execute without establishing live connections to AWS:
1. **AWS API Stubbing:** Tests use `botocore.stub.Stubber` to simulate API success payloads and error scenarios (such as `AccessDenied`, `NoSuchEntity`, and `ThrottlingException`).
2. **Socket Guard (`tests/test_network_guard.py`):** An active pytest fixture monkeypatches `socket.socket.connect`. If any test attempts an external network connection, the call is intercepted and aborted with an exception, preventing unintended network traffic or test flakiness.

---

## 12. Security Model

- **Authorized Accounts Only:** CloudSentinel should only be executed against AWS accounts where you have explicit authorization to perform security audits.
- **Read-Only API Contract:** CloudSentinel resource collectors invoke strictly read-only AWS APIs (`get_*`, `list_*`, `describe_*`). No mutating operations exist anywhere in the codebase.
- **IAM Least Privilege:** Scans should be executed using an IAM identity assigned the AWS-managed **`SecurityAudit`** (`arn:aws:iam::aws:policy/SecurityAudit`) or **`ReadOnlyAccess`** policy.
- **Credential Safety:** Credentials are never hardcoded, written to disk, or included in scan findings or log messages. CloudSentinel relies entirely on `boto3` credential resolution.
- **No Automated Remediation:** CloudSentinel identifies misconfigurations and produces actionable remediation guidance; it never automatically modifies cloud infrastructure.
- **Permissions Enforcement:** AWS authorization is strictly enforced by AWS IAM at the API layer, not by client-side documentation.

---

## 13. Known Limitations

- **Single-Account Local Execution:** CloudSentinel evaluates a single target account and configured region per execution. Multi-account automated role assumption is planned for future milestones.
- **Targeted Scope:** CloudSentinel evaluates S3, IAM, CloudTrail, and VPC networking. It does not currently audit other AWS services (e.g., RDS, EKS, Lambda, Secrets Manager).
- **Policy Statement vs. Effective Permissions:** `IAM-004` evaluates policy statement grants (`*:*`). It does not calculate effective permissions or simulate the interactions of SCPs, Permissions Boundaries, or session policies.
- **Control-Plane Network Boundary:** `NET-005` evaluates reachability up to the Elastic Network Interface (ENI). It does not inspect in-guest OS firewalls (such as `iptables` or Windows Defender Firewall) or verify whether an OS process is actively listening on the target port.
- **Flow Evidence Capping:** Granular reachable flow records in `evidence["reachable_flows"]` are capped at 50 records per finding to maintain concise report sizes.
- **Transport Scope for Protocol `-1`:** Security Group protocol `"-1"` is expanded into transport protocols TCP (`6`) and UDP (`17`). Non-transport protocols (e.g., ICMP, ESP, GRE) lack bidirectional port flows and are excluded from transport flow correlation.
- **Independent Framework:** Individual checks map to CIS AWS Foundations Benchmark controls, but CloudSentinel is an independent engineering project and is not certified by CIS.

---

## 14. Development Roadmap

- [x] **Stage 1:** Core architecture, domain models, and session management.
- [x] **Stage 2:** Amazon S3, AWS IAM, and AWS CloudTrail collectors and rules.
- [x] **Stage 3:** Amazon VPC network collectors, 2D NACL evaluator, LPM route resolver, interval-aware `NET-005` cross-direction correlation, and standalone CLI scan orchestrator (`cloudsentinel scan`).
- [ ] **Stage 4 (Planned):** Multi-account AWS Organizations scanning support via automated IAM role assumption (`sts:AssumeRole`).
- [ ] **Stage 5 (Planned):** Additional CIS benchmark controls covering Amazon RDS and AWS KMS key rotation.

---

## 15. Copyright & Ownership

**Copyright (c) 2026 Ravindra Swami. All rights reserved.**

This project is the original work and intellectual property of Ravindra Swami. It is developed and maintained as a proprietary cloud security engineering portfolio project. No general license to copy, distribute, modify, or commercially utilize this software is granted. 

Third-party dependencies utilized by this project (including `boto3`, `botocore`, and `pytest`) remain the intellectual property of their respective copyright holders and are governed by their respective licenses.
