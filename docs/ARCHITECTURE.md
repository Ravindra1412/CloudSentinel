# Technical Architecture Specification — CloudSentinel

**Project:** CloudSentinel — AWS Cloud Security Posture Analyzer  
**Developer & Copyright Owner:** Ravindra Swami  
**Document Status:** Current Implemented Architecture (CLI Engine + FastAPI Backend + React Dashboard)  
**Test Baseline:** 765 verified offline tests — 727 core engine (`tests/`), 23 FastAPI/Demo Mode (`backend/tests/`), 15 React UI (`frontend/src/__tests__/`)  
**Live AWS Validation Status:** Not yet validated against an active live AWS account

---

## 1. Project Overview

CloudSentinel is an analytical, defensive AWS Cloud Security Posture Analyzer implemented in Python using the official AWS SDK (`boto3`). It assesses control-plane configurations and network security boundaries across four core AWS infrastructure domains:

1. **Amazon Simple Storage Service (S3):** Storage access controls, Public Access Block (PAB) posture, default encryption configurations, and in-transit TLS transport policies.
2. **AWS Identity and Access Management (IAM):** Root account security controls (MFA enforcement and active access keys), identity policy structures, group-based privilege inheritance, and full administrative wildcard grants (`*:*`).
3. **AWS CloudTrail:** Audit logging governance across enabled AWS regions, log file integrity validation, integration with Amazon CloudWatch Logs, and Customer-Managed KMS Key (CMK) encryption at rest.
4. **Amazon Virtual Private Cloud (VPC) & EC2 Networking:** Security Group ingress and egress rules, subnet perimeter Network ACLs, EC2 Instance Metadata Service Version 2 (IMDSv2) token enforcement, and end-to-end multi-layer correlated EC2 instance public exposure analysis (`NET-005`).

### Defensive Posture & Scope Boundaries
CloudSentinel is strictly a passive, read-only security assessment framework. It contains zero code for resource creation, configuration mutation, state modification, or resource deletion. It does not perform active network penetration testing, port probing, packet injection, or automated vulnerability remediation. Its design goal is to deliver mathematically sound, evidence-based security findings while eliminating false positives through multi-layer correlation.

> **Execution Interfaces:**  
> CloudSentinel provides:
> 1. A standalone Command-Line Interface (`cloudsentinel scan` or `python -m cloudsentinel scan`) and importable Python library.
> 2. A FastAPI REST integration layer (`backend/`) reusing the exact same engine components without duplicating security logic.
> 3. A React + Vite + Tailwind CSS dashboard (`frontend/`) with an offline Demo Mode and explicit Live AWS Mode.
>
> **Important Validation Note:** All automated tests and Demo Mode runs execute strictly offline. Live AWS scanning has **not** yet been validated against an active AWS account.

---

## 2. High-Level Architecture

The following diagram illustrates the component architecture and data flow implemented across CloudSentinel:

```mermaid
flowchart TD
    subgraph Auth["1. Authentication & Session Management"]
        SM["SessionManager (session.py)"]
        STS["AWS STS Caller Identity Validation"]
        SM --> STS
    end

    subgraph Collectors["2. Read-Only Resource Collectors"]
        S3C["S3Collector (collectors/s3.py)"]
        IAMC["IAMCollector (collectors/iam.py)"]
        CTC["CloudTrailCollector (collectors/cloudtrail.py)"]
        NETC["NetworkCollector (collectors/network.py)"]
        SM --> S3C
        SM --> IAMC
        SM --> CTC
        SM --> NETC
    end

    subgraph EvaluatorEngine["3. Network Evaluation & Correlation Engine"]
        LPM["Route Table LPM Resolver"]
        NACL2D["2D Stateless NACL Evaluator"]
        CORR["Interval Cross-Direction Correlator"]
        NETC --> LPM
        NETC --> NACL2D
        LPM --> CORR
        NACL2D --> CORR
    end

    subgraph SecurityRules["4. Security Rule Evaluation (19 Rules)"]
        RS3["S3 Rules: S3-001 to S3-003"]
        RIAM["IAM Rules: IAM-001 to IAM-004"]
        RCT["CloudTrail Rules: CT-001 to CT-004"]
        RNET["Network Rules: NET-001 to NET-008"]
        S3C --> RS3
        IAMC --> RIAM
        CTC --> RCT
        CORR --> RNET
        NETC --> RNET
    end

    subgraph DomainModels["5. Standardized Models & Execution Tracking"]
        FINDINGS["Finding Dataclass (models/finding.py)"]
        SUMMARY["ExecutionSummary (models/summary.py)"]
        RS3 & RIAM & RCT & RNET --> FINDINGS
        RS3 & RIAM & RCT & RNET --> SUMMARY
    end

    subgraph Reporters["6. Output Presentation & Export"]
        TERM["TerminalReporter (reporters/terminal.py)"]
        JSONR["JsonReporter (reporters/json_reporter.py)"]
        FINDINGS --> TERM
        FINDINGS --> JSONR
        SUMMARY --> TERM
        SUMMARY --> JSONR
    end
```

---

### Full-Stack Extension Architecture (FastAPI + React + Demo Mode)

The web dashboard extends the existing Python engine without modifying or duplicating rule logic:

```mermaid
flowchart LR
    subgraph UI["React Dashboard (frontend/, port 5173)"]
        PAGES["8 Routes: Overview, Findings, S3, IAM, CloudTrail, Network (NET-005), Reports, Scan Control"]
        FETCH["Native Fetch API Client + ModeContext"]
        PAGES --> FETCH
    end

    subgraph API["FastAPI Integration Layer (backend/, port 8000)"]
        ROUTES["REST Endpoints + Strict CORS + Pydantic Validation"]
        STORE["In-Memory ScanStore (single active live scan lock)"]
        REPOS["ReportRepository (reports/ path containment)"]
        DEMO["DemoService (simulated fixtures -> real 19 rules)"]
        ROUTES --> STORE
        ROUTES --> REPOS
        ROUTES --> DEMO
    end

    subgraph CORE["Existing CloudSentinel Engine (cloudsentinel/)"]
        REG["DOMAIN_REGISTRY + invoke_rule + JsonReporter"]
        SM["SessionManager -> boto3 (Read-Only)"]
    end

    FETCH -->|"HTTP REST (JSON)"| ROUTES
    STORE -->|"Threadpool (non-blocking)"| SM
    STORE --> REG
    DEMO -.->|"Offline (no AWS calls)"| REG
```

- **No Database Decision:** CloudSentinel intentionally avoids PostgreSQL, MySQL, and SQLite. Live scan job state resides in a thread-safe in-memory `ScanStore` (clears on server restart); saved live JSON reports persist inside the controlled `reports/` directory.
- **Demo Mode Fidelity:** `backend/services/demo_fixtures.py` supplies simulated collector-shaped payloads using synthetic identifier `DEMO-000000000000`. `backend/services/demo_runner.py` evaluates those payloads through the **exact same 19 real CloudSentinel rules** via `DOMAIN_REGISTRY` and `invoke_rule()`, marking every output record with `data_source: "demo"` and `is_demo: true`. Demo mode requires zero AWS credentials and makes zero AWS network calls.
- **Strict Mode Isolation:** Demo findings and reports are isolated from live scan storage and return HTTP `404` when requested in `mode=live` (and vice versa). Failed live scans never fall back to demo data.

---

## 3. Component Responsibilities & Boundaries

The CloudSentinel codebase is strictly organized into decoupled packages, each enforcing clear architectural boundaries:

| Package / Module | Primary Classes / Functions | Core Architectural Responsibilities |
| :--- | :--- | :--- |
| [`cloudsentinel.session`](../cloudsentinel/session.py) | `SessionManager`, `CallerIdentity` | Manages AWS session initialization using `boto3.Session`. Enforces the standard credential provider chain, validates identity via AWS STS (`GetCallerIdentity`), and creates service clients on demand. Never caches or logs secrets. |
| [`cloudsentinel.collectors`](../cloudsentinel/collectors) | `BaseCollector`, `S3Collector`, `IAMCollector`, `CloudTrailCollector`, `NetworkCollector` | Discovers AWS resource configurations using strictly read-only API operations. Handles API pagination, isolates category errors (`COMPLETE`, `ACCESS_DENIED`, `ERROR`), and normalizes AWS responses into standard Python dictionaries. |
| [`cloudsentinel.rules.network.evaluator`](../cloudsentinel/rules/network/evaluator.py) | `evaluate_nacl_2d`, `correlate_cross_direction_traffic`, `resolve_route_lpm`, `partition_network_by_routes`, `resolve_subnet_route_table` | In-memory mathematical evaluation engine for VPC topologies. Performs Longest-Prefix-Match (LPM) route table resolution, two-dimensional stateless NACL segment intersection, and bidirectional ephemeral return path correlation. |
| [`cloudsentinel.rules.network.common`](../cloudsentinel/rules/network/common.py) | `validate_security_groups_evidence`, `validate_instances_evidence`, `validate_nacl_evidence`, `validate_ec2_exposure_evidence` | Defensive validation helpers ensuring collected network evidence is well-formed, complete, and fails closed when evidence is missing or corrupted. |
| [`cloudsentinel.rules`](../cloudsentinel/rules) | `BaseRule`, 19 Service-Specific Rules | Encapsulates security check logic across S3, IAM, CloudTrail, and Network domains. Evaluates normalized data in memory, assigns deterministic severity ratings, and constructs standardized findings. |
| [`cloudsentinel.models`](../cloudsentinel/models) | `Finding`, `Severity`, `ExecutionSummary`, `ScanStatus` | Strongly typed domain dataclasses. `Finding` encapsulates rule ID, resource ARN, severity, evidence, remediation, and CIS ID. `ExecutionSummary` tracks check execution status, failed categories, and partial scan flags. |
| [`cloudsentinel.reporters`](../cloudsentinel/reporters) | `TerminalReporter`, `JsonReporter` | Decoupled presentation layer converting findings and execution summaries into human-readable console tables or machine-readable JSON reports. |
| [`cloudsentinel.cli`](../cloudsentinel/cli.py) | `build_parser`, `parse_args`, `run_scan`, `main` | Command-Line Interface and scan orchestrator. Manages argument parsing, domain scoping, session orchestration, finding deduplication/sorting, report emission, and deterministic exit codes. |
| [`cloudsentinel.__main__`](../cloudsentinel/__main__.py) | `sys.exit(main())` | Standard Python module execution entry point (`python -m cloudsentinel`). |
| [`backend/`](../backend) | `create_app`, `ScanOrchestrator`, `ScanStore`, `ReportRepository`, `DemoService` | FastAPI REST layer wrapping `cloudsentinel/` directly. Runs live scans in worker threads with a single-active-scan lock, enforces `reports/` containment, redacts error secrets, and isolates Demo Mode. |
| [`frontend/`](../frontend) | `OverviewPage`, `FindingsPage`, domain pages, `Net005Topology`, `ReportsPage`, `ScanControlPage` | React 18 + Vite + Tailwind CSS dashboard communicating solely via native Fetch API (`VITE_API_BASE_URL`). Stores zero credentials or secrets in the browser. |

---

## 4. Scan Execution Lifecycle

The current programmatic library execution follows a five-stage lifecycle:

```
[ 1. Session Init ] ──> [ 2. Read-Only Collection ] ──> [ 3. Evaluation & Correlation ]
                                                                   │
                                                                   ▼
[ 5. Output Reporting ] <── [ 4. Finding & Summary Construction ] ─┘
```

### Stage 1: Session & Authentication Initialization
- The caller instantiates `SessionManager(profile_name=..., region_name=...)`.
- If credentials are required immediately, `verify_caller_identity()` executes `sts:GetCallerIdentity` to confirm that valid credentials exist and extract the account ID, caller ARN, and user ID into a frozen `CallerIdentity` dataclass.
- If credentials cannot be located, `MissingCredentialsError` is raised. If the specified AWS CLI profile is missing, `ProfileNotFoundError` is raised.

### Stage 2: Read-Only Resource Collection
- The caller initializes service-specific collectors, injecting the `SessionManager`.
- The collector calls `collect()`, which requests service clients via `self.session_manager.get_client(service_name)`.
- The collector calls read-only APIs with pagination:
  - `S3Collector`: Queries account-level PAB via S3 Control, lists all buckets, and inspects location, ACL, policy, encryption, and bucket-level PAB per bucket.
  - `IAMCollector`: Fetches account summary (`GetAccountSummary`) and account authorization details (`GetAccountAuthorizationDetails`).
  - `CloudTrailCollector`: Discovers enabled regions via `ec2:DescribeRegions`, queries trails across regions (`describe_trails(includeShadowTrails=True)`), inspects regional status (`get_trail_status`), retrieves selectors (`get_event_selectors`), and queries KMS keys (`describe_key`).
  - `NetworkCollector`: Queries VPCs, Subnets, EC2 Instances, Network Interfaces (ENIs), Security Groups, Route Tables, Internet Gateways, and Network ACLs in the targeted region.
- If an API call fails with `AccessDenied` or `UnauthorizedOperation`, the collector catches `ClientError`, marks the specific category as `ACCESS_DENIED`, appends diagnostic error text, and continues collecting remaining resources.

### Stage 3: Evaluation & Correlation
- The caller instantiates rule objects (e.g. `NetworkEC2ExposureRule`, `S3PublicAccessBlockRule`).
- An `ExecutionSummary` object is created to track check execution statistics.
- The caller invokes `rule.evaluate(collected_data, execution_summary=summary)`.
- Rules evaluate collected data strictly in memory. For network exposure (`NET-005`), the rule passes topology data into the `evaluator.py` engine to compute LPM routes, 2D NACL segments, and bidirectional flows.

### Stage 4: Finding & Summary Construction
- If non-compliant configurations or exposed attack paths are detected, the rule invokes `self.build_finding()` to instantiate `Finding` objects.
- Findings capture technical evidence (e.g., exposed port ranges, client CIDRs, policy statements) and assign verified severity ratings (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
- If an error or missing prerequisite was encountered during evaluation, the rule sets `execution_summary.status = ScanStatus.PARTIAL` and appends an error description. Otherwise, it calls `execution_summary.add_success()`.

### Stage 5: Output Reporting
- Findings and the `ExecutionSummary` are passed to `TerminalReporter` or `JsonReporter`.
- `TerminalReporter.generate_report()` produces clean, ANSI-formatted text with severity tallies, finding details, and operational warning headers if the scan status is `PARTIAL`.
- `JsonReporter.to_json_string()` or `save_report()` outputs valid, formatted JSON adhering to automated pipeline schema requirements.

---

## 5. Network Assessment Architecture (Deep-Dive)

The VPC Network Security Assessment module (`cloudsentinel/rules/network/`) is the most technically complex subsystem in CloudSentinel. It replaces naive single-layer configuration checks with mathematical path correlation.

### Why Single-Layer Checks Produce False Positives
In cloud infrastructure, security mechanisms operate as concentric perimeters:
- A Security Group rule allowing `0.0.0.0/0` on port 22 does **not** mean an instance is exposed if the instance is in a private subnet with no default route to an Internet Gateway.
- A public subnet with an Internet Gateway route does **not** expose an instance if a subnet Network ACL contains an explicit `DENY` rule blocking inbound traffic from `0.0.0.0/0`.
- An inbound Network ACL allowing traffic does **not** create reachability if outbound Network ACLs block ephemeral return response traffic (`1024–65535`).

### The NET-005 Multi-Layer Correlation Pipeline
The `NetworkEC2ExposureRule` (`NET-005`) evaluates whether an EC2 instance is reachable from the public internet by verifying seven structural prerequisites simultaneously:

```
[EC2 Running State] ──> [Public IP Validation] ──> [Route Table LPM -> IGW]
                                                            │
                                                            ▼
[Return NACL Ephemeral Allow] <── [Stateful SG Ingress] <── [Inbound 2D NACL Allow]
          │
          ▼
[Confirmed Public Exposure Finding]
```

#### 1. Public Addressing Validation
Each attached Elastic Network Interface (ENI) is evaluated independently:
- **IPv4:** The address in `primary_public_ip` or `elastic_ip` is parsed via `ipaddress.ip_address()`. It must satisfy `is_publicly_routable_ipv4()`: rejecting private RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`), link-local (`169.254.0.0/16`), multicast (`224.0.0.0/4`), documentation RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and reserved blocks (`240.0.0.0/4`).
- **IPv6:** ENI IPv6 addresses must satisfy `is_publicly_routable_ipv6()`: residing strictly within IANA Global Unicast space `2000::/3`, while excluding ULA (`fc00::/7`), link-local (`fe80::/10`), documentation RFC 3849 (`2001:db8::/32`), benchmarking (`2001:2::/48`), and deprecated/special-purpose prefixes.

#### 2. Route Table Longest-Prefix-Match (LPM) Resolution
The subnet associated with the ENI is mapped to its active route table via `resolve_subnet_route_table()`:
- Follows explicit subnet associations first; falls back to the VPC main route table if unassociated.
- Candidate public traffic (`0.0.0.0/0` or `::/0`) is partitioned against route table entries using `partition_network_by_routes()`.
- Routes are sorted by prefix length in descending order to implement strict Longest-Prefix-Match semantics.
- For each partition, the winning route is classified into a `ResolvedRoute` via `_classify_route()`.
- The target is verified: an `is_active_igw_route` is confirmed **only** if the target is an `internet_gateway` and the IGW is confirmed attached to the VPC in state `available`.
- Local VPC CIDRs and non-global RFC spaces are mathematically subtracted from candidate public networks via `intersect_and_subtract_networks()`.

#### 3. Stateless 2D Network ACL Evaluation (`evaluate_nacl_2d`)
Network ACLs act as stateless packet filters at the subnet boundary:
- Evaluates rules in ascending numerical rule order (`rule_number` from 1 to 32766).
- Preserves first-match semantics across two dimensions simultaneously: IP address CIDR and transport port interval.
- Maintains an active list of remaining unassigned candidate segments. When an `allow` rule matches a sub-segment, an `Evaluated2DSegment(network, port_start, port_end, action="allow", rule_number)` is emitted. When a `deny` rule matches, the matching slice is subtracted and discarded, preventing lower-priority rules from matching that traffic.
- Default implicit rule (asterisk `*`) acts as an implicit default deny.

#### 4. Continuous Port Interval Correlation vs. Discrete Sampling
- **The Problem:** Naive analyzers test only discrete sampled ports (e.g. checking only port 22 or 80). If an SG permits TCP 5000–6000 and an inbound NACL permits TCP 5500, discrete sampling fails to detect port 5500, creating false negatives.
- **The Solution:** CloudSentinel extracts the candidate interval `(cand_s, cand_e)` directly from the Security Group (e.g. `5000` to `6000`, or `1` to `65535` if protocol `-1`).
- The entire interval is evaluated through `evaluate_nacl_2d()` and `correlate_cross_direction_traffic()`.
- The evaluator computes the intersection of Security Group intervals and NACL rule intervals, returning the exact reachable sub-interval `[5500, 5500]`.

#### 5. Cross-Direction Traffic Correlation (`correlate_cross_direction_traffic`)
Because Network ACLs are stateless, bidirectional communication requires that return packets be permitted outbound:
- Takes inbound allowed segments (`in_segs`) and outbound allowed segments (`out_segs`).
- Intersects the inbound client CIDR with the outbound client CIDR using `intersect_and_subtract_networks()`. If disjoint, traffic cannot complete a round trip.
- Verifies that outbound return rules permit traffic on the client ephemeral port range (`1024–65535`).
- Validates the `assumed_ephemeral_range` parameter strictly (rejects booleans, non-integers, reversed bounds).
- Emits `ReachableFlow(client_network, service_port, ephemeral_port_start, ephemeral_port_end, is_full_ephemeral_coverage, service_port_end)`.

#### 6. Dual Evidence Generation & Severity Assignment
Confirmed flows are consolidated per ENI into two complementary evidence structures:
- **`exposed_port_ranges`:** Multi-port intervals (`[[start, end], ...]`) where `start < end`, merged across contiguous and overlapping segments.
- **`exposed_service_ports`:** Sorted list of distinct individual exposed ports, containing single-port flows (`start == end`), range boundary endpoints, and known sensitive or web ports falling within reachable ranges.
- **`reachable_flows`:** Granular flow dictionaries preserving protocol, port bounds, client network, and ephemeral range (capped at 50 records).
- **Severity Resolution:**
  - `Severity.HIGH`: If any exposed port matches `ADMIN_SENSITIVE_PORTS` (SSH 22, RDP 3389, MS SQL 1433, MySQL 3306, Postgres 5432, Redis 6379, MongoDB 27017, etc.).
  - `Severity.MEDIUM`: If only standard web ports (`80, 443, 8080, 8443`) or custom non-administrative ports are reachable.

---

## 6. Finding and Execution Models

CloudSentinel uses strongly typed domain models in `cloudsentinel/models/`:

### Finding Model (`cloudsentinel.models.finding.Finding`)
Represents an evidence-backed security finding:
- `rule_id` (`str`): Unique rule identifier (e.g. `'NET-005'`, `'S3-001'`).
- `title` (`str`): Human-readable title of the misconfiguration.
- `service` (`str`): AWS service identifier in lowercase (e.g. `'ec2'`, `'s3'`, `'iam'`).
- `resource_id` (`str`): Target ARN or identifier of the evaluated resource.
- `severity` (`Severity`): Normalized severity level (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`).
- `description` (`str`): Technical explanation of the vulnerability and risk.
- `evidence` (`dict[str, Any] | str`): Structured technical evidence proving the misconfiguration.
- `remediation` (`str`): Step-by-step remediation instructions and AWS CLI commands.
- `cis_id` (`str | None`): CIS AWS Foundations Benchmark control mapping (e.g. `'CIS 2.1.4'`), or `None`.
- `timestamp` (`str`): ISO 8601 UTC timestamp of finding generation.

Methods:
- `to_dict() -> dict[str, Any]`: Converts finding to a JSON-serializable dictionary.
- `to_json(indent=2) -> str`: Serializes finding directly to formatted JSON.

### Execution Summary Model (`cloudsentinel.models.summary.ExecutionSummary`)
Tracks scan telemetry and assessment completeness:
- `total_checks` (`int`): Total security checks scheduled or evaluated.
- `successful_checks` (`int`): Checks completed without API or permission error.
- `failed_checks` (`int`): Checks that encountered `AccessDenied` or API failures.
- `skipped_checks` (`int`): Checks skipped due to unsupported configuration.
- `status` (`ScanStatus`): Execution status enum:
  - `ScanStatus.COMPLETE`: All evaluated checks completed with 100% data access.
  - `ScanStatus.PARTIAL`: One or more checks encountered permission errors, missing resources, or uncollected dependencies.
- `errors` (`list[str]`): List of descriptive diagnostic error strings recorded during scan execution.

---

## 7. Error Handling & Partial Results Philosophy

In cloud security auditing, a false negative is far more dangerous than a visible error. If a scanner encounters an `AccessDenied` error while inspecting a critical configuration, it must **never** silently report that the account is clean.

### Core Error Handling Mechanisms
1. **Category Status Tracking in Collectors:**  
   Collectors record an independent status string for each API category (`COMPLETE`, `ACCESS_DENIED`, `ERROR`). If describing Security Groups fails due to IAM permissions, `category_status["security_groups"] = "ACCESS_DENIED"`. Other categories (e.g., VPCs, Subnets) continue processing.
2. **Fail-Closed Evidence Validation (`common.py`):**  
   Rules validate evidence using helper functions (`validate_security_groups_evidence`, `validate_ec2_exposure_evidence`). If evidence is missing, malformed, or has status `ERROR` or `ACCESS_DENIED`, evaluation is inhibited: the rule returns zero findings, updates `execution_summary.status = ScanStatus.PARTIAL`, and logs a diagnostic error.
3. **Missing Network Dependencies:**  
   In `NET-005`, if an ENI references an uncollected subnet, or if a subnet route table cannot be resolved, or if an associated NACL is missing from collection:
   - The instance is skipped.
   - `execution_summary.status = ScanStatus.PARTIAL`.
   - A descriptive error is appended to `execution_summary.errors` (e.g., `Instance 'i-xxx' references missing or uncollected subnet 'subnet-xxx'`).
4. **Three-State CloudTrail Qualification (`CT-001`):**  
   If regional discovery fails or is partial, trails cannot prove 100% regional coverage. Rather than guessing, candidate trails are marked `INDETERMINATE`. An account with only indeterminate trails produces an indeterminate result rather than a false finding.

---

## 8. Reporting Architecture

CloudSentinel separates data collection and evaluation from presentation:

### Terminal Reporter ([`cloudsentinel/reporters/terminal.py`](../cloudsentinel/reporters/terminal.py))
Generates structured, human-readable console text:
- Header block displaying Account ID, Region, Scan Status, and Check Statistics.
- Prominent operational warning if `ScanStatus.PARTIAL`:  
  `[!] NOTICE: Scan was PARTIAL. This AWS account cannot be assumed compliant without full scan coverage.`
- Severity tally breakdown: `[CRITICAL]`, `[HIGH]`, `[MEDIUM]`, `[LOW]`, `[INFO]`.
- Detailed finding entries grouped by severity, printing Title, Rule ID, Resource ARN, CIS ID, Evidence summary, and Step-by-Step Remediation commands.
- Optional ANSI terminal color highlighting (`use_color=True`).

### JSON Reporter ([`cloudsentinel/reporters/json_reporter.py`](../cloudsentinel/reporters/json_reporter.py))
Generates machine-readable JSON reports for CI/CD pipelines and SIEM ingestion:
- Schema sections:
  - `scan_metadata`: Scanner name, version (`0.1.0`), account ID, region, ISO 8601 UTC timestamp.
  - `summary`: Total findings count, severity counts dictionary, affected services list, and full execution statistics.
  - `findings`: Array of serialized finding dictionaries.
- Provides `to_json_string()` for in-memory processing and `save_report()` for atomic file writes to disk.

---

## 9. Security & Design Principles

1. **Read-Only Code Contract:**  
   Every API operation across all four collectors is strictly non-mutating (`Get*`, `List*`, `Describe*`). CloudSentinel contains zero resource modification routines.
2. **AWS IAM as the Authoritative Security Boundary:**  
   The application code is designed as read-only, but true cloud security enforcement occurs at the AWS IAM gateway. Operators are instructed to execute scans using credentials bound to least-privilege read-only policies (`SecurityAudit` or `ReadOnlyAccess`).
3. **Zero Hardcoded Secrets & Credential Protection:**  
   Credentials are never hardcoded in source, committed to version control, stored on disk, or logged. Authentication relies entirely on standard `boto3` provider resolution.
4. **Defensive In-Memory Parsing:**  
   All AWS dictionary payloads are validated with safe lookups (`dict.get()`). Malformed responses fail closed into diagnostic errors rather than unhandled exceptions.
5. **100% Offline Testing Isolation:**  
   The entire test suite executes offline using `botocore.stub.Stubber` and an active pytest socket-blocking fixture (`tests/test_network_guard.py`) that aborts any unexpected external TCP connection attempt.

---

## 10. Current Limitations & Roadmap

### Implemented Capabilities (Current Milestone)
- 19 verified security rules across S3, IAM, CloudTrail, and Network domains.
- Full Longest-Prefix-Match route table resolver and candidate network partitioner.
- 2D Network ACL state-space evaluator with first-match semantics.
- Bidirectional interval-aware cross-direction traffic correlation.
- Structured Terminal and JSON reporting.
- Full Command-Line Interface (`cloudsentinel scan` and `python -m cloudsentinel scan`) with scan orchestration, report output modes (`terminal`, `json`, `both`), `--fail-on-findings`, and standardized exit codes.
- FastAPI REST backend (`backend/`), offline Demo Mode evaluating simulated payloads through all 19 real rules, and React + Vite + Tailwind CSS dashboard (`frontend/`) with 8 routes and interactive `NET-005` static correlation visualization.
- 765 verified offline automated tests: **727** core engine tests (`tests/`), **23** FastAPI & Demo Mode tests (`backend/tests/`), and **15** React frontend tests (`frontend/src/__tests__/`).

### Known Limitations
- **Live AWS Validation Pending:** CloudSentinel has **not** yet been validated against an active live AWS account. All testing and Demo Mode runs are offline.
- **No Persistent Database:** Scan job state is stored in memory and resets on backend restart. Saved live JSON reports persist inside `reports/`.
- **Single-Account Local Execution:** CloudSentinel evaluates a single target account and configured region per execution. Automated multi-account role assumption is planned for future milestones.
- **Service Scope Boundaries:** Evaluates S3, IAM, CloudTrail, and VPC networking. Does not audit other AWS services (e.g., RDS, EKS, Lambda, Secrets Manager).
- **Control-Plane Network Boundary:** `NET-005` evaluates network reachability up to the ENI. It does not inspect operating-system host firewalls (`iptables`, Windows Defender Firewall) or verify whether application daemon processes are actively bound and listening.
- **Statement-Level IAM Assessment:** `IAM-004` detects wildcard statements (`*:*`). It does not simulate effective runtime permissions across complex combinations of SCPs, Permissions Boundaries, or session policies.
- **Flow Evidence Capping:** Granular reachable flow records in `evidence["reachable_flows"]` are capped at 50 records per finding to maintain concise report sizes.
- **Transport Scope for Protocol `-1`:** Security Group protocol `"-1"` is expanded into transport protocols TCP (`6`) and UDP (`17`). Non-transport protocols (e.g., ICMP, ESP, GRE) lack bidirectional port flows and are excluded from transport flow correlation.
- **No Formal CIS Certification:** While individual rules map to CIS AWS Foundations Benchmark controls, CloudSentinel is an independent assessment project and has not been certified by the Center for Internet Security (CIS).

### Planned Roadmap
- **Stage 3 (Completed):** Standalone Command-Line Interface (`cloudsentinel scan` and `python -m cloudsentinel scan`) with domain scoping (`--domain`), output modes (`--output terminal|json|both`), file reporting (`--report-file`), `--fail-on-findings`, and standardized exit codes (0–5).
- **Stage 4 (Completed):** FastAPI backend, isolated Demo Mode running simulated fixtures through the real 19 rules, and React dashboard (8 routes, `NET-005` topology visualizer, JSON report viewer, truthful scan controls).
- **Future:** Live AWS sandbox validation, optional persistent scan-history storage, multi-account AWS Organizations scanning via `sts:AssumeRole`, additional CIS controls (RDS encryption, KMS key rotation), and SARIF export.

---

## 11. Proprietary Notice

**Copyright (c) 2026 Ravindra Swami. All rights reserved.**

This document and the CloudSentinel codebase are the proprietary intellectual property and security engineering project of Ravindra Swami. This document is maintained for technical interview review, architectural documentation, and portfolio evaluation. No general license to copy, distribute, modify, or commercially utilize this work is granted.
