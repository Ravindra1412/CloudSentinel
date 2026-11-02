# Development Guidelines & Change Policy — CloudSentinel

## 1. Project Development Policy

**CloudSentinel** is a proprietary cloud security engineering and placement project developed and maintained by **Ravindra Swami**. 

This repository is **not an open-source project** and does not operate an open, public contribution model. The source code and accompanying documentation are presented for academic evaluation, technical interview review, and professional portfolio demonstration.

Any proposed modifications, feature additions, or collaborative evaluations are strictly by invitation and require prior written authorization from the copyright owner. Unauthorized public pull requests, forks with intent to redistribute, or commercial reuse are prohibited.

---

## 2. Existing Architecture

Authorized contributors must adhere to CloudSentinel's established pipeline architecture. The codebase is organized into modular, decoupled layers:

```
                  ┌──────────────────────────────┐
                  │ 1. AWS Authentication        │
                  │    SessionManager (session.py│
                  └──────────────┬───────────────┘
                                 │
                                 ▼
                  ┌──────────────────────────────┐
                  │ 2. Read-Only Collectors      │
                  │    collectors/ (S3, IAM,     │
                  │    CloudTrail, Network)      │
                  └──────────────┬───────────────┘
                                 │
                                 ▼
                  ┌──────────────────────────────┐
                  │ 3. Evaluation & Correlation  │
                  │    evaluator.py (LPM, 2D     │
                  │    NACL, Interval Correlation│
                  └──────────────┬───────────────┘
                                 │
                                 ▼
                  ┌──────────────────────────────┐
                  │ 4. Security Rules            │
                  │    rules/ (19 Checks across  │
                  │    S3, IAM, CloudTrail, Net) │
                  └──────────────┬───────────────┘
                                 │
                                 ▼
                  ┌──────────────────────────────┐
                  │ 5. Domain Models             │
                  │    Finding & ExecutionSummary│
                  │    (models/finding, summary) │
                  └──────────────┬───────────────┘
                                 │
                                 ▼
                  ┌──────────────────────────────┐
                  │ 6. Output Reporting          │
                  │    reporters/ (Terminal,     │
                  │    JsonReporter)             │
                  └──────────────────────────────┘
```

> **CLI Architecture:** The standalone Command-Line Interface (CLI) and scan orchestrator are implemented in [`cloudsentinel/cli.py`](file:///d:/Cybersecurity-Projects/CloudSentil_Project/cloudsentinel/cli.py) with module entry point [`cloudsentinel/__main__.py`](file:///d:/Cybersecurity-Projects/CloudSentil_Project/cloudsentinel/__main__.py). Rules and collectors remain completely decoupled from the CLI layer and must never depend on global CLI state.

---

## 3. Development Environment Setup

Development is standardized on modern Python using standard virtual environments.

### System Requirements
- **Python:** Version `3.10` or higher (verified on Python `3.12.4`).
- **Operating System:** Platform-independent (PowerShell commands provided below for Windows development).

### Environment Initialization (Windows PowerShell)

```powershell
# 1. Navigate to your cloned repository root directory
cd <project-root>

# 2. Create local virtual environment
python -m venv .venv

# 3. Activate virtual environment
.venv\Scripts\Activate.ps1

# 4. Install verified dependencies
pip install -r requirements.txt
```

### Pytest Configuration
The testing environment is codified in `pyproject.toml`:
```toml
[tool.pytest.ini_options]
testpaths = ["tests"]
pythonpath = ["."]
addopts = "-v --strict-markers"
```
No extra test configuration files or environment variables are required.

---

## 4. Coding Standards & Conventions

All code must conform to the defensive, strongly typed engineering standards reflected across the repository:

1. **Strict Type Annotations:**  
   Every module must include `from __future__ import annotations`. All functions, methods, parameters, and return types must be explicitly typed using standard library types (`dict[str, Any]`, `list[str]`, `str | None`).
2. **Defensive Data Access:**  
   AWS API responses are heterogeneous and may omit expected keys. Code must never perform unsafe dictionary lookups on raw AWS payloads (e.g., use `dict.get("Key") or []` instead of `dict["Key"]`).
3. **No Credential Logging:**  
   Logging statements (`logger.info`, `logger.debug`, `logger.warning`) must never log AWS access keys, secret keys, session tokens, or sensitive payload data.
4. **Focused, Decoupled Modules:**  
   Keep modules small and focused on a single responsibility. Business logic, routing calculations, and evaluation algorithms belong in `evaluator.py` or dedicated helper modules, not inside presentation reporters.
5. **Standard Library First:**  
   Do not introduce third-party libraries for networking, IP manipulation, or data modeling. Rely strictly on `ipaddress`, `dataclasses`, `enum`, `json`, and `typing`.
6. **Explicit Error Propagation:**  
   Never write broad `except: pass` blocks. Catch specific exceptions (`ClientError`, `MalformedResponseError`), log diagnostic messages, append descriptive errors to `ExecutionSummary.errors`, and mark `ExecutionSummary.status = ScanStatus.PARTIAL`.

---

## 5. Adding a Security Rule

Every security check inherits from [`BaseRule`](file:///d:/Cybersecurity-Projects/CloudSentil_Project/cloudsentinel/rules/base.py) in `cloudsentinel/rules/base.py`.

### Implementation Pattern

```python
from __future__ import annotations

from typing import Any
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class ExampleSecurityRule(BaseRule):
    """Docstring explaining the security risk, rationale, and CIS benchmark reference."""

    rule_id = "SVC-001"
    title = "Human-Readable Title of the Security Misconfiguration"
    service = "service-name"  # lowercase (e.g., 's3', 'iam', 'ec2', 'cloudtrail')
    severity = Severity.HIGH  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    cis_id = "1.1"            # Optional: e.g. "CIS 1.1" or None
    description = (
        "Clear, accurate explanation of what condition this rule checks and "
        "the operational or security risk introduced if misconfigured."
    )
    remediation = (
        "Actionable, step-by-step guidance including exact AWS CLI commands "
        "required to remediate the non-compliant configuration."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate rule against collected resource data.

        Args:
            collected_data: Normalized dictionary produced by the corresponding collector.
            execution_summary: Optional tracker for scan status, errors, and check metrics.

        Returns:
            List of Finding objects for non-compliant resources (empty list if compliant).
        """
        findings: list[Finding] = []

        # 1. Defensively validate input data
        resources = collected_data.get("resources", [])
        if not isinstance(resources, list):
            if execution_summary is not None:
                execution_summary.status = ScanStatus.PARTIAL
                execution_summary.errors.append(f"{self.rule_id}: Malformed resource payload.")
            return []

        # 2. Iterate and evaluate resources
        for item in resources:
            resource_id = item.get("arn", "unknown")
            is_compliant = self._check_compliance(item)

            if not is_compliant:
                # 3. Construct finding using self.build_finding helper
                findings.append(
                    self.build_finding(
                        resource_id=resource_id,
                        evidence={
                            "resource_id": item.get("id"),
                            "observed_setting": item.get("setting"),
                            "remediation_hint": "Specific technical detail",
                        },
                    )
                )

        # 4. Record successful execution
        if execution_summary is not None:
            execution_summary.add_success()

        return findings

    def _check_compliance(self, item: dict[str, Any]) -> bool:
        return item.get("setting") == "secure"
```

### Rule Authoring Rules
- Every rule must define all 6 required metadata attributes (`rule_id`, `title`, `service`, `severity`, `description`, `remediation`). Base class validation will raise `ValueError` on instantiation if any are missing.
- Use `self.build_finding()` to ensure uniform attribute population.
- Ensure all evidence dictionaries contain standard JSON-serializable primitives (`str`, `int`, `bool`, `list`, `dict`). Convert sets to sorted lists (`sorted(my_set)`).

---

## 6. Adding a Resource Collector

Every collector inherits from [`BaseCollector`](file:///d:/Cybersecurity-Projects/CloudSentil_Project/cloudsentinel/collectors/base.py) in `cloudsentinel/collectors/base.py`.

### Implementation Pattern

```python
from __future__ import annotations

import logging
from typing import Any
from botocore.exceptions import ClientError

from cloudsentinel.collectors.base import BaseCollector, CollectorError, CollectorPermissionError
from cloudsentinel.session import SessionManager

logger = logging.getLogger(__name__)


class ExampleCollector(BaseCollector):
    """Collects configuration data for Example AWS Service."""

    @property
    def service_name(self) -> str:
        return "example_service"  # boto3 service client identifier

    def collect(self) -> dict[str, Any]:
        """
        Execute strictly read-only API calls and return normalized dictionary.
        """
        client = self.get_client()
        items: list[dict[str, Any]] = []
        status = "COMPLETE"
        errors: list[str] = []

        try:
            # 1. Execute read-only API with safe pagination
            paginator = client.get_paginator("list_items")
            for page in paginator.paginate():
                items.extend(page.get("Items", []))
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            errors.append(f"API failure [{code}]: {exc}")
            if code in ("AccessDenied", "UnauthorizedOperation"):
                status = "ACCESS_DENIED"
            else:
                status = "ERROR"

        # 2. Return standardized payload dictionary
        return {
            "status": status,
            "errors": errors,
            "items": self._normalize_items(items),
        }

    def _normalize_items(self, raw_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # Normalize and extract only fields needed by downstream rules
        return [{"id": i.get("ItemId"), "arn": i.get("ItemArn")} for i in raw_items]
```

### Collector Invariants
- **Read-Only API Contract:** Call only `describe_*`, `get_*`, and `list_*` APIs. Never invoke mutating actions.
- **Error Isolation:** If one sub-call fails (e.g. `get_bucket_encryption`), catch the `ClientError`, record the specific resource's status as `ACCESS_DENIED` or `ERROR`, and continue collecting remaining resources.
- **Normalized Outputs:** Do not expose raw boto3 botocore response structures directly to rules. Extract and normalize fields into clean dictionaries.

---

## 7. Testing Requirements & Offline Safety

Automated testing is mandatory for every collector, evaluator, rule, and reporter.

### The 100% Offline Testing Mandate
Tests must execute completely offline without AWS credentials or live network egress. This invariant is enforced by two mechanisms:
1. **AWS Stubbing (`botocore.stub.Stubber`):** All AWS SDK clients in unit tests must be stubbed using `Stubber`. Tests define expected API calls, parameters, and simulated responses.
2. **Socket Interception Guard ([`tests/test_network_guard.py`](file:///d:/Cybersecurity-Projects/CloudSentil_Project/tests/test_network_guard.py)):** Pytest fixture `block_unmocked_network` monkeypatches `socket.socket.connect`. If any test initiates an external network call, the connection is aborted with a `RuntimeError`.

### Running Tests
Execute the entire offline test suite using the local virtual environment:

```powershell
.venv\Scripts\python -m pytest tests/
```

Current recorded audit baseline: **571 passed, 0 failures, 0 errors, 0 skips** across 17 test modules. Any failing test or regression must be resolved before submitting changes.

---

## 8. Security Safeguards

1. **Zero Credential Exposure:** Never commit real AWS credentials, API keys, session tokens, or private certificates.
2. **Read-Only Principle:** Never implement functions that create, mutate, associate, or delete AWS cloud resources.
3. **No Live Infrastructure Probing:** Do not implement active vulnerability scanning routines, port knockers, brute-force engines, or packet injection tools.
4. **Targeted Assessment Scope:** Audits are restricted to control-plane configurations across authorized environments.

---

## 9. Review Checklist for Authorized Changes

When an authorized change is submitted for review, it must satisfy the following criteria:

- [ ] **Technical Justification:** Clear problem statement and architectural explanation of the proposed solution.
- [ ] **Strict Read-Only Verification:** Confirmed that all AWS API calls are non-mutating (`Get*`, `List*`, `Describe*`).
- [ ] **Type Annotations:** Full type annotation coverage with zero typing errors.
- [ ] **Defensive Parsing:** Verified that missing keys or unexpected types in AWS responses fail closed without raising uncaught exceptions.
- [ ] **Execution Summary Tracking:** Proper integration with `ExecutionSummary` (sets `ScanStatus.PARTIAL` on errors).
- [ ] **Deterministic Evidence:** Evidence lists, ports, and CIDRs are deterministically sorted.
- [ ] **Offline Tests Included:** New tests written using `Stubber` or synthetic fixtures; zero live network calls.
- [ ] **Full Suite Verification:** Complete test suite passes cleanly with zero failures (`571 passed`).
- [ ] **Documentation Alignment:** Limitations, CIS mappings, and rule IDs documented consistently with `README.md` and `SECURITY.md`.

---

## 10. Copyright & Ownership

**Copyright (c) 2026 Ravindra Swami. All rights reserved.**

This document and the CloudSentinel codebase are the proprietary original work of Ravindra Swami. No general license to copy, modify, distribute, or reuse this work is granted. Third-party dependencies retain their respective licenses.
