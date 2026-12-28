"""
Demo Mode evaluator that runs simulated collector payloads through the REAL
19 CloudSentinel security rules via DOMAIN_REGISTRY and invoke_rule().

Zero hardcoded findings, zero duplicated rule logic, zero AWS API calls,
and zero AWS credentials required.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from cloudsentinel import __version__
from cloudsentinel.cli import (
    DOMAIN_REGISTRY,
    SUPPORTED_DOMAINS,
    _sync_collector_status,
    deduplicate_findings,
    invoke_rule,
    sort_findings,
)
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary
from cloudsentinel.reporters.json_reporter import JsonReporter

from backend.schemas import (
    DataSource,
    DomainFindingsBreakdown,
    DashboardOverviewResponse,
    ExecutionSummaryResponse,
    FindingResponse,
    ReportDetailResponse,
    ReportListItem,
)
from backend.services.catalog import build_domains_catalog, get_total_check_count
from backend.services.demo_fixtures import (
    DEMO_ACCOUNT_ID,
    DEMO_BANNER,
    DEMO_REGION,
    DEMO_REPORT_ID,
    build_all_demo_fixtures,
)
from backend.services.scanner import finding_to_response


def _empty_severity_counts() -> dict[str, int]:
    return {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
        Severity.INFO.value: 0,
    }


@dataclass
class DemoRunResult:
    """Immutable-style snapshot of evaluating simulated fixtures through real rules."""

    generated_at: str
    findings: list[FindingResponse]
    execution: dict[str, Any]
    report: dict[str, Any]
    rules_evaluated: list[str]
    rule_finding_counts: dict[str, int] = field(default_factory=dict)
    fixtures_snapshot: dict[str, Any] = field(default_factory=dict)

    def to_overview(self) -> DashboardOverviewResponse:
        catalog = build_domains_catalog()
        severity_counts = _empty_severity_counts()
        per_domain_counts: dict[str, dict[str, int]] = {
            dom.domain: _empty_severity_counts() for dom in catalog.domains
        }
        per_domain_totals: dict[str, int] = {dom.domain: 0 for dom in catalog.domains}

        for finding in self.findings:
            if finding.severity in severity_counts:
                severity_counts[finding.severity] += 1
            if finding.domain in per_domain_counts:
                per_domain_totals[finding.domain] += 1
                if finding.severity in per_domain_counts[finding.domain]:
                    per_domain_counts[finding.domain][finding.severity] += 1

        breakdown = [
            DomainFindingsBreakdown(
                domain=dom.domain,
                display_name=dom.display_name,
                total_checks=dom.check_count,
                findings_count=per_domain_totals[dom.domain],
                severity_counts=per_domain_counts[dom.domain],
            )
            for dom in catalog.domains
        ]

        exec_model = ExecutionSummaryResponse(**self.execution)
        return DashboardOverviewResponse(
            has_scan_data=True,
            data_source=DataSource.DEMO,
            is_demo=True,
            scan_id="demo-session",
            scan_status="DEMO_SIMULATED",
            last_scan_timestamp=self.generated_at,
            account_id=DEMO_ACCOUNT_ID,
            region=DEMO_REGION,
            total_catalog_checks=get_total_check_count(),
            completed_checks=exec_model.successful_checks,
            failed_checks=exec_model.failed_checks,
            skipped_checks=exec_model.skipped_checks,
            total_findings=len(self.findings),
            severity_counts=severity_counts,
            domain_breakdown=breakdown,
            execution=exec_model,
            recent_findings=self.findings[:10],
            rule_finding_counts=dict(self.rule_finding_counts),
            evaluated_rules=list(self.rules_evaluated),
            message=DEMO_BANNER,
        )

    def to_report_list_item(self) -> ReportListItem:
        summary = self.report.get("summary") or {}
        severity_counts = summary.get("severity_counts") or {}
        services_affected = summary.get("services_affected") or []
        import json

        encoded_len = len(json.dumps(self.report, indent=2).encode("utf-8"))
        return ReportListItem(
            report_id=DEMO_REPORT_ID,
            filename=f"{DEMO_REPORT_ID}.json",
            data_source=DataSource.DEMO,
            is_demo=True,
            scanner="CloudSentinel",
            version=__version__,
            account_id=DEMO_ACCOUNT_ID,
            region=DEMO_REGION,
            timestamp=self.generated_at,
            scan_status="DEMO_SIMULATED",
            total_findings=len(self.findings),
            severity_counts={str(k): int(v) for k, v in severity_counts.items()},
            services_affected=[str(s) for s in services_affected],
            size_bytes=encoded_len,
        )

    def to_report_detail(self) -> ReportDetailResponse:
        return ReportDetailResponse(
            report_id=DEMO_REPORT_ID,
            filename=f"{DEMO_REPORT_ID}.json",
            data_source=DataSource.DEMO,
            is_demo=True,
            report=self.report,
        )


def run_demo_evaluation(
    fixtures: dict[str, dict[str, Any]] | None = None,
    *,
    domains: list[str] | None = None,
) -> DemoRunResult:
    """
    Evaluate simulated collector fixtures using CloudSentinel's real security rules.

    Accepts optional custom `fixtures` so tests can verify clean/empty configs or
    custom NET-005 topologies through the exact same execution pipeline.
    """
    selected_domains = list(domains) if domains is not None else list(SUPPORTED_DOMAINS)
    data_by_domain = fixtures if fixtures is not None else build_all_demo_fixtures()

    summary = ExecutionSummary()
    raw_findings: list[Finding] = []
    rules_evaluated: list[str] = []
    rule_finding_counts: dict[str, int] = {}

    for domain in selected_domains:
        if domain not in DOMAIN_REGISTRY:
            raise ValueError(f"Unsupported demo domain: {domain}")
        _, rule_classes = DOMAIN_REGISTRY[domain]
        collected_data = data_by_domain.get(domain, {})

        _sync_collector_status(domain, collected_data, summary)

        for rule_cls in rule_classes:
            rule = rule_cls()
            rules_evaluated.append(rule.rule_id)
            total_before = summary.total_checks
            errors_before = len(summary.errors)

            rule_findings = invoke_rule(rule, collected_data, summary)
            rule_finding_counts[rule.rule_id] = len(rule_findings)
            raw_findings.extend(rule_findings)

            if summary.total_checks == total_before:
                if len(summary.errors) > errors_before:
                    summary.total_checks += 1
                    summary.failed_checks += 1
                else:
                    summary.add_success()

    sorted_findings = sort_findings(deduplicate_findings(raw_findings))
    generated_at = datetime.now(timezone.utc).isoformat()

    json_reporter = JsonReporter()
    report_dict = json_reporter.generate_report(
        findings=sorted_findings,
        account_id=DEMO_ACCOUNT_ID,
        region=DEMO_REGION,
        scan_time=generated_at,
        execution_summary=summary,
    )
    # Explicitly label report metadata and every finding as simulated demo data.
    report_dict["scan_metadata"]["data_source"] = DataSource.DEMO.value
    report_dict["scan_metadata"]["is_demo"] = True
    report_dict["scan_metadata"]["demo_notice"] = DEMO_BANNER
    for item in report_dict["findings"]:
        item["data_source"] = DataSource.DEMO.value
        item["is_demo"] = True

    api_findings = [
        finding_to_response(f, data_source=DataSource.DEMO, is_demo=True)
        for f in sorted_findings
    ]

    return DemoRunResult(
        generated_at=generated_at,
        findings=api_findings,
        execution=summary.to_dict(),
        report=report_dict,
        rules_evaluated=rules_evaluated,
        rule_finding_counts=rule_finding_counts,
        fixtures_snapshot=data_by_domain,
    )


class DemoService:
    """Thread-safe holder for the lazily computed Demo Mode evaluation snapshot."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cached: DemoRunResult | None = None

    def get_result(self) -> DemoRunResult:
        with self._lock:
            if self._cached is None:
                self._cached = run_demo_evaluation()
            return self._cached

    def rerun(self) -> DemoRunResult:
        with self._lock:
            self._cached = run_demo_evaluation()
            return self._cached
