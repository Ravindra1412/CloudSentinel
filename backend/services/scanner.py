"""
Programmatic scan orchestration service reusing CloudSentinel's existing engine.

Zero security rules, collectors, or reporting logic are duplicated here.
All collection, rule evaluation, deduplication, sorting, summary tracking,
and JSON report generation call directly into `cloudsentinel.*`.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from cloudsentinel import __version__
from cloudsentinel.cli import (
    DOMAIN_REGISTRY,
    _sync_collector_status,
    deduplicate_findings,
    invoke_rule,
    sort_findings,
)
from cloudsentinel.collectors.base import CollectorError, CollectorPermissionError
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.reporters.json_reporter import JsonReporter, ReportFileError
from cloudsentinel.session import (
    AccessDeniedAuthError,
    CallerIdentity,
    CloudSentinelAuthError,
    MissingCredentialsError,
    ProfileNotFoundError,
    SessionManager,
)

from backend.schemas import DataSource, FindingResponse, ScanJobState
from backend.services.catalog import resolve_domain
from backend.services.reports import ReportRepository
from backend.services.scan_store import ScanStore, utc_now_iso
from backend.services.security import compute_finding_id, sanitize_message

SessionManagerFactory = Callable[[str | None, str | None], SessionManager]


def _default_session_manager_factory(
    profile_name: str | None,
    region_name: str | None,
) -> SessionManager:
    """Create a standard CloudSentinel SessionManager using AWS credential chain."""
    return SessionManager(profile_name=profile_name, region_name=region_name)


def finding_to_response(
    finding: Finding,
    *,
    data_source: DataSource = DataSource.LIVE,
    is_demo: bool = False,
) -> FindingResponse:
    """Convert an existing CloudSentinel Finding dataclass into an API FindingResponse."""
    data = finding.to_dict()
    return FindingResponse(
        finding_id=compute_finding_id(data["rule_id"], data["resource_id"]),
        rule_id=data["rule_id"],
        title=data["title"],
        service=data["service"],
        domain=resolve_domain(data["service"], data["rule_id"]),
        resource_id=data["resource_id"],
        severity=data["severity"],
        description=data["description"],
        evidence=data["evidence"],
        remediation=data["remediation"],
        cis_id=data["cis_id"],
        timestamp=data["timestamp"],
        data_source=data_source,
        is_demo=is_demo,
    )


def _empty_severity_counts() -> dict[str, int]:
    return {sev.value: 0 for sev in (
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    )}


class ScanOrchestrator:
    """Runs CloudSentinel scans asynchronously (in a worker thread) via existing engine components."""

    def __init__(
        self,
        scan_store: ScanStore,
        report_repo: ReportRepository,
        session_manager_factory: SessionManagerFactory | None = None,
    ) -> None:
        self.scan_store = scan_store
        self.report_repo = report_repo
        self._session_manager_factory = session_manager_factory or _default_session_manager_factory

    def execute_live_scan(
        self,
        *,
        scan_id: str,
        domains: list[str],
        region: str | None,
        profile: str | None,
        save_report: bool = False,
    ) -> None:
        """
        Execute a live CloudSentinel scan for an already-registered ScanJobRecord.

        Designed to run in a background worker thread so the FastAPI event loop
        is never blocked.
        """
        self.scan_store.mark_running(scan_id)

        try:
            session_mgr = self._session_manager_factory(profile, region)
        except Exception as exc:
            self.scan_store.mark_failed(
                scan_id,
                error_code="SESSION_INIT_ERROR",
                error_message=sanitize_message(
                    str(exc),
                    fallback="Failed to initialize AWS session.",
                ),
            )
            return

        # 1. Verify AWS caller identity (STS GetCallerIdentity)
        try:
            identity: CallerIdentity = session_mgr.verify_caller_identity()
            account_id = identity.account_id
        except MissingCredentialsError:
            self.scan_store.mark_failed(
                scan_id,
                error_code="MISSING_CREDENTIALS",
                error_message=(
                    "No valid AWS credentials found on the server. Configure credentials via "
                    "environment variables, AWS CLI profile, or an IAM role before running a live scan."
                ),
            )
            return
        except ProfileNotFoundError:
            self.scan_store.mark_failed(
                scan_id,
                error_code="PROFILE_NOT_FOUND",
                error_message="The requested AWS CLI profile was not found on the server.",
            )
            return
        except AccessDeniedAuthError as exc:
            self.scan_store.mark_failed(
                scan_id,
                error_code="ACCESS_DENIED",
                error_message=sanitize_message(
                    str(exc),
                    fallback="Access denied while verifying AWS caller identity.",
                ),
            )
            return
        except CloudSentinelAuthError as exc:
            self.scan_store.mark_failed(
                scan_id,
                error_code="AUTH_ERROR",
                error_message=sanitize_message(
                    str(exc),
                    fallback="AWS authentication failed.",
                ),
            )
            return
        except Exception:
            self.scan_store.mark_failed(
                scan_id,
                error_code="AUTH_ERROR",
                error_message="Unexpected error during AWS authentication.",
            )
            return

        # 2. Resolve region consistently with cloudsentinel.cli.run_scan()
        target_region = region
        if not target_region:
            try:
                target_region = session_mgr.get_session().region_name
            except Exception:
                target_region = None

        # 3. Execute collectors and rules using DOMAIN_REGISTRY (zero duplicated logic)
        summary = ExecutionSummary()
        all_findings: list[Finding] = []

        for domain in domains:
            collector_cls, rule_classes = DOMAIN_REGISTRY[domain]

            try:
                if domain == "network":
                    if not target_region:
                        summary.add_failure(
                            "network: No target region could be resolved. "
                            "Specify region or configure AWS_DEFAULT_REGION."
                        )
                        for rule_cls in rule_classes:
                            rule = rule_cls()
                            summary.add_skipped(
                                f"[{rule.rule_id}] Skipped due to unresolvable target region in network domain"
                            )
                        continue
                    collector = collector_cls(session_mgr, target_region=target_region)
                else:
                    collector = collector_cls(session_mgr)
            except CollectorError as exc:
                summary.add_failure(
                    f"[{domain}] Collector initialization failed: {sanitize_message(str(exc), 'Collector init failed.')}"
                )
                for rule_cls in rule_classes:
                    rule = rule_cls()
                    summary.add_skipped(
                        f"[{rule.rule_id}] Skipped due to collector initialization failure in {domain}"
                    )
                continue

            try:
                if domain == "s3":
                    collected_data = collector.collect(account_id=account_id)
                else:
                    collected_data = collector.collect()
            except (CollectorPermissionError, CollectorError) as exc:
                summary.add_failure(
                    f"[{domain}] Collection error: {sanitize_message(str(exc), 'Collection failed.')}"
                )
                for rule_cls in rule_classes:
                    rule = rule_cls()
                    summary.add_skipped(
                        f"[{rule.rule_id}] Skipped due to collection failure in {domain}"
                    )
                continue
            except Exception:
                summary.add_failure(f"[{domain}] Unexpected collection error.")
                for rule_cls in rule_classes:
                    rule = rule_cls()
                    summary.add_skipped(
                        f"[{rule.rule_id}] Skipped due to collection failure in {domain}"
                    )
                continue

            # Sync collector warnings/partial state into ExecutionSummary using CLI helper
            _sync_collector_status(domain, collected_data, summary)

            for rule_cls in rule_classes:
                rule = rule_cls()
                total_before = summary.total_checks
                success_before = summary.successful_checks
                failed_before = summary.failed_checks
                skipped_before = summary.skipped_checks
                errors_before = len(summary.errors)

                try:
                    rule_findings = invoke_rule(rule, collected_data, summary)
                    all_findings.extend(rule_findings)

                    if summary.total_checks == total_before:
                        if len(summary.errors) > errors_before:
                            summary.total_checks += 1
                            summary.failed_checks += 1
                        else:
                            summary.add_success()
                except Exception:
                    summary.total_checks = total_before
                    summary.successful_checks = success_before
                    summary.failed_checks = failed_before
                    summary.skipped_checks = skipped_before
                    summary.add_failure(f"[{rule.rule_id}] Evaluation error.")

        # 4. Sanitize summary error strings before storing/returning via API
        summary.errors = [sanitize_message(err, "Scan warning.") for err in summary.errors]

        # 5. Deduplicate & sort using CloudSentinel CLI helpers
        sorted_findings = sort_findings(deduplicate_findings(all_findings))
        scan_timestamp = utc_now_iso()

        # 6. Build structured report dict via existing JsonReporter
        json_reporter = JsonReporter()
        report_dict = json_reporter.generate_report(
            findings=sorted_findings,
            account_id=account_id,
            region=target_region,
            scan_time=scan_timestamp,
            execution_summary=summary,
        )
        # Ensure errors in report match sanitized summary errors
        report_dict["summary"]["execution"]["errors"] = list(summary.errors)
        report_dict["scan_metadata"]["data_source"] = DataSource.LIVE.value
        report_dict["scan_metadata"]["is_demo"] = False

        report_id: str | None = None
        if save_report:
            candidate_id = f"cloudsentinel-{scan_id}"
            try:
                target_path = self.report_repo.path_for_new_report(candidate_id)
                json_reporter.save_report(report_data=report_dict, file_path=target_path)
                report_id = candidate_id
            except ReportFileError:
                summary.errors.append("Failed to save JSON report to server reports directory.")
                report_dict["summary"]["execution"]["errors"] = list(summary.errors)

        api_findings = [
            finding_to_response(f, data_source=DataSource.LIVE, is_demo=False)
            for f in sorted_findings
        ]

        final_state = (
            ScanJobState.PARTIAL
            if summary.status == ScanStatus.PARTIAL
            else ScanJobState.COMPLETE
        )

        # Keep summary severity_counts consistent with Severity enum keys
        summary_payload = report_dict["summary"]
        if "severity_counts" not in summary_payload:
            summary_payload["severity_counts"] = _empty_severity_counts()

        self.scan_store.mark_completed(
            scan_id,
            state=final_state,
            account_id=account_id,
            resolved_region=target_region,
            scan_timestamp=scan_timestamp,
            execution=summary.to_dict(),
            summary=summary_payload,
            findings=api_findings,
            report_id=report_id,
        )

    @staticmethod
    def get_scanner_version() -> str:
        return __version__
