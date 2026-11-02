"""
CT-002: CloudTrail Log File Validation Enabled Rule (CIS AWS Foundations Benchmark v1.4.0 Control 3.2).

Evaluates whether CloudTrail log file integrity validation is enabled across all discovered
trails in the AWS account, including stopped or inactive trails.

Log file validation creates cryptographically signed digest files containing the hashes of
delivered log files, providing tamper-evidence and detection against unauthorized log modification.

Regional Discovery Propagation:
    If regional discovery was PARTIAL or FAILED, an unassessed-coverage limitation is recorded
    in ExecutionSummary, and the scan status is marked PARTIAL. Findings from all discovered
    trails are preserved.
"""

from __future__ import annotations

from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class CloudTrailLogValidationRule(BaseRule):
    """
    Evaluates CIS 3.2 compliance: CloudTrail log file integrity validation must be enabled
    on all trails in the AWS account.
    """

    rule_id = "CT-002"
    title = "CloudTrail Log File Validation Disabled"
    service = "cloudtrail"
    severity = Severity.MEDIUM
    cis_id = "CIS 3.2"
    description = (
        "CloudTrail log file integrity validation is disabled. Log file validation creates "
        "digitally signed digest files containing hashes of delivered log files, enabling "
        "detection of log tampering, unauthorized modification, or deletion."
    )
    remediation = (
        "Enable log file validation on the trail via AWS CLI: "
        "aws cloudtrail update-trail --name <TRAIL_NAME> --enable-log-file-validation"
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate log file validation configuration across all collected trails.

        Args:
            collected_data: Dict returned by CloudTrailCollector containing 'trails' and 'regional_discovery'.
            execution_summary: Optional ExecutionSummary tracking check execution stats and coverage limitations.

        Returns:
            List of Finding objects for any trails with log file validation disabled.
        """
        findings: list[Finding] = []
        trails = collected_data.get("trails") or []
        regional_discovery = collected_data.get("regional_discovery") or {}
        discovery_status = regional_discovery.get("status", "COMPLETE")
        is_discovery_incomplete = discovery_status in ("PARTIAL", "FAILED")

        for trail in trails:
            trail_name = trail.get("name", "Unknown")
            trail_arn = trail.get("trail_arn") or f"arn:aws:cloudtrail:::trail/{trail_name}"
            validation_enabled = bool(trail.get("log_file_validation_enabled", False))
            status_info = trail.get("status") or {}

            if not validation_enabled:
                findings.append(
                    self.build_finding(
                        resource_id=trail_arn,
                        evidence={
                            "trail_name": trail_name,
                            "trail_arn": trail_arn,
                            "home_region": trail.get("home_region"),
                            "is_multi_region": trail.get("is_multi_region"),
                            "log_file_validation_enabled": False,
                            "is_logging": status_info.get("is_logging"),
                            "trail_status": status_info.get("status"),
                            "details": (
                                f"Trail '{trail_name}' has log file validation disabled. "
                                "Digest files will not be generated to verify log integrity."
                            ),
                        },
                        remediation_override=(
                            f"Enable log file validation on '{trail_name}' via AWS CLI: "
                            f"aws cloudtrail update-trail --name {trail_name} --enable-log-file-validation"
                        ),
                    )
                )

        if execution_summary is not None:
            # 1. Incomplete regional discovery propagation
            if is_discovery_incomplete:
                limitation_msg = (
                    f"CT-002: Regional discovery status is {discovery_status}. "
                    "Log file validation could only be assessed for trails discovered in accessible regions. "
                    "Account-wide coverage remains unassessed for uninspected regions."
                )
                if limitation_msg not in execution_summary.errors:
                    execution_summary.errors.append(limitation_msg)
                execution_summary.status = ScanStatus.PARTIAL

            # 2. Record findings or successful check
            if findings:
                execution_summary.add_failure(
                    f"CT-002: Found {len(findings)} trail(s) with log file integrity validation disabled."
                )
            elif not is_discovery_incomplete:
                execution_summary.add_success()

        return findings

