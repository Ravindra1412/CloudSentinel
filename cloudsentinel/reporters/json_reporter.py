"""
JSON Reporter for CloudSentinel.

Serializes scan findings, execution statistics, and metadata into standard
structured JSON reports for automated CI/CD pipelines, SIEM ingestion, or historical record keeping.
"""

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Sequence
from cloudsentinel import __version__
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus


class ReportFileError(Exception):
    """Raised when writing the JSON report to disk fails."""
    pass


class JsonReporter:
    """Generates and exports structured JSON security reports."""

    def generate_report(
        self,
        findings: Sequence[Finding],
        account_id: str | None = None,
        region: str | None = None,
        scan_time: str | None = None,
        execution_summary: ExecutionSummary | None = None,
    ) -> dict[str, Any]:
        """
        Build a dictionary representing the complete structured JSON report.

        Args:
            findings: Sequence of Finding objects.
            account_id: Optional AWS account ID.
            region: Optional AWS region.
            scan_time: Optional ISO 8601 UTC timestamp string.
            execution_summary: Optional ExecutionSummary tracking check execution stats.

        Returns:
            Dictionary containing metadata, summary, execution status, and findings.
        """
        timestamp = scan_time or datetime.now(timezone.utc).isoformat()
        affected_services = sorted(list({f.service.lower() for f in findings}))

        severity_counts = {
            Severity.CRITICAL.value: 0,
            Severity.HIGH.value: 0,
            Severity.MEDIUM.value: 0,
            Severity.LOW.value: 0,
            Severity.INFO.value: 0,
        }
        for finding in findings:
            sev_key = finding.severity.value
            if sev_key in severity_counts:
                severity_counts[sev_key] += 1

        summary_dict: dict[str, Any] = {
            "total_findings": len(findings),
            "severity_counts": severity_counts,
            "services_affected": affected_services,
        }

        # Add execution statistics if available
        if execution_summary:
            summary_dict["execution"] = execution_summary.to_dict()
        else:
            summary_dict["execution"] = {
                "status": ScanStatus.COMPLETE.value,
                "total_checks": len(findings),
                "successful_checks": len(findings),
                "failed_checks": 0,
                "skipped_checks": 0,
                "errors": [],
            }

        return {
            "scan_metadata": {
                "scanner": "CloudSentinel",
                "version": __version__,
                "account_id": account_id or "UNKNOWN",
                "region": region or "all",
                "timestamp": timestamp,
            },
            "summary": summary_dict,
            "findings": [f.to_dict() for f in findings],
        }

    def to_json_string(
        self,
        findings: Sequence[Finding],
        account_id: str | None = None,
        region: str | None = None,
        scan_time: str | None = None,
        execution_summary: ExecutionSummary | None = None,
        indent: int = 2,
    ) -> str:
        """Serialize report directly to a formatted JSON string."""
        report_dict = self.generate_report(
            findings=findings,
            account_id=account_id,
            region=region,
            scan_time=scan_time,
            execution_summary=execution_summary,
        )
        return json.dumps(report_dict, indent=indent)

    def save_report(
        self,
        report_data: dict[str, Any] | Sequence[Finding],
        file_path: str | Path,
        account_id: str | None = None,
        region: str | None = None,
        execution_summary: ExecutionSummary | None = None,
        indent: int = 2,
    ) -> Path:
        """
        Save the JSON report to the specified file path.

        Args:
            report_data: Either a pre-generated report dict or a sequence of Finding objects.
            file_path: Destination file path.
            account_id: Optional account ID (used if report_data is sequence of findings).
            region: Optional region (used if report_data is sequence of findings).
            execution_summary: Optional execution summary (used if report_data is findings).
            indent: JSON indentation spacing.

        Returns:
            Resolved Path of the saved report file.

        Raises:
            ReportFileError: If file writing or directory creation fails.
        """
        target_path = Path(file_path).resolve()

        if isinstance(report_data, dict):
            final_report = report_data
        else:
            final_report = self.generate_report(
                findings=report_data,
                account_id=account_id,
                region=region,
                execution_summary=execution_summary,
            )

        try:
            target_path.parent.mkdir(parents=True, exist_ok=True)
            with open(target_path, "w", encoding="utf-8") as file:
                json.dump(final_report, file, indent=indent)
        except (OSError, PermissionError) as exc:
            raise ReportFileError(
                f"Failed to write JSON report to '{target_path}': {exc}"
            ) from exc

        return target_path
