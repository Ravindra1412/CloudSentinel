"""
Terminal Reporter for CloudSentinel.

Generates clean, human-readable console reports with scan summaries,
severity breakdowns, execution status, and actionable remediation instructions.
"""

from collections import defaultdict
from typing import Sequence
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus


class TerminalReporter:
    """Formats and prints CloudSentinel security findings to the terminal."""

    # Severity presentation order (highest priority first)
    SEVERITY_ORDER = [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]

    def __init__(self, use_color: bool = False) -> None:
        """
        Initialize TerminalReporter.

        Args:
            use_color: Whether to include ANSI color codes in console output.
        """
        self.use_color = use_color

    def generate_report(
        self,
        findings: Sequence[Finding],
        account_id: str | None = None,
        region: str | None = None,
        execution_summary: ExecutionSummary | None = None,
    ) -> str:
        """
        Generate a structured text report from findings and execution summary.

        Args:
            findings: Sequence of Finding objects.
            account_id: Optional AWS account ID.
            region: Optional AWS region.
            execution_summary: Optional ExecutionSummary tracking check successes/failures.

        Returns:
            Formatted string representation of the report.
        """
        lines: list[str] = []

        # 1. Header
        lines.append("=" * 70)
        lines.append("                  CLOUDSENTINEL SECURITY POSTURE REPORT")
        lines.append("=" * 70)
        lines.append(f"Account ID   : {account_id or 'Not Specified'}")
        lines.append(f"Region       : {region or 'All Configured Regions'}")

        if execution_summary:
            status_label = execution_summary.status.value
            if execution_summary.status == ScanStatus.PARTIAL:
                status_label += " (WARNING: Incomplete scan due to errors/skips)"
            lines.append(f"Scan Status  : {status_label}")
            lines.append(
                f"Checks Total : {execution_summary.total_checks} | "
                f"Successful: {execution_summary.successful_checks} | "
                f"Failed: {execution_summary.failed_checks} | "
                f"Skipped: {execution_summary.skipped_checks}"
            )
        lines.append(f"Findings     : {len(findings)} Finding(s) Detected")
        lines.append("-" * 70)

        # 2. Severity Counts
        counts = self._compute_counts(findings)
        lines.append("SUMMARY BY SEVERITY:")
        counts_summary = (
            f"  [CRITICAL]: {counts[Severity.CRITICAL]}  "
            f"[HIGH]: {counts[Severity.HIGH]}  "
            f"[MEDIUM]: {counts[Severity.MEDIUM]}  "
            f"[LOW]: {counts[Severity.LOW]}  "
            f"[INFO]: {counts[Severity.INFO]}"
        )
        lines.append(counts_summary)
        lines.append("=" * 70)

        # 3. Handle Zero Findings with Accurate Messaging
        if not findings:
            lines.append("")
            if execution_summary and execution_summary.status == ScanStatus.PARTIAL:
                lines.append("[!] NOTICE: No findings detected by completed checks.")
                lines.append(
                    f"    WARNING: Scan was PARTIAL. {execution_summary.failed_checks} check(s) failed "
                    f"and {execution_summary.skipped_checks} check(s) were skipped."
                )
                lines.append("    This AWS account cannot be assumed compliant without full scan coverage.")
            else:
                lines.append("[✓] SUCCESS: No findings detected by completed checks.")
                lines.append("    All completed checks evaluated successfully.")
            lines.append("")

            # Print errors if any exist
            if execution_summary and execution_summary.errors:
                lines.append("SCAN WARNINGS / ERRORS:")
                for err in execution_summary.errors:
                    lines.append(f"  - {err}")
                lines.append("")

            lines.append("=" * 70)
            return "\n".join(lines)

        # 4. Detailed Findings Grouped by Severity
        lines.append("")
        lines.append("DETAILED FINDINGS:")
        lines.append("")

        findings_by_severity = self._group_by_severity(findings)

        for severity in self.SEVERITY_ORDER:
            severity_findings = findings_by_severity.get(severity, [])
            if not severity_findings:
                continue

            lines.append(f"--- [{severity.value}] ({len(severity_findings)}) ---")

            for idx, finding in enumerate(severity_findings, start=1):
                lines.append(f"  {idx}. [{finding.rule_id}] {finding.title}")
                lines.append(f"     Service    : {finding.service.upper()}")
                lines.append(f"     Resource   : {finding.resource_id}")
                if finding.cis_id:
                    lines.append(f"     Benchmark  : {finding.cis_id}")
                lines.append(f"     Description: {finding.description}")
                lines.append(f"     Evidence   : {finding.evidence}")
                lines.append(f"     Remediation: {finding.remediation}")
                lines.append("")

        # 5. Scan Warnings / Errors if any occurred
        if execution_summary and execution_summary.errors:
            lines.append("-" * 70)
            lines.append("SCAN WARNINGS / ERRORS:")
            for err in execution_summary.errors:
                lines.append(f"  - {err}")
            lines.append("")

        lines.append("=" * 70)
        lines.append("End of CloudSentinel Report")
        lines.append("=" * 70)

        return "\n".join(lines)

    def print_report(
        self,
        findings: Sequence[Finding],
        account_id: str | None = None,
        region: str | None = None,
        execution_summary: ExecutionSummary | None = None,
    ) -> None:
        """Print the generated report directly to standard output."""
        print(self.generate_report(findings, account_id=account_id, region=region, execution_summary=execution_summary))

    def _compute_counts(self, findings: Sequence[Finding]) -> dict[Severity, int]:
        """Compute counts of findings per severity level."""
        counts = {sev: 0 for sev in self.SEVERITY_ORDER}
        for finding in findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    def _group_by_severity(self, findings: Sequence[Finding]) -> dict[Severity, list[Finding]]:
        """Group findings into lists keyed by Severity."""
        grouped: dict[Severity, list[Finding]] = defaultdict(list)
        for finding in findings:
            grouped[finding.severity].append(finding)
        return grouped
