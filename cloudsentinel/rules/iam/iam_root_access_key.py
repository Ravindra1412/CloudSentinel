"""
IAM-002: Root Account Access Key Detected Rule.

Evaluates whether active access keys exist for the AWS root account.
CIS AWS Foundations Benchmark v1.4.0: 1.4.
"""

from typing import Any
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class IAMRootAccessKeyRule(BaseRule):
    """Evaluates whether active access keys exist for the AWS root account."""

    rule_id = "IAM-002"
    title = "Root Account Active Access Key Detected"
    service = "iam"
    severity = Severity.CRITICAL
    cis_id = "1.4"
    description = (
        "An active programmatic access key was detected for the AWS root account. "
        "Root account access keys grant unrestricted, unregulatable API access to all account resources "
        "and cannot be restricted by IAM policies or permission boundaries. CIS 1.4 mandates that "
        "root access keys must not exist under any operational circumstances."
    )
    remediation = (
        "Delete all root account access keys immediately: "
        "1. Sign in to the AWS Management Console as the root user. "
        "2. Navigate to IAM -> Security credentials -> Access keys. "
        "3. Delete any active or inactive root access keys. "
        "4. Transition programmatic tasks to IAM roles or short-lived credentials via AWS STS."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate root access key existence from account summary data.

        Args:
            collected_data: Dict returned by IAMCollector containing 'account_summary'.
            execution_summary: Optional ExecutionSummary tracking scan status and limitations.

        Returns:
            List of Finding objects if root access keys are detected; empty list if clean or unassessed.
        """
        findings: list[Finding] = []
        summary_info = collected_data.get("account_summary", {})
        status = summary_info.get("status")
        data = summary_info.get("data") or {}

        # 1. Handle unassessed / missing / AccessDenied data
        if status != "CONFIGURED" or "AccountAccessKeysPresent" not in data:
            if execution_summary is not None:
                err_detail = summary_info.get("error") or "Account summary data unavailable"
                msg = (
                    f"IAM-002: Root account access key check could not be assessed ({status or 'MISSING'}). "
                    f"Details: {err_detail}"
                )
                if msg not in execution_summary.errors:
                    execution_summary.errors.append(msg)
                execution_summary.status = ScanStatus.PARTIAL
            return []

        # 2. Evaluate root access key indicator
        keys_present = data.get("AccountAccessKeysPresent")
        if keys_present == 1:
            findings.append(
                self.build_finding(
                    resource_id="arn:aws:iam:::root",
                    evidence={
                        "AccountAccessKeysPresent": 1,
                        "root_account": True,
                        "assessment": "Active root account access key detected (AccountAccessKeysPresent = 1)",
                    },
                )
            )

        return findings
