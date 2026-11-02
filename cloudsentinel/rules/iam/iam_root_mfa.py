"""
IAM-001: Root Account MFA Enabled Rule.

Evaluates whether Multi-Factor Authentication (MFA) is enabled for the AWS root account.
CIS AWS Foundations Benchmark v1.4.0: 1.5.
"""

from typing import Any
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class IAMRootMFARule(BaseRule):
    """Evaluates whether Multi-Factor Authentication (MFA) is active for the AWS root account."""

    rule_id = "IAM-001"
    title = "Root Account MFA Not Enabled"
    service = "iam"
    severity = Severity.HIGH
    cis_id = "1.5"
    description = (
        "Multi-Factor Authentication (MFA) is not enabled for the AWS root account. "
        "The root account possesses unrestricted administrative privileges across all AWS services, "
        "resources, and billing. Without MFA protection, a single compromised credential exposes "
        "the entire AWS environment to complete unauthorized takeover."
    )
    remediation = (
        "Enable Multi-Factor Authentication (MFA) for the AWS root account immediately: "
        "1. Sign in to the AWS Management Console as the root user. "
        "2. Navigate to IAM -> Security credentials -> Multi-factor authentication (MFA). "
        "3. Click 'Assign MFA device', choose a FIDO2 hardware security key or authenticator application, "
        "and complete device registration."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate root MFA status from account summary data.

        Args:
            collected_data: Dict returned by IAMCollector containing 'account_summary'.
            execution_summary: Optional ExecutionSummary tracking scan status and limitations.

        Returns:
            List of Finding objects if root MFA is disabled; empty list if compliant or unassessed.
        """
        findings: list[Finding] = []
        summary_info = collected_data.get("account_summary", {})
        status = summary_info.get("status")
        data = summary_info.get("data") or {}

        # 1. Handle unassessed / missing / AccessDenied data
        if status != "CONFIGURED" or "AccountMFAEnabled" not in data:
            if execution_summary is not None:
                err_detail = summary_info.get("error") or "Account summary data unavailable"
                msg = (
                    f"IAM-001: Root account MFA check could not be assessed ({status or 'MISSING'}). "
                    f"Details: {err_detail}"
                )
                if msg not in execution_summary.errors:
                    execution_summary.errors.append(msg)
                execution_summary.status = ScanStatus.PARTIAL
            return []

        # 2. Evaluate root MFA indicator
        mfa_enabled = data.get("AccountMFAEnabled")
        if mfa_enabled == 0:
            findings.append(
                self.build_finding(
                    resource_id="arn:aws:iam:::root",
                    evidence={
                        "AccountMFAEnabled": 0,
                        "root_account": True,
                        "assessment": "Root account MFA is disabled (AccountMFAEnabled = 0)",
                    },
                )
            )

        return findings
