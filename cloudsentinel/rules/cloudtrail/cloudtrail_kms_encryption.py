"""
CT-004: CloudTrail KMS Customer-Managed Key Encryption Rule (CIS AWS Foundations Benchmark v1.4.0 Control 3.7).

Evaluates whether CloudTrail log files are encrypted at rest using a Customer-Managed Key (CMK)
managed via AWS Key Management Service (AWS KMS).

Unassessed Limitation Posture:
    If kms:DescribeKey returns AccessDenied or Error, the key's configuration is treated
    as an unassessed limitation and recorded in the scan summary. It is NEVER falsely
    reported as unencrypted.
"""

from __future__ import annotations

from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class CloudTrailKMSEncryptionRule(BaseRule):
    """
    Evaluates CIS 3.7 compliance: CloudTrail log files must be encrypted at rest
    using a Customer-Managed KMS Key (CMK).
    """

    rule_id = "CT-004"
    title = "CloudTrail Not Encrypted with Customer-Managed KMS Key"
    service = "cloudtrail"
    severity = Severity.MEDIUM
    cis_id = "CIS 3.7"
    description = (
        "CloudTrail log files are not encrypted using a Customer-Managed AWS Key Management Service "
        "(KMS) key. Encrypting CloudTrail logs with a customer-managed key ensures granular key policy "
        "access controls, separation of administrative duties, and compliance with data protection requirements."
    )
    remediation = (
        "Configure a customer-managed KMS key for CloudTrail via AWS CLI: "
        "aws cloudtrail update-trail --name <TRAIL_NAME> --kms-key-id <KMS_KEY_ARN_OR_ALIAS>"
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate KMS CMK encryption configuration across all collected trails.

        Args:
            collected_data: Dict returned by CloudTrailCollector containing 'trails'.
            execution_summary: Optional ExecutionSummary tracking check execution stats and limitations.

        Returns:
            List of Finding objects for any trails lacking customer-managed KMS encryption.
        """
        findings: list[Finding] = []
        trails = collected_data.get("trails") or []

        for trail in trails:
            trail_name = trail.get("name", "Unknown")
            trail_arn = trail.get("trail_arn") or f"arn:aws:cloudtrail:::trail/{trail_name}"
            kms_key_id = trail.get("kms_key_id")
            kms_details = trail.get("kms_key_details") or {}
            kms_status = kms_details.get("status")
            key_manager = kms_details.get("key_manager")
            key_state = kms_details.get("key_state")
            status_info = trail.get("status") or {}

            # Case 1: No KMS key configured (relying on default S3 SSE)
            if not kms_key_id or kms_status == "NOT_CONFIGURED":
                findings.append(
                    self.build_finding(
                        resource_id=trail_arn,
                        evidence={
                            "trail_name": trail_name,
                            "trail_arn": trail_arn,
                            "home_region": trail.get("home_region"),
                            "is_multi_region": trail.get("is_multi_region"),
                            "kms_key_id": None,
                            "kms_key_details": kms_details,
                            "is_logging": status_info.get("is_logging"),
                            "trail_status": status_info.get("status"),
                            "details": (
                                f"Trail '{trail_name}' does not have a KMS key configured for log file encryption. "
                                "Logs rely on default S3 server-side encryption without customer key policy controls."
                            ),
                        },
                        remediation_override=(
                            f"Configure a customer-managed KMS key on '{trail_name}' via AWS CLI: "
                            f"aws cloudtrail update-trail --name {trail_name} --kms-key-id <KMS_KEY_ARN_OR_ALIAS>"
                        ),
                    )
                )
                continue

            # Case 2: KMS key is configured, but DescribeKey was AccessDenied or Error
            # Invariant: Never report AccessDenied as unencrypted. Treat as an unassessed limitation.
            if kms_status in ("ACCESS_DENIED", "ERROR"):
                if execution_summary is not None:
                    limitation_msg = (
                        f"CT-004: KMS key '{kms_key_id}' on trail '{trail_name}' could not be inspected "
                        f"due to {kms_status} ({kms_details.get('error')}). Assuming encrypted; "
                        "key manager and state remain unassessed."
                    )
                    if limitation_msg not in execution_summary.errors:
                        execution_summary.errors.append(limitation_msg)
                    execution_summary.status = ScanStatus.PARTIAL
                continue

            # Case 3: KMS key is successfully assessed (status == ASSESSED)
            if key_manager == "AWS":
                findings.append(
                    self.build_finding(
                        resource_id=trail_arn,
                        title_override="CloudTrail Encrypted with AWS-Managed Key Instead of Customer-Managed Key",
                        severity_override=Severity.MEDIUM,
                        description_override=(
                            "CloudTrail log files are encrypted with an AWS-managed KMS key rather than a "
                            "Customer-Managed Key (CMK). CIS 3.7 requires customer-managed keys to ensure "
                            "independent access controls and auditability."
                        ),
                        evidence={
                            "trail_name": trail_name,
                            "trail_arn": trail_arn,
                            "home_region": trail.get("home_region"),
                            "is_multi_region": trail.get("is_multi_region"),
                            "kms_key_id": kms_key_id,
                            "kms_key_details": kms_details,
                            "key_manager": key_manager,
                            "key_state": key_state,
                            "details": (
                                f"Trail '{trail_name}' uses AWS-managed key '{kms_key_id}'. "
                                "CIS 3.7 requires a Customer-Managed Key (KeyManager='CUSTOMER')."
                            ),
                        },
                        remediation_override=(
                            f"Update trail '{trail_name}' to use a customer-managed KMS key: "
                            f"aws cloudtrail update-trail --name {trail_name} --kms-key-id <CUSTOMER_KMS_KEY_ARN>"
                        ),
                    )
                )
                continue

            if key_state and key_state != "Enabled":
                findings.append(
                    self.build_finding(
                        resource_id=trail_arn,
                        title_override="CloudTrail Customer-Managed KMS Key Is Not Enabled",
                        severity_override=Severity.MEDIUM,
                        description_override=(
                            f"The Customer-Managed KMS key configured for CloudTrail is in state '{key_state}', "
                            "which prevents log delivery encryption from functioning normally."
                        ),
                        evidence={
                            "trail_name": trail_name,
                            "trail_arn": trail_arn,
                            "home_region": trail.get("home_region"),
                            "is_multi_region": trail.get("is_multi_region"),
                            "kms_key_id": kms_key_id,
                            "kms_key_details": kms_details,
                            "key_manager": key_manager,
                            "key_state": key_state,
                            "details": (
                                f"Customer-managed KMS key '{kms_key_id}' is in state '{key_state}', "
                                "not 'Enabled'."
                            ),
                        },
                        remediation_override=(
                            f"Enable the KMS key via AWS CLI: aws kms enable-key --key-id {kms_key_id}"
                        ),
                    )
                )
                continue

            # Otherwise: key_manager == "CUSTOMER" and key_state == "Enabled" -> COMPLIANT

        if execution_summary is not None:
            has_kms_limitation = any(
                (t.get("kms_key_details") or {}).get("status") in ("ACCESS_DENIED", "ERROR")
                for t in trails
            )
            if has_kms_limitation:
                execution_summary.status = ScanStatus.PARTIAL
                execution_summary.total_checks += 1
                execution_summary.failed_checks += 1
            else:
                execution_summary.add_success()

        return findings
