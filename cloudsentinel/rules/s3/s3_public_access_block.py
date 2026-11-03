"""
S3-001: Amazon S3 Public Access Block Protection Rule.

Evaluates two distinct assessment outcomes:
1. Effective Protection: Whether the combined account-level and bucket-level settings
   actively prevent public exposure.
2. Bucket-Level CIS Configuration: Whether the bucket itself has all four Block Public Access
   settings enabled for defense-in-depth compliance (CIS AWS Foundations Benchmark v3.0.0 Control 2.1.4).

Scenarios Evaluated:
- Scenario A: Account & bucket both fully configured -> Effective: PROTECTED, CIS: COMPLIANT (0 findings)
- Scenario B: Account full, bucket missing/partial -> Effective: PROTECTED, CIS: NON_COMPLIANT (1 LOW finding)
- Scenario C: Account missing/partial, bucket full -> Effective: PROTECTED, CIS: COMPLIANT (0 findings)
- Scenario D: Neither account nor bucket fully configured -> Effective: UNPROTECTED, CIS: NON_COMPLIANT (1 HIGH finding)
- Scenario E: Account AccessDenied:
    - E1: If bucket fully configured -> Effective: PROTECTED, CIS: COMPLIANT (0 findings, limitation recorded)
    - E2: If bucket incomplete -> Effective: INDETERMINATE, CIS: NON_COMPLIANT (1 MEDIUM finding, scan marked PARTIAL)
"""

from __future__ import annotations

from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class S3PublicAccessBlockRule(BaseRule):
    """Evaluates effective Public Access Block protection and bucket-level CIS configuration."""

    rule_id = "S3-001"
    title = "Effective S3 Block Public Access Protection Incomplete"
    service = "s3"
    severity = Severity.HIGH
    description = (
        "Effective S3 Block Public Access protection is incomplete across account and bucket scopes. "
        "One or more preventive public-access controls are disabled, increasing the risk of accidental exposure "
        "if a bucket policy or ACL is misconfigured. Note: This finding represents a preventive configuration risk; "
        "it does not independently prove that the bucket is actively publicly accessible."
    )
    remediation = (
        "Enable all four Public Access Block settings either globally at the account level "
        "via AWS S3 Control ('aws s3control put-public-access-block --account-id <ACCOUNT_ID> ...') "
        "or at the bucket level ('aws s3api put-public-access-block --bucket <BUCKET_NAME> ...')."
    )
    cis_id = "CIS 2.1.4"

    PAB_KEYS = (
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate effective protection and bucket-level CIS compliance for each S3 bucket.

        Args:
            collected_data: Dict returned by S3Collector containing:
                - 'account_level_public_access_block': Account-wide PAB status & config
                - 'buckets': List of individual bucket configs
            execution_summary: Optional ExecutionSummary tracking check execution stats and partial status.

        Returns:
            List of Finding objects for any buckets with effective exposure or bucket-level CIS gaps.
        """
        findings: list[Finding] = []
        has_indeterminate_limitation = False

        # --- Defensive Parsing: Validate collected_data ---
        if not isinstance(collected_data, dict):
            if execution_summary is not None:
                err_msg = "S3-001: Collected data is missing or malformed (expected dictionary)."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
                execution_summary.total_checks += 1
                execution_summary.failed_checks += 1
            return []

        # --- Defensive Parsing: Validate account_level_public_access_block ---
        account_pab = collected_data.get("account_level_public_access_block")
        if not isinstance(account_pab, dict):
            if execution_summary is not None:
                err_msg = "S3-001: Account-level Public Access Block metadata is missing or malformed."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
                execution_summary.total_checks += 1
                execution_summary.failed_checks += 1
            return []

        # --- Defensive Parsing: Validate buckets list ---
        raw_buckets = collected_data.get("buckets")
        if not isinstance(raw_buckets, list):
            if execution_summary is not None:
                err_msg = "S3-001: Bucket list metadata is missing or malformed."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
                execution_summary.total_checks += 1
                execution_summary.failed_checks += 1
            return []

        # 1. Inspect Account-Level Public Access Block
        account_status = account_pab.get("status")
        raw_account_config = account_pab.get("config")
        account_config = raw_account_config if isinstance(raw_account_config, dict) else {}

        account_all_enabled = (
            account_status == "CONFIGURED"
            and all(account_config.get(key, False) for key in self.PAB_KEYS)
        )

        # 2. Evaluate Individual Buckets
        for bucket in raw_buckets:
            if not isinstance(bucket, dict):
                has_indeterminate_limitation = True
                if execution_summary is not None:
                    err_msg = "S3-001: Bucket metadata entry is malformed (expected dictionary)."
                    if err_msg not in execution_summary.errors:
                        execution_summary.errors.append(err_msg)
                continue

            bucket_name = bucket.get("name", "UNKNOWN_BUCKET")
            resource_arn = bucket.get("arn", f"arn:aws:s3:::{bucket_name}")
            bucket_pab = bucket.get("public_access_block")
            if not isinstance(bucket_pab, dict):
                has_indeterminate_limitation = True
                if execution_summary is not None:
                    err_msg = f"S3-001: Public Access Block data for bucket '{bucket_name}' is missing or malformed."
                    if err_msg not in execution_summary.errors:
                        execution_summary.errors.append(err_msg)
                continue

            bucket_status = bucket_pab.get("status")
            raw_bucket_config = bucket_pab.get("config")
            bucket_config = raw_bucket_config if isinstance(raw_bucket_config, dict) else {}

            # Distinguish AccessDenied/Error on bucket level from unconfigured
            if bucket_status in ("ACCESS_DENIED", "ERROR"):
                continue

            # Evaluate bucket-level CIS compliance
            bucket_cis_compliant = (
                bucket_status == "CONFIGURED"
                and all(bucket_config.get(key, False) for key in self.PAB_KEYS)
            )

            # --- Scenario A & Scenario C & Scenario E1: Bucket is fully configured at bucket level ---
            if bucket_cis_compliant:
                # Effective protection: PROTECTED (via bucket settings alone or both)
                # Bucket-level CIS: COMPLIANT
                # If account query had AccessDenied (Scenario E1), preserve evidence that account was not assessed
                if account_status == "ACCESS_DENIED" and execution_summary is not None:
                    limitation_msg = (
                        f"S3-001: Account-level Public Access Block was not assessed (AccessDenied). "
                        f"Protection for bucket '{bucket_name}' was verified through bucket-level settings alone."
                    )
                    if limitation_msg not in execution_summary.errors:
                        execution_summary.errors.append(limitation_msg)
                continue

            # --- Bucket is NOT fully configured at bucket level below this point ---

            # --- Scenario B: Account full, but bucket missing or partial ---
            if account_all_enabled:
                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        title_override="S3 Bucket Block Public Access Disabled at Bucket Level",
                        severity_override=Severity.LOW,
                        description_override=(
                            "The S3 bucket does not have all four Block Public Access flags enabled at the bucket level. "
                            "While effective protection is currently enforced by account-level settings, "
                            "enabling bucket-level settings is required for defense-in-depth and CIS 2.1.4 compliance."
                        ),
                        evidence={
                            "bucket_name": bucket_name,
                            "effective_protection": "PROTECTED",
                            "bucket_level_cis_compliant": False,
                            "protection_source": "ACCOUNT_OVERRIDE",
                            "account_level_protection": {
                                "status": "CONFIGURED",
                                "config": account_config,
                            },
                            "bucket_level_protection": {
                                "status": bucket_status,
                                "config": bucket_config if bucket_status == "CONFIGURED" else None,
                            },
                            "details": (
                                "Bucket is effectively protected against public access by account-wide Block Public Access settings. "
                                "However, bucket-level settings are missing or partial, failing the CIS benchmark recommendation "
                                "for defense-in-depth bucket-level configuration."
                            ),
                        },
                        remediation_override=(
                            f"Enable all four Public Access Block settings directly on '{bucket_name}' for defense-in-depth: "
                            f"aws s3api put-public-access-block --bucket {bucket_name} "
                            f"--public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,"
                            f"BlockPublicPolicy=true,RestrictPublicBuckets=true"
                        ),
                    )
                )
                continue

            # --- Scenario E2: Account AccessDenied, bucket incomplete ---
            if account_status == "ACCESS_DENIED":
                has_indeterminate_limitation = True
                if execution_summary is not None:
                    failure_msg = (
                        f"S3-001: Account-level Public Access Block query returned AccessDenied for bucket '{bucket_name}'; "
                        "effective protection is INDETERMINATE."
                    )
                    if failure_msg not in execution_summary.errors:
                        execution_summary.errors.append(failure_msg)

                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        title_override="S3 Public Access Block Effective Protection Indeterminate",
                        severity_override=Severity.MEDIUM,
                        description_override=(
                            "Effective Public Access Block protection could not be verified because the account-level "
                            "settings query returned AccessDenied, and bucket-level settings alone do not establish full protection."
                        ),
                        evidence={
                            "bucket_name": bucket_name,
                            "effective_protection": "INDETERMINATE",
                            "bucket_level_cis_compliant": False,
                            "account_level_protection": {"status": "ACCESS_DENIED", "config": None},
                            "bucket_level_protection": {
                                "status": bucket_status,
                                "config": bucket_config if bucket_status == "CONFIGURED" else None,
                            },
                            "assessment_limitation": (
                                "Account-level Public Access Block query returned AccessDenied. "
                                "Because bucket-level settings are incomplete and account-level settings are unknown, "
                                "effective protection cannot be determined."
                            ),
                        },
                        remediation_override=(
                            f"Ensure the auditing identity has 's3control:GetPublicAccessBlock' permissions, "
                            f"or enable all four settings directly on '{bucket_name}': "
                            f"aws s3api put-public-access-block --bucket {bucket_name} "
                            f"--public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,"
                            f"BlockPublicPolicy=true,RestrictPublicBuckets=true"
                        ),
                    )
                )
                continue

            # --- Scenario D: Neither account nor bucket provides full protection ---
            disabled_settings = [
                key for key in self.PAB_KEYS
                if not (account_config.get(key, False) or bucket_config.get(key, False))
            ]

            findings.append(
                self.build_finding(
                    resource_id=resource_arn,
                    title_override="Effective S3 Block Public Access Protection Incomplete",
                    severity_override=Severity.HIGH,
                    description_override=(
                        "Effective S3 Block Public Access protection is incomplete across account and bucket scopes. "
                        "One or more preventive public-access controls are disabled, increasing the risk of accidental exposure "
                        "if a bucket policy or ACL is misconfigured. Note: This finding represents a preventive configuration risk; "
                        "it does not independently prove that the bucket is actively publicly accessible."
                    ),
                    evidence={
                        "bucket_name": bucket_name,
                        "effective_protection": "UNPROTECTED",
                        "bucket_level_cis_compliant": False,
                        "risk_type": "PREVENTIVE_CONTROL_GAP",
                        "account_level_protection": {
                            "status": account_status,
                            "config": account_config if account_status == "CONFIGURED" else None,
                        },
                        "bucket_level_protection": {
                            "status": bucket_status,
                            "config": bucket_config if bucket_status == "CONFIGURED" else None,
                        },
                        "disabled_effective_settings": disabled_settings,
                        "details": (
                            "Effective Block Public Access protection is incomplete. "
                            f"The following protections are disabled at both account and bucket levels: {', '.join(disabled_settings)}. "
                            "Note: Missing Block Public Access settings represent a preventive control gap; they do not independently "
                            "prove that the bucket is actively publicly accessible (which requires a permissive bucket policy or public ACL)."
                        ),
                    },
                    remediation_override=(
                        f"Enable all four Public Access Block settings on '{bucket_name}' or at the account level: "
                        f"aws s3api put-public-access-block --bucket {bucket_name} "
                        f"--public-access-block-configuration BlockPublicAcls=true,IgnorePublicAcls=true,"
                        f"BlockPublicPolicy=true,RestrictPublicBuckets=true"
                    ),
                )
            )

        # 3. Execution Summary Accounting (Recorded Once for the Entire Rule Execution)
        if execution_summary is not None:
            if has_indeterminate_limitation:
                execution_summary.status = ScanStatus.PARTIAL
                execution_summary.total_checks += 1
                execution_summary.failed_checks += 1
            else:
                execution_summary.add_success()

        return findings
