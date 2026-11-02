"""
S3-002: S3 Bucket Explicit Default Encryption Rule.

Checks whether an explicit default server-side encryption configuration is defined
on an S3 bucket.

IMPORTANT AWS CLOUD CONTEXT:
    Since January 5, 2023, Amazon S3 automatically applies SSE-S3 (AES256) encryption
    to all new object uploads at no extra cost, even if no explicit bucket encryption
    configuration is set.

    However, an explicit bucket encryption configuration remains a critical defense-in-depth
    best practice because:
    1. Historical objects uploaded before January 5, 2023 without encryption remain unencrypted.
    2. Buckets lacking explicit configuration do not enforce Customer Managed Keys (SSE-KMS)
       or key rotation standards.
    3. Relying on default platform behavior prevents explicit cryptographic auditing.

    This rule checks for explicit configuration and assigns LOW severity rather than
    inaccurately claiming that new objects are unencrypted.
"""

from typing import Any
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.rules.base import BaseRule


class S3DefaultEncryptionRule(BaseRule):
    """Evaluates whether an S3 bucket has an explicit default encryption configuration defined."""

    rule_id = "S3-002"
    title = "S3 Bucket Default Encryption Not Explicitly Configured"
    service = "s3"
    severity = Severity.LOW
    description = (
        "The S3 bucket lacks an explicit default server-side encryption configuration. "
        "While AWS has automatically applied SSE-S3 (AES256) encryption to new object uploads since January 5, 2023, "
        "buckets without an explicit configuration rely on implicit platform defaults, do not enforce "
        "Customer Managed Keys (SSE-KMS), and may leave legacy objects uploaded prior to 2023 unencrypted."
    )
    remediation = (
        "Explicitly configure default server-side encryption (SSE-S3 or SSE-KMS) via AWS CLI: "
        "aws s3api put-bucket-encryption --bucket <BUCKET_NAME> "
        "--server-side-encryption-configuration '{\"Rules\": [{\"ApplyServerSideEncryptionByDefault\": {\"SSEAlgorithm\": \"AES256\"}}]}'"
    )
    # CIS AWS Foundations Benchmark v3.0.0 removed the default SSE-S3 check following AWS's 2023 automation.
    # We maintain this check as an internal defense-in-depth security best practice.
    cis_id = None

    def evaluate(self, collected_data: dict[str, Any]) -> list[Finding]:
        """
        Evaluate explicit default encryption configuration for each collected S3 bucket.

        Args:
            collected_data: Dict returned by S3Collector containing 'buckets' list.

        Returns:
            List of Finding objects for buckets lacking explicit encryption configuration.
        """
        findings: list[Finding] = []

        for bucket in collected_data.get("buckets", []):
            bucket_name = bucket.get("name", "UNKNOWN_BUCKET")
            resource_arn = bucket.get("arn", f"arn:aws:s3:::{bucket_name}")
            enc_info = bucket.get("encryption", {})
            status = enc_info.get("status")

            # 1. Distinguish AccessDenied from unconfigured
            if status in ("ACCESS_DENIED", "ERROR"):
                continue

            # 2. Missing explicit configuration
            if status == "NOT_CONFIGURED":
                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        evidence={
                            "bucket_name": bucket_name,
                            "explicit_encryption_configured": False,
                            "automatic_encryption_note": (
                                "No explicit ServerSideEncryptionConfiguration was found on the bucket. "
                                "New uploads automatically receive SSE-S3 encryption from AWS since January 5, 2023, "
                                "but explicit bucket-level encryption (such as SSE-KMS) is not configured, "
                                "and historical objects uploaded prior to 2023 may remain unencrypted."
                            ),
                        },
                        remediation_override=(
                            f"Explicitly configure default encryption on '{bucket_name}' via AWS CLI: "
                            f"aws s3api put-bucket-encryption --bucket {bucket_name} "
                            f"--server-side-encryption-configuration '{{\"Rules\": [{{\"ApplyServerSideEncryptionByDefault\": {{\"SSEAlgorithm\": \"AES256\"}}}}]}}'"
                        ),
                    )
                )
                continue

            # 3. Explicitly configured: verify supported algorithms
            rules = enc_info.get("rules", [])
            has_valid_sse = False
            algorithms_found: list[str] = []

            for rule in rules:
                default_enc = rule.get("ApplyServerSideEncryptionByDefault", {})
                algo = default_enc.get("SSEAlgorithm")
                if algo:
                    algorithms_found.append(algo)
                    if algo in ("AES256", "aws:kms", "aws:kms:dsse"):
                        has_valid_sse = True

            if not has_valid_sse:
                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        evidence={
                            "bucket_name": bucket_name,
                            "explicit_encryption_configured": True,
                            "algorithms_found": algorithms_found,
                            "details": (
                                "Bucket has ServerSideEncryptionConfiguration rules, but none specify a "
                                "recognized SSEAlgorithm (AES256, aws:kms, or aws:kms:dsse)."
                            ),
                        },
                        remediation_override=(
                            f"Update default encryption on '{bucket_name}' to specify AES256 or aws:kms: "
                            f"aws s3api put-bucket-encryption --bucket {bucket_name} "
                            f"--server-side-encryption-configuration '{{\"Rules\": [{{\"ApplyServerSideEncryptionByDefault\": {{\"SSEAlgorithm\": \"AES256\"}}}}]}}'"
                        ),
                    )
                )

        return findings
