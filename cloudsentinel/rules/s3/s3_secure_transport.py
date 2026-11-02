"""
S3-003: S3 Bucket Secure Transport (HTTPS) Enforcement Rule.

Checks whether an S3 bucket explicitly enforces in-transit encryption (HTTPS/TLS)
via a bucket policy statement denying requests when aws:SecureTransport is false.
"""

from typing import Any
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.rules.base import BaseRule


class S3SecureTransportRule(BaseRule):
    """Evaluates whether an S3 bucket policy explicitly enforces HTTPS in-transit encryption."""

    rule_id = "S3-003"
    title = "S3 Bucket Policy Does Not Enforce Secure Transport (HTTPS)"
    service = "s3"
    severity = Severity.MEDIUM
    description = (
        "The S3 bucket policy does not contain an explicit Deny statement for requests where aws:SecureTransport is false. "
        "While AWS service endpoints support TLS, the bucket policy does not enforce in-transit encryption at the policy layer."
    )
    remediation = (
        "Add a Deny statement to the bucket policy enforcing HTTPS: "
        '{"Effect": "Deny", "Principal": "*", "Action": "s3:*", '
        '"Resource": ["arn:aws:s3:::<BUCKET_NAME>", "arn:aws:s3:::<BUCKET_NAME>/*"], '
        '"Condition": {"Bool": {"aws:SecureTransport": "false"}}}'
    )
    cis_id = "CIS 2.1.1"

    def evaluate(self, collected_data: dict[str, Any]) -> list[Finding]:
        """
        Evaluate secure transport policy enforcement for each collected S3 bucket.

        Args:
            collected_data: Dict returned by S3Collector containing 'buckets' list.

        Returns:
            List of Finding objects for buckets lacking explicit HTTPS policy enforcement.
        """
        findings: list[Finding] = []

        for bucket in collected_data.get("buckets", []):
            bucket_name = bucket.get("name", "UNKNOWN_BUCKET")
            resource_arn = bucket.get("arn", f"arn:aws:s3:::{bucket_name}")
            policy_info = bucket.get("policy", {})
            status = policy_info.get("status")

            # 1. Distinguish AccessDenied from unconfigured
            if status in ("ACCESS_DENIED", "ERROR"):
                continue

            # 2. Missing bucket policy entirely
            if status == "NOT_CONFIGURED":
                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        evidence={
                            "bucket_name": bucket_name,
                            "policy_present": False,
                            "enforces_secure_transport_in_policy": False,
                            "details": (
                                "No bucket policy was found on this bucket. "
                                "Therefore, in-transit encryption (HTTPS) is not explicitly enforced at the bucket-policy level."
                            ),
                        },
                        remediation_override=(
                            f"Attach a bucket policy to '{bucket_name}' denying requests where aws:SecureTransport is false."
                        ),
                    )
                )
                continue

            # 3. Policy is configured: inspect statements for explicit Deny on insecure transport
            doc = policy_info.get("document", {})
            statements = doc.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]

            enforces_secure_transport = self._check_secure_transport_statement(statements)

            if not enforces_secure_transport:
                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        evidence={
                            "bucket_name": bucket_name,
                            "policy_present": True,
                            "enforces_secure_transport_in_policy": False,
                            "details": (
                                "Bucket policy exists but does not contain an explicit Deny statement with "
                                "'Effect': 'Deny' and 'Condition': {'Bool': {'aws:SecureTransport': 'false'}}."
                            ),
                        },
                        remediation_override=(
                            f"Update the bucket policy for '{bucket_name}' to include a Deny statement "
                            f"when aws:SecureTransport is false."
                        ),
                    )
                )

        return findings

    def _check_secure_transport_statement(self, statements: list[dict[str, Any]]) -> bool:
        """Inspect policy statements for an explicit Deny on aws:SecureTransport == false."""
        for stmt in statements:
            if not isinstance(stmt, dict):
                continue

            effect = stmt.get("Effect")
            if effect != "Deny":
                continue

            condition = stmt.get("Condition", {})
            if not isinstance(condition, dict):
                continue

            # Check Bool condition
            bool_cond = condition.get("Bool", {})
            if isinstance(bool_cond, dict):
                val = bool_cond.get("aws:SecureTransport")
                if val in (False, "false", "False"):
                    return True

        return False
