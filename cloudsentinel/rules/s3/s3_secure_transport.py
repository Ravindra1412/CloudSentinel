"""
S3-003: S3 Bucket Secure Transport (HTTPS) Enforcement Rule.

Checks whether an S3 bucket explicitly enforces in-transit encryption (HTTPS/TLS)
via a bucket policy statement denying requests when aws:SecureTransport is false.
"""

from __future__ import annotations

from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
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

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate secure transport policy enforcement for each collected S3 bucket.

        Args:
            collected_data: Dict returned by S3Collector containing 'buckets' list.
            execution_summary: Optional ExecutionSummary tracking check execution stats and status.

        Returns:
            List of Finding objects for buckets lacking explicit HTTPS policy enforcement.
        """
        findings: list[Finding] = []
        has_operational_limitation = False

        buckets = collected_data.get("buckets", []) if isinstance(collected_data, dict) else []

        for bucket in buckets:
            if not isinstance(bucket, dict):
                continue

            bucket_name = bucket.get("name", "UNKNOWN_BUCKET")
            resource_arn = bucket.get("arn", f"arn:aws:s3:::{bucket_name}")
            policy_info = bucket.get("policy")
            if not isinstance(policy_info, dict):
                policy_info = {}
            status = policy_info.get("status")

            # 1. Distinguish AccessDenied and Error from unconfigured
            if status in ("ACCESS_DENIED", "ERROR"):
                if execution_summary is not None:
                    has_operational_limitation = True
                    limitation_msg = (
                        f"S3-003: Bucket policy for '{bucket_name}' could not be retrieved ({status}). "
                        "Secure transport enforcement remains unassessed for this bucket."
                    )
                    if limitation_msg not in execution_summary.errors:
                        execution_summary.errors.append(limitation_msg)
                    execution_summary.status = ScanStatus.PARTIAL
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
            doc = policy_info.get("document")
            if not isinstance(doc, dict):
                doc = {}

            raw_statements = doc.get("Statement", [])
            if isinstance(raw_statements, dict):
                statements = [raw_statements]
            elif isinstance(raw_statements, list):
                statements = raw_statements
            else:
                statements = []

            enforces_secure_transport = self._check_secure_transport_statement(
                statements, bucket_name
            )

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

        if execution_summary is not None:
            if has_operational_limitation:
                execution_summary.status = ScanStatus.PARTIAL
                execution_summary.total_checks += 1
                execution_summary.failed_checks += 1
            else:
                execution_summary.add_success()

        return findings

    def _is_wildcard_principal(self, principal: Any) -> bool:
        """
        Check if principal represents a full wildcard (* or {'AWS': '*'}).

        Supports string '*', {'AWS': '*'}, {'AWS': ['*']}, and single-item lists
        containing a valid wildcard. Rejects restricted principals and empty values.
        """
        if principal == "*":
            return True
        if isinstance(principal, list):
            return len(principal) == 1 and self._is_wildcard_principal(principal[0])
        if isinstance(principal, dict):
            aws_keys = [k for k in principal.keys() if str(k).upper() == "AWS"]
            if len(aws_keys) == 1 and len(principal) == 1:
                aws_val = principal[aws_keys[0]]
                if aws_val == "*":
                    return True
                if isinstance(aws_val, list) and len(aws_val) == 1 and aws_val[0] == "*":
                    return True
        return False

    def _is_action_sufficient(self, stmt: dict[str, Any]) -> bool:
        """
        Verify that statement actions provide broad S3 coverage ('s3:*' or '*').

        Rejects NotAction, specific action combinations (e.g. GetObject + PutObject),
        single-operation actions, and unrelated actions.
        """
        if "NotAction" in stmt:
            return False

        action_raw = stmt.get("Action")
        if not action_raw:
            return False

        if isinstance(action_raw, str):
            if not action_raw.strip():
                return False
            actions = [action_raw.strip().lower()]
        elif isinstance(action_raw, list):
            if not action_raw:
                return False
            if not all(isinstance(a, str) and a.strip() for a in action_raw):
                return False
            actions = [a.strip().lower() for a in action_raw]
        else:
            return False

        if "*" in actions or "s3:*" in actions:
            return True

        return False

    def _is_resource_sufficient(self, stmt: dict[str, Any], bucket_name: str) -> bool:
        """
        Verify that statement resources cover both the bucket and its objects.

        Accepts '*' or a collection containing BOTH the exact bucket ARN
        ('arn:aws:s3:::<bucket_name>') and object ARN ('arn:aws:s3:::<bucket_name>/*').
        Rejects object ARN alone, bucket ARN alone, foreign buckets, and subprefixes.
        """
        if "NotResource" in stmt:
            return False

        resource_raw = stmt.get("Resource")
        if not resource_raw:
            return False

        if isinstance(resource_raw, str):
            if not resource_raw.strip():
                return False
            resources = [resource_raw.strip()]
        elif isinstance(resource_raw, list):
            if not resource_raw:
                return False
            if not all(isinstance(r, str) and r.strip() for r in resource_raw):
                return False
            resources = [r.strip() for r in resource_raw]
        else:
            return False

        # Wildcard '*' universally covers both bucket and object resources
        if any(res == "*" for res in resources):
            return True

        target_bucket_arn = f"arn:aws:s3:::{bucket_name}".lower()
        target_obj_arn = f"arn:aws:s3:::{bucket_name}/*".lower()

        normalized_resources = {res.lower() for res in resources}

        return target_bucket_arn in normalized_resources and target_obj_arn in normalized_resources

    def _is_condition_sufficient(self, stmt: dict[str, Any]) -> bool:
        """
        Verify statement Condition enforces aws:SecureTransport == false without narrowing conditions.

        Supports 'Bool' and 'BoolIfExists'. Recognizes boolean False and string 'false' (case-insensitive).
        Rejects additional condition operators or keys (which create logical AND bypasses in Deny).
        """
        condition = stmt.get("Condition")
        if not isinstance(condition, dict) or not condition:
            return False

        # Condition block must contain ONLY the Bool or BoolIfExists operator
        if len(condition) != 1:
            return False

        op_name = next(iter(condition.keys()))
        if str(op_name).lower() not in ("bool", "boolifexists"):
            return False

        op_dict = condition[op_name]
        if not isinstance(op_dict, dict) or not op_dict:
            return False

        # Operator dict must contain ONLY aws:SecureTransport
        if len(op_dict) != 1:
            return False

        cond_key = next(iter(op_dict.keys()))
        if str(cond_key).lower() != "aws:securetransport":
            return False

        val = op_dict[cond_key]
        if val is False:
            return True
        if isinstance(val, str) and val.strip().lower() == "false":
            return True

        return False

    def _is_enforcing_statement(self, stmt: dict[str, Any], bucket_name: str) -> bool:
        """Check if an individual policy statement enforces HTTPS via Deny on insecure transport."""
        if not isinstance(stmt, dict):
            return False

        if stmt.get("Effect") != "Deny":
            return False

        if "NotPrincipal" in stmt or not self._is_wildcard_principal(stmt.get("Principal")):
            return False

        if not self._is_action_sufficient(stmt):
            return False

        if not self._is_resource_sufficient(stmt, bucket_name):
            return False

        if not self._is_condition_sufficient(stmt):
            return False

        return True

    def _check_secure_transport_statement(
        self, statements: list[dict[str, Any]], bucket_name: str
    ) -> bool:
        """Inspect policy statements for an explicit Deny on aws:SecureTransport == false."""
        for stmt in statements:
            if self._is_enforcing_statement(stmt, bucket_name):
                return True

        return False
