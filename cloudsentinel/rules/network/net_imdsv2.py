"""
NET-006: EC2 Instance Metadata Service Version 2 (IMDSv2) Enforcement Rule.

Evaluates whether EC2 instances enforce IMDSv2 (HttpTokens set to 'required') or have
the metadata endpoint disabled.

The Instance Metadata Service (IMDS) runs at link-local address 169.254.169.254 and provides
instance identity and temporary IAM role credentials. IMDSv1 uses simple HTTP GET requests
without authentication headers, leaving instances vulnerable to Server-Side Request Forgery
(SSRF) attacks and open reverse proxies that can be tricked into exfiltrating IAM credentials.

IMDSv2 requires session-oriented token authentication (an initial HTTP PUT request with a
valid TTL header to obtain a token, followed by GET requests bearing that token). Enforcing
IMDSv2 substantially reduces the risk of SSRF-based metadata credential theft, though it does
not eliminate all application-layer SSRF vulnerabilities.

READ-ONLY GUARANTEE:
    This rule performs in-memory evaluation of normalized EC2 instance data collected
    by NetworkCollector. Zero AWS API calls or mutations are performed.
"""

from __future__ import annotations

from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule
from cloudsentinel.rules.network.common import validate_instances_evidence


class NetworkIMDSv2Rule(BaseRule):
    """Evaluates whether EC2 instances require IMDSv2 or have IMDS disabled."""

    rule_id = "NET-006"
    title = "EC2 Instance Does Not Enforce IMDSv2"
    service = "ec2"
    severity = Severity.HIGH
    cis_id = None  # IMDSv2 is codified in CIS AWS Foundations Benchmark v2.0.0+ Control 5.5
    description = (
        "EC2 instance allows Instance Metadata Service Version 1 (IMDSv1) or has an unverified "
        "metadata configuration. IMDSv1 permits simple HTTP GET requests without token authentication, "
        "substantially increasing the risk of IAM credential theft via Server-Side Request Forgery (SSRF) "
        "vulnerabilities. Requiring IMDSv2 mandates session-oriented token authentication, significantly "
        "reducing SSRF-based metadata credential theft risk (though it does not eliminate all application-level "
        "SSRF vulnerabilities)."
    )
    remediation = (
        "Configure the instance to require IMDSv2 tokens: "
        "aws ec2 modify-instance-metadata-options --instance-id <instance-id> "
        "--http-tokens required --http-endpoint enabled"
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate metadata options across all collected EC2 instances.

        Args:
            collected_data: Dict returned by NetworkCollector.
            execution_summary: Optional ExecutionSummary tracking check execution stats and status.

        Returns:
            List of Finding objects for any instances not enforcing IMDSv2.
        """
        findings: list[Finding] = []
        is_valid, instances, region = validate_instances_evidence(
            self.rule_id, collected_data, execution_summary
        )
        if not is_valid:
            return []

        unassessed_items: list[str] = []

        cat_status = collected_data.get("category_status", {}).get("instances")
        if cat_status == "PARTIAL":
            unassessed_items.append("category:instances:partial_collection")

        for idx, inst in enumerate(instances):
            # Validate individual resource structure (do not let malformed resources silently pass)
            if not isinstance(inst, dict) or not inst.get("instance_id"):
                unassessed_items.append(f"instances:index_{idx}:malformed_entry")
                continue

            inst_id = str(inst.get("instance_id"))
            vpc_id = str(inst.get("vpc_id") or "unknown")
            subnet_id = str(inst.get("subnet_id") or "unknown")
            state = str(inst.get("state") or "unknown").lower().strip()

            # Terminated instances are permanently shut down and excluded from compliance checks
            if state == "terminated":
                continue

            metadata_options = inst.get("metadata_options")

            # Missing or malformed metadata_options dictionary defaults to IMDSv1 in AWS
            if not isinstance(metadata_options, dict):
                resource_arn = f"arn:aws:ec2:{region}::instance/{inst_id}"
                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        evidence={
                            "instance_id": inst_id,
                            "vpc_id": vpc_id,
                            "subnet_id": subnet_id,
                            "instance_state": state,
                            "http_endpoint": "unknown",
                            "http_tokens": None,
                            "http_put_response_hop_limit": None,
                            "risk": (
                                "Missing metadata configuration. AWS defaults unconfigured instances "
                                "to IMDSv1, permitting tokenless metadata access."
                            ),
                            "security_note": (
                                "Enforcing IMDSv2 requires session-oriented token authentication (PUT requests "
                                "with custom headers), substantially reducing SSRF-based metadata credential "
                                "theft risk (though it does not eliminate all application-level SSRF vulnerabilities)."
                            ),
                            "details": (
                                f"EC2 instance '{inst_id}' ({state}) has missing or malformed metadata_options. "
                                f"AWS defaults unconfigured instances to IMDSv1 (tokenless)."
                            ),
                        },
                        remediation_override=(
                            f"Enforce IMDSv2 on instance '{inst_id}': "
                            f"aws ec2 modify-instance-metadata-options --instance-id {inst_id} "
                            f"--http-tokens required --http-endpoint enabled"
                        ),
                    )
                )
                continue

            http_endpoint = str(metadata_options.get("http_endpoint") or "enabled").lower().strip()
            http_tokens = metadata_options.get("http_tokens")
            tokens_str = str(http_tokens).lower().strip() if http_tokens is not None else "missing"
            hop_limit = metadata_options.get("http_put_response_hop_limit")

            # 1. Endpoint completely disabled: fully compliant (metadata service is turned off)
            if http_endpoint == "disabled":
                continue

            # 2. Endpoint enabled and IMDSv2 required: compliant
            if tokens_str == "required":
                continue

            # 3. Endpoint enabled with tokens optional, missing, null, or unexpected: non-compliant
            resource_arn = f"arn:aws:ec2:{region}::instance/{inst_id}"
            findings.append(
                self.build_finding(
                    resource_id=resource_arn,
                    evidence={
                        "instance_id": inst_id,
                        "vpc_id": vpc_id,
                        "subnet_id": subnet_id,
                        "instance_state": state,
                        "http_endpoint": http_endpoint,
                        "http_tokens": http_tokens,
                        "http_put_response_hop_limit": hop_limit,
                        "risk": (
                            f"IMDSv1 is active (http_tokens='{http_tokens}'). Attackers exploiting "
                            f"Server-Side Request Forgery (SSRF) vulnerabilities can steal IAM role credentials."
                        ),
                        "security_note": (
                            "Enforcing IMDSv2 requires session-oriented token authentication (PUT requests "
                            "with custom headers), substantially reducing SSRF-based metadata credential "
                            "theft risk (though it does not eliminate all application-level SSRF vulnerabilities)."
                        ),
                        "details": (
                            f"EC2 instance '{inst_id}' ({state}) has metadata endpoint '{http_endpoint}' "
                            f"without enforcing IMDSv2 (http_tokens='{http_tokens}')."
                        ),
                    },
                    remediation_override=(
                        f"Enforce IMDSv2 on instance '{inst_id}': "
                        f"aws ec2 modify-instance-metadata-options --instance-id {inst_id} "
                        f"--http-tokens required --http-endpoint enabled"
                    ),
                )
            )

        if unassessed_items and execution_summary is not None:
            execution_summary.status = ScanStatus.PARTIAL
            diag_msg = (
                f"{self.rule_id}: {len(unassessed_items)} item(s) could not be fully assessed "
                f"(incomplete category or malformed instance entry): "
                f"{', '.join(unassessed_items[:5])}"
            )
            execution_summary.errors.append(diag_msg)

        return findings
