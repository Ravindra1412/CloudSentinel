"""
NET-002: Security Group Public RDP Ingress Rule.

Evaluates whether Security Groups allow unrestricted public ingress (0.0.0.0/0 or ::/0)
to RDP port TCP 3389.

Exposing Windows Remote Desktop Protocol (RDP) directly to the public internet significantly
increases the attack surface for ransomware attacks, credential brute-forcing, and BlueKeep-style
remote desktop vulnerabilities.

READ-ONLY GUARANTEE:
    This rule performs in-memory evaluation of normalized Security Group data collected
    by NetworkCollector. Zero AWS API calls or mutations are performed.
"""

from __future__ import annotations

from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary
from cloudsentinel.rules.base import BaseRule
from cloudsentinel.rules.network.common import validate_security_groups_evidence


class NetworkRDPExposureRule(BaseRule):
    """Evaluates whether Security Groups permit public internet ingress to RDP port TCP 3389."""

    rule_id = "NET-002"
    title = "Security Group Allows Unrestricted Inbound RDP Access (Port 3389)"
    service = "ec2"
    severity = Severity.HIGH
    cis_id = None  # Part of CIS AWS Foundations Benchmark v1.4.0 Control 5.2
    description = (
        "Security Group contains an inbound rule permitting unrestricted access (0.0.0.0/0 or ::/0) "
        "to RDP port TCP 3389. Exposing Windows Remote Desktop Protocol directly to the public internet "
        "significantly increases the attack surface for ransomware, brute-force exploits, and unauthorized administrative access."
    )
    remediation = (
        "Restrict inbound RDP (port 3389) to specific trusted management IP ranges, VPN gateways, "
        "or AWS Systems Manager Fleet Manager."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate inbound rules across all collected Security Groups for unrestricted RDP ingress.

        Args:
            collected_data: Dict returned by NetworkCollector.
            execution_summary: Optional ExecutionSummary to track check status and errors.

        Returns:
            List of Finding objects for any Security Groups exposing port 3389 publicly.
        """
        findings: list[Finding] = []
        is_valid, security_groups, region = validate_security_groups_evidence(
            self.rule_id, collected_data, execution_summary
        )
        if not is_valid:
            return []

        for sg in security_groups:
            sg_id = sg.get("group_id", "Unknown")
            sg_name = sg.get("group_name", "Unknown")
            vpc_id = sg.get("vpc_id", "Unknown")
            inbound_rules = sg.get("inbound_rules") or []

            violating_rules: list[dict[str, Any]] = []

            for rule in inbound_rules:
                protocol = rule.get("protocol")
                from_port = rule.get("from_port")
                to_port = rule.get("to_port")
                ipv4_cidrs = rule.get("ipv4_cidrs") or []
                ipv6_cidrs = rule.get("ipv6_cidrs") or []

                # Protocol check: Must cover TCP (6) or All (-1)
                proto_str = str(protocol).lower().strip() if protocol is not None else "-1"
                if proto_str in ("6", "tcp"):
                    rule_proto = "6"
                elif proto_str in ("-1", "all", "any"):
                    rule_proto = "-1"
                else:
                    rule_proto = proto_str

                # UDP (17) or ICMP (1) do NOT match RDP TCP 3389
                if rule_proto not in ("6", "-1"):
                    continue

                # Port check: Must cover port 3389
                covers_rdp = False
                if rule_proto == "-1" and from_port is None:
                    covers_rdp = True
                elif from_port is not None and to_port is not None:
                    if from_port <= 3389 <= to_port:
                        covers_rdp = True

                if not covers_rdp:
                    continue

                # Public CIDR check: 0.0.0.0/0 or ::/0
                public_sources: list[str] = []
                if "0.0.0.0/0" in ipv4_cidrs:
                    public_sources.append("0.0.0.0/0")
                if "::/0" in ipv6_cidrs:
                    public_sources.append("::/0")

                if public_sources:
                    violating_rules.append({
                        "protocol": rule_proto,
                        "from_port": from_port,
                        "to_port": to_port,
                        "unrestricted_cidrs": public_sources,
                    })

            if violating_rules:
                resource_arn = f"arn:aws:ec2:{region}::security-group/{sg_id}"
                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        evidence={
                            "group_id": sg_id,
                            "group_name": sg_name,
                            "vpc_id": vpc_id,
                            "region": region,
                            "violating_rules": violating_rules,
                            "rule_count": len(violating_rules),
                            "details": (
                                f"Security Group '{sg_name}' ({sg_id}) in VPC '{vpc_id}' allows unrestricted "
                                f"public ingress to RDP port TCP 3389 across {len(violating_rules)} rule(s)."
                            ),
                        },
                        remediation_override=(
                            f"Restrict or remove inbound RDP port 3389 rules in Security Group '{sg_name}' ({sg_id}): "
                            f"aws ec2 revoke-security-group-ingress --group-id {sg_id} --protocol tcp --port 3389 --cidr 0.0.0.0/0"
                        ),
                    )
                )

        if execution_summary is not None:
            execution_summary.add_success()

        return findings
