"""
NET-007: Security Group Unrestricted Outbound Egress Rule.

Evaluates whether Security Groups contain outbound rules permitting unrestricted internet
egress (0.0.0.0/0 or ::/0) across all protocols or ports.

In high-security, defense-in-depth, or regulated environments (e.g., PCI-DSS, egress filtering),
unrestricted outbound internet access increases the risk of command-and-control (C2) beaconing,
malware downloads, and unauthorized data exfiltration.

STATEFUL FIREWALL CONTEXT:
    AWS Security Groups are stateful firewalls. When an inbound connection is permitted,
    return response traffic is automatically allowed regardless of outbound rules. Therefore,
    restricting outbound rules does not block responses to authorized inbound traffic.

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


class NetworkUnrestrictedEgressRule(BaseRule):
    """Informational check identifying Security Groups with unrestricted outbound internet egress."""

    rule_id = "NET-007"
    title = "Security Group Configured with Unrestricted Outbound Egress"
    service = "ec2"
    severity = Severity.INFO
    cis_id = None
    description = (
        "Security Group contains an outbound rule permitting unrestricted egress (0.0.0.0/0 or ::/0) "
        "across all protocols or all ports. In high-security, regulated, or egress-filtering environments, "
        "unrestricted outbound access increases the risk of command-and-control communication and data exfiltration."
    )
    remediation = (
        "Review outbound security group rules and restrict egress to necessary destination CIDRs, "
        "VPC endpoints, or specific ports required for business operation. Note: Security Groups are "
        "stateful, so restricting outbound rules will not break response traffic to established inbound connections."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate outbound rules across all collected Security Groups for unrestricted egress.

        Args:
            collected_data: Dict returned by NetworkCollector.
            execution_summary: Optional ExecutionSummary to track check status and errors.

        Returns:
            List of Finding objects for any Security Groups permitting unrestricted egress.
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
            outbound_rules = sg.get("outbound_rules") or []

            violating_rules: list[dict[str, Any]] = []

            for rule in outbound_rules:
                protocol = rule.get("protocol")
                from_port = rule.get("from_port")
                to_port = rule.get("to_port")
                ipv4_cidrs = rule.get("ipv4_cidrs") or []
                ipv6_cidrs = rule.get("ipv6_cidrs") or []

                # Canonicalize protocol defensively
                proto_str = str(protocol).lower().strip() if protocol is not None else "-1"
                if proto_str in ("-1", "all", "any"):
                    rule_proto = "-1"
                elif proto_str in ("6", "tcp"):
                    rule_proto = "6"
                elif proto_str in ("17", "udp"):
                    rule_proto = "17"
                else:
                    rule_proto = proto_str

                # Condition: All traffic protocol (-1) OR port range covering all ports
                is_all_egress = False
                if rule_proto == "-1":
                    is_all_egress = True
                elif from_port in (0, 1) and to_port == 65535:
                    is_all_egress = True

                if not is_all_egress:
                    continue

                # Public CIDR check: 0.0.0.0/0 or ::/0
                public_destinations: list[str] = []
                if "0.0.0.0/0" in ipv4_cidrs:
                    public_destinations.append("0.0.0.0/0")
                if "::/0" in ipv6_cidrs:
                    public_destinations.append("::/0")

                if public_destinations:
                    violating_rules.append({
                        "protocol": rule_proto,
                        "from_port": from_port,
                        "to_port": to_port,
                        "unrestricted_destinations": public_destinations,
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
                                f"Security Group '{sg_name}' ({sg_id}) in VPC '{vpc_id}' permits unrestricted "
                                f"outbound egress across all protocols or ports across {len(violating_rules)} rule(s)."
                            ),
                        },
                        remediation_override=(
                            f"Review outbound rules for Security Group '{sg_name}' ({sg_id}) and restrict "
                            f"egress destinations where required by organizational security policy."
                        ),
                    )
                )

        if execution_summary is not None:
            execution_summary.add_success()

        return findings
