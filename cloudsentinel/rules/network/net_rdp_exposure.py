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
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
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

        unassessed_items: list[str] = []

        cat_status = collected_data.get("category_status", {}).get("security_groups")
        if cat_status == "PARTIAL":
            unassessed_items.append("category:security_groups:partial_collection")

        for idx, sg in enumerate(security_groups):
            if not isinstance(sg, dict):
                unassessed_items.append(f"security_group:index_{idx}:non_dict_entry")
                continue

            sg_id = str(sg.get("group_id") or "Unknown")
            sg_name = str(sg.get("group_name") or "Unknown")
            vpc_id = str(sg.get("vpc_id") or "Unknown")

            if not sg.get("group_id"):
                unassessed_items.append(f"security_group:index_{idx}:missing_group_id")

            raw_rules = sg.get("inbound_rules")
            if raw_rules is None:
                if "inbound_rules" not in sg:
                    inbound_rules: list[Any] = []
                else:
                    unassessed_items.append(f"security_group:{sg_id}:rules_null_container")
                    continue
            elif isinstance(raw_rules, list):
                inbound_rules = raw_rules
            else:
                unassessed_items.append(f"security_group:{sg_id}:rules_not_list")
                continue

            violating_rules: list[dict[str, Any]] = []

            for r_idx, rule in enumerate(inbound_rules):
                if not isinstance(rule, dict):
                    unassessed_items.append(f"security_group:{sg_id}:rule_index_{r_idx}:non_dict_entry")
                    continue

                protocol = rule.get("protocol")
                from_port = rule.get("from_port")
                to_port = rule.get("to_port")

                raw_v4 = rule.get("ipv4_cidrs")
                if raw_v4 is None:
                    if "ipv4_cidrs" in rule:
                        unassessed_items.append(f"security_group:{sg_id}:rule_index_{r_idx}:ipv4_cidrs_null")
                    ipv4_cidrs: list[str] = []
                elif isinstance(raw_v4, list):
                    ipv4_cidrs = []
                    for c in raw_v4:
                        if isinstance(c, str):
                            ipv4_cidrs.append(c)
                        else:
                            unassessed_items.append(f"security_group:{sg_id}:rule_index_{r_idx}:cidr_invalid_element")
                else:
                    unassessed_items.append(f"security_group:{sg_id}:rule_index_{r_idx}:ipv4_cidrs_not_list")
                    ipv4_cidrs = []

                raw_v6 = rule.get("ipv6_cidrs")
                if raw_v6 is None:
                    if "ipv6_cidrs" in rule:
                        unassessed_items.append(f"security_group:{sg_id}:rule_index_{r_idx}:ipv6_cidrs_null")
                    ipv6_cidrs: list[str] = []
                elif isinstance(raw_v6, list):
                    ipv6_cidrs = []
                    for c in raw_v6:
                        if isinstance(c, str):
                            ipv6_cidrs.append(c)
                        else:
                            unassessed_items.append(f"security_group:{sg_id}:rule_index_{r_idx}:cidr_invalid_element")
                else:
                    unassessed_items.append(f"security_group:{sg_id}:rule_index_{r_idx}:ipv6_cidrs_not_list")
                    ipv6_cidrs = []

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
                try:
                    fp = int(from_port) if from_port is not None else None
                    tp = int(to_port) if to_port is not None else None
                except (ValueError, TypeError):
                    fp = None
                    tp = None

                covers_rdp = False
                if rule_proto == "-1" and fp is None:
                    covers_rdp = True
                elif fp is not None and tp is not None:
                    if fp <= 3389 <= tp:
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

        if unassessed_items and execution_summary is not None:
            execution_summary.status = ScanStatus.PARTIAL
            diag_msg = (
                f"{self.rule_id}: {len(unassessed_items)} item(s) could not be fully assessed "
                f"(incomplete category, malformed structure, or unresolvable reference): "
                f"{', '.join(unassessed_items[:5])}"
            )
            execution_summary.errors.append(diag_msg)

        return findings
