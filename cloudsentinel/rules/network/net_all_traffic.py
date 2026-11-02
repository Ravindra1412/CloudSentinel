"""
NET-003: Security Group Unrestricted Inbound Traffic Rule.

Evaluates whether Security Groups allow unrestricted public ingress (0.0.0.0/0 or ::/0)
across all protocols (protocol -1) or complete transport port ranges (0-65535 or 1-65535).

Permitting all protocols or the entire port spectrum from public internet sources effectively
disables the firewall perimeter, leaving all hosted services and unhardened ports exposed.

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


class NetworkAllTrafficRule(BaseRule):
    """Evaluates whether Security Groups permit public internet ingress across all protocols or ports."""

    rule_id = "NET-003"
    title = "Security Group Allows Unrestricted Inbound Traffic"
    service = "ec2"
    severity = Severity.HIGH
    cis_id = None  # Aligns with NIST SP 800-53 SC-7 Boundary Protection
    description = (
        "Security Group contains an inbound rule permitting unrestricted access (0.0.0.0/0 or ::/0) "
        "across all protocols (protocol -1) or complete port ranges (0-65535 or 1-65535). Opening all protocols or ports "
        "completely disables firewall perimeter protection for associated instances."
    )
    remediation = (
        "Remove unrestricted all-traffic or full-port-range rules and replace them with least-privilege "
        "rules specifying only required protocols, specific service ports, and restricted source IP ranges."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate inbound rules across all collected Security Groups for unrestricted all-traffic ingress.

        Args:
            collected_data: Dict returned by NetworkCollector.
            execution_summary: Optional ExecutionSummary to track check status and errors.

        Returns:
            List of Finding objects for any Security Groups allowing all traffic publicly.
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

                # Determine accurate traffic scope and dynamic port range
                traffic_scope: str | None = None
                port_range_str: str | None = None

                if rule_proto == "-1":
                    traffic_scope = "all_protocols"
                elif rule_proto == "6" and from_port in (0, 1) and to_port == 65535:
                    traffic_scope = "all_tcp_ports"
                    port_range_str = f"{from_port}-{to_port}"
                elif rule_proto == "17" and from_port in (0, 1) and to_port == 65535:
                    traffic_scope = "all_udp_ports"
                    port_range_str = f"{from_port}-{to_port}"

                if traffic_scope is None:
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
                        "port_range": port_range_str,
                        "traffic_scope": traffic_scope,
                        "unrestricted_cidrs": public_sources,
                    })

            if violating_rules:
                scopes = {r["traffic_scope"] for r in violating_rules}
                if scopes == {"all_protocols"}:
                    title = "Security Group Allows Unrestricted Inbound Traffic Across All Protocols"
                    description = (
                        "Security Group contains an inbound rule permitting completely unrestricted access "
                        "(0.0.0.0/0 or ::/0) across all IP protocols (protocol -1). Opening all protocols "
                        "completely disables firewall perimeter protection for associated instances."
                    )
                    details = (
                        f"Security Group '{sg_name}' ({sg_id}) in VPC '{vpc_id}' allows unrestricted "
                        f"public ingress across all IP protocols across {len(violating_rules)} rule(s)."
                    )
                    remediation = (
                        f"Revoke all-protocol ingress rules in Security Group '{sg_name}' ({sg_id}): "
                        f"aws ec2 revoke-security-group-ingress --group-id {sg_id} --protocol -1 --cidr 0.0.0.0/0"
                    )
                elif scopes == {"all_tcp_ports"}:
                    tcp_ranges = sorted({r["port_range"] for r in violating_rules if r["port_range"]})
                    range_label = ", ".join(tcp_ranges) if tcp_ranges else "0-65535"
                    title = f"Security Group Allows Unrestricted Inbound Traffic to All TCP Ports ({range_label})"
                    description = (
                        f"Security Group contains an inbound rule permitting unrestricted access (0.0.0.0/0 or ::/0) "
                        f"across the complete TCP port spectrum ({range_label}). Opening all TCP ports exposes all hosted "
                        f"TCP services and unhardened ports to the public internet."
                    )
                    details = (
                        f"Security Group '{sg_name}' ({sg_id}) in VPC '{vpc_id}' allows unrestricted "
                        f"public ingress to all TCP ports ({range_label}) across {len(violating_rules)} rule(s)."
                    )
                    remediation = (
                        f"Revoke all-TCP-port ingress rules in Security Group '{sg_name}' ({sg_id}): "
                        f"aws ec2 revoke-security-group-ingress --group-id {sg_id} --protocol tcp --port {range_label} --cidr 0.0.0.0/0"
                    )
                elif scopes == {"all_udp_ports"}:
                    udp_ranges = sorted({r["port_range"] for r in violating_rules if r["port_range"]})
                    range_label = ", ".join(udp_ranges) if udp_ranges else "0-65535"
                    title = f"Security Group Allows Unrestricted Inbound Traffic to All UDP Ports ({range_label})"
                    description = (
                        f"Security Group contains an inbound rule permitting unrestricted access (0.0.0.0/0 or ::/0) "
                        f"across the complete UDP port spectrum ({range_label}). Opening all UDP ports exposes all hosted "
                        f"UDP services to the public internet."
                    )
                    details = (
                        f"Security Group '{sg_name}' ({sg_id}) in VPC '{vpc_id}' allows unrestricted "
                        f"public ingress to all UDP ports ({range_label}) across {len(violating_rules)} rule(s)."
                    )
                    remediation = (
                        f"Revoke all-UDP-port ingress rules in Security Group '{sg_name}' ({sg_id}): "
                        f"aws ec2 revoke-security-group-ingress --group-id {sg_id} --protocol udp --port {range_label} --cidr 0.0.0.0/0"
                    )
                else:
                    active_labels: list[str] = []
                    for r in violating_rules:
                        if r["traffic_scope"] == "all_protocols":
                            active_labels.append("all IP protocols")
                        elif r["traffic_scope"] == "all_tcp_ports":
                            active_labels.append(f"all TCP ports ({r['port_range']})")
                        elif r["traffic_scope"] == "all_udp_ports":
                            active_labels.append(f"all UDP ports ({r['port_range']})")
                    unique_labels = sorted(set(active_labels))
                    title = "Security Group Allows Unrestricted Inbound Traffic Across Multiple Protocols/Port Ranges"
                    description = (
                        "Security Group contains inbound rules permitting unrestricted public access (0.0.0.0/0 or ::/0) "
                        "across multiple protocols or entire port ranges. Opening entire port ranges or all protocols "
                        "disables network perimeter boundaries."
                    )
                    details = (
                        f"Security Group '{sg_name}' ({sg_id}) in VPC '{vpc_id}' allows unrestricted public "
                        f"ingress across {len(violating_rules)} rule(s): {', '.join(unique_labels)}."
                    )
                    remediation = (
                        f"Review and revoke unrestricted ingress rules in Security Group '{sg_name}' ({sg_id}): "
                        f"aws ec2 describe-security-groups --group-ids {sg_id}"
                    )

                resource_arn = f"arn:aws:ec2:{region}::security-group/{sg_id}"
                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        title_override=title,
                        description_override=description,
                        remediation_override=remediation,
                        evidence={
                            "group_id": sg_id,
                            "group_name": sg_name,
                            "vpc_id": vpc_id,
                            "region": region,
                            "violating_rules": violating_rules,
                            "rule_count": len(violating_rules),
                            "details": details,
                        },
                    )
                )

        if execution_summary is not None:
            execution_summary.add_success()

        return findings
