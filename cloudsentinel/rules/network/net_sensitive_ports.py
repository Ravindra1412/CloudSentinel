"""
NET-004: Security Group Public Sensitive Service Ports Rule.

Evaluates whether Security Groups allow unrestricted public ingress (0.0.0.0/0 or ::/0)
to known sensitive database, directory, and cluster management service ports.

Exposing backend data stores and management endpoints directly to the public internet presents
critical data breach, unauthenticated access, and remote code execution risks.

NOTE ON EXCLUSIONS:
    - SSH (TCP 22) and RDP (TCP 3389) are dedicated checks evaluated exclusively by
      NET-001 and NET-002 and are excluded from NET-004 to prevent redundant findings.
    - Protocol -1 (all protocols/all traffic) is assessed exclusively by NET-003 to avoid
      synthesizing misleading service-specific findings for every port in this registry.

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

# Sensitive service port registry: port -> (service_name, supported_protocols, default_severity)
# Protocol identifiers: "6" = TCP, "17" = UDP
SENSITIVE_PORT_REGISTRY: dict[int, tuple[str, tuple[str, ...], Severity]] = {
    # File Transfer & Remote Access (excluding SSH 22 & RDP 3389)
    21:    ("FTP", ("6",), Severity.HIGH),
    23:    ("Telnet", ("6",), Severity.HIGH),
    25:    ("SMTP", ("6",), Severity.MEDIUM),
    53:    ("DNS", ("6", "17"), Severity.MEDIUM),  # DNS explicitly supports both TCP and UDP
    135:   ("MS-RPC", ("6",), Severity.HIGH),
    137:   ("NetBIOS-Name", ("17",), Severity.HIGH),
    138:   ("NetBIOS-Datagram", ("17",), Severity.HIGH),
    139:   ("NetBIOS-Session", ("6",), Severity.HIGH),
    445:   ("SMB", ("6",), Severity.HIGH),
    # Databases & Caching
    1433:  ("MS SQL Server", ("6",), Severity.HIGH),
    1521:  ("Oracle DB", ("6",), Severity.HIGH),
    3306:  ("MySQL / Aurora", ("6",), Severity.HIGH),
    5432:  ("PostgreSQL", ("6",), Severity.HIGH),
    6379:  ("Redis", ("6",), Severity.HIGH),
    9042:  ("Cassandra", ("6",), Severity.HIGH),
    9200:  ("Elasticsearch REST", ("6",), Severity.HIGH),
    9300:  ("Elasticsearch Cluster", ("6",), Severity.HIGH),
    11211: ("Memcached", ("6",), Severity.HIGH),
    27017: ("MongoDB", ("6",), Severity.HIGH),
    # Remote Management & Virtualization
    5900:  ("VNC", ("6",), Severity.HIGH),
    5901:  ("VNC", ("6",), Severity.HIGH),
    5985:  ("WinRM HTTP", ("6",), Severity.HIGH),
    5986:  ("WinRM HTTPS", ("6",), Severity.HIGH),
    # Orchestration & Containers
    2375:  ("Docker Daemon (Plain)", ("6",), Severity.HIGH),
    2376:  ("Docker Daemon (TLS)", ("6",), Severity.HIGH),
    2379:  ("etcd Client", ("6",), Severity.HIGH),
    2380:  ("etcd Peer", ("6",), Severity.HIGH),
    6443:  ("Kubernetes API", ("6",), Severity.HIGH),
}


class NetworkSensitivePortsRule(BaseRule):
    """Evaluates whether Security Groups permit public internet ingress to sensitive service ports."""

    rule_id = "NET-004"
    title = "Security Group Allows Public Inbound Access to Sensitive Service Ports"
    service = "ec2"
    severity = Severity.HIGH
    cis_id = None
    description = (
        "Security Group contains an inbound rule permitting public access (0.0.0.0/0 or ::/0) "
        "to known sensitive database, directory, or management service ports. Exposing database and "
        "cluster services directly to the internet exposes sensitive data to unauthorized access, "
        "brute-force attacks, and remote code execution vulnerabilities."
    )
    remediation = (
        "Restrict database, caching, and management service ports to specific internal VPC subnets, "
        "application tier security groups, or private peering connections. Avoid public ingress."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate inbound rules across all collected Security Groups for sensitive service port exposure.

        Args:
            collected_data: Dict returned by NetworkCollector.
            execution_summary: Optional ExecutionSummary to track check status and errors.

        Returns:
            List of Finding objects for any Security Groups exposing sensitive ports publicly.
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

            exposed_ports: dict[tuple[int, str], dict[str, Any]] = {}
            max_severity = Severity.MEDIUM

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

                # EXCLUSIONS:
                # 1. Protocol -1 (all traffic) is assessed exclusively by NET-003 to prevent synthesizing
                #    misleading service-specific findings for every port in this catalog.
                # 2. ICMP (1 or 58) does not map to transport service ports.
                if rule_proto in ("-1", "1", "58"):
                    continue

                # Check for public CIDR
                public_sources: list[str] = []
                if "0.0.0.0/0" in ipv4_cidrs:
                    public_sources.append("0.0.0.0/0")
                if "::/0" in ipv6_cidrs:
                    public_sources.append("::/0")

                if not public_sources:
                    continue

                try:
                    fp = int(from_port) if from_port is not None else None
                    tp = int(to_port) if to_port is not None else None
                except (ValueError, TypeError):
                    fp = None
                    tp = None

                # Evaluate against sensitive registry
                for port, (service_name, supported_protos, port_sev) in SENSITIVE_PORT_REGISTRY.items():
                    # Rule protocol must match one of the service's supported transport protocols
                    if rule_proto not in supported_protos:
                        continue

                    # Port matching: range overlap check
                    if fp is None or tp is None:
                        continue
                    if not (fp <= port <= tp):
                        continue

                    observed_proto = rule_proto
                    key = (port, observed_proto)
                    if key not in exposed_ports:
                        exposed_ports[key] = {
                            "port": port,
                            "service_name": service_name,
                            "protocol": observed_proto,
                            "severity": port_sev.value,
                            "unrestricted_cidrs": list(public_sources),
                        }
                    else:
                        for src in public_sources:
                            if src not in exposed_ports[key]["unrestricted_cidrs"]:
                                exposed_ports[key]["unrestricted_cidrs"].append(src)

                    if port_sev == Severity.HIGH:
                        max_severity = Severity.HIGH

            if exposed_ports:
                sorted_ports = sorted(exposed_ports.values(), key=lambda p: (p["port"], p["protocol"]))
                proto_labels = {"6": "TCP", "17": "UDP"}
                service_names = [
                    f"{p['service_name']} ({proto_labels.get(p['protocol'], p['protocol'])} port {p['port']})"
                    for p in sorted_ports
                ]
                resource_arn = f"arn:aws:ec2:{region}::security-group/{sg_id}"

                findings.append(
                    self.build_finding(
                        resource_id=resource_arn,
                        severity_override=max_severity,
                        evidence={
                            "group_id": sg_id,
                            "group_name": sg_name,
                            "vpc_id": vpc_id,
                            "region": region,
                            "exposed_sensitive_ports": sorted_ports,
                            "port_count": len(sorted_ports),
                            "details": (
                                f"Security Group '{sg_name}' ({sg_id}) in VPC '{vpc_id}' allows public "
                                f"ingress to sensitive service ports: {', '.join(service_names)}."
                            ),
                        },
                        remediation_override=(
                            f"Restrict inbound access to sensitive ports in Security Group '{sg_name}' ({sg_id}) "
                            f"to private CIDR ranges or specific application tier security groups."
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
