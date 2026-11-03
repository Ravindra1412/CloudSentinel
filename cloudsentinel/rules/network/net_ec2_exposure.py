"""
NET-005: EC2 Instance Publicly Exposed via Correlated Network Path Rule.

Evaluates whether running EC2 instances are directly exposed to the public internet
across all network layers simultaneously:
1. Instance Lifecycle State: Must be in state 'running' (stopped/terminated instances cannot process packets).
2. Public Addressing: Attached Network Interface (ENI) must possess a public IPv4 address,
   Elastic IP, or globally routable IPv6 address.
3. Subnet Route Table LPM: Subnet route table must have an active default route (0.0.0.0/0 or ::/0)
   or matching destination prefix whose winning Longest-Prefix-Match target is an Internet Gateway.
4. Internet Gateway Attachment: The target Internet Gateway must exist and be in state 'available'
   attached to the instance's VPC.
5. Stateful Security Group Ingress: At least one Security Group attached to the ENI must permit public
   ingress (from 0.0.0.0/0, ::/0, or a specific globally routable public CIDR) on the service port.
6. Stateless Network ACL Ingress: Subnet inbound Network ACL must permit ingress on the candidate service
   port from the public client address space.
7. Stateless Network ACL Egress (Return Path): Subnet outbound Network ACL must permit return traffic
   back to the external client IP on the client ephemeral port range (1024-65535).
8. VPC Local Route Exclusion: Client space must strictly exclude VPC local IPv4 and IPv6 CIDRs.
9. Non-Global Space Exclusion: Private (RFC 1918), loopback, link-local, multicast, documentation
   (RFC 5737 / RFC 3849), and reserved spaces are excluded from being treated as public exposure.

READ-ONLY GUARANTEE:
    This rule performs 100% in-memory evaluation of normalized network topologies collected
    by NetworkCollector. Zero AWS API calls or mutations are performed.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule
from cloudsentinel.rules.network.common import validate_ec2_exposure_evidence
from cloudsentinel.rules.network.evaluator import (
    IPNetwork,
    correlate_cross_direction_traffic,
    evaluate_nacl_2d,
    intersect_and_subtract_networks,
    partition_network_by_routes,
    resolve_subnet_route_table,
)

logger = logging.getLogger(__name__)

# Confirmed administrative and sensitive service ports producing Severity.HIGH
ADMIN_SENSITIVE_PORTS: set[int] = {
    21,     # FTP
    22,     # SSH
    23,     # Telnet
    389,    # LDAP
    636,    # LDAPS
    1433,   # MS SQL Server
    1521,   # Oracle DB
    3306,   # MySQL / MariaDB
    3389,   # RDP
    5432,   # PostgreSQL
    6379,   # Redis
    9200,   # Elasticsearch
    27017,  # MongoDB
}

# Standard web and application service ports producing Severity.MEDIUM
STANDARD_WEB_PORTS: set[int] = {
    80,     # HTTP
    443,    # HTTPS
    8080,   # HTTP Alternate
    8443,   # HTTPS Alternate
}

# Non-global IPv4 address ranges to exclude from public internet exposure
NON_GLOBAL_IPV4_NETWORKS: list[ipaddress.IPv4Network] = [
    ipaddress.IPv4Network("0.0.0.0/8"),          # Current network (RFC 1122)
    ipaddress.IPv4Network("10.0.0.0/8"),         # Private-Use (RFC 1918)
    ipaddress.IPv4Network("100.64.0.0/10"),      # Shared Address Space (RFC 6598)
    ipaddress.IPv4Network("127.0.0.0/8"),        # Loopback (RFC 1122)
    ipaddress.IPv4Network("169.254.0.0/16"),     # Link-Local (RFC 3927)
    ipaddress.IPv4Network("172.16.0.0/12"),      # Private-Use (RFC 1918)
    ipaddress.IPv4Network("192.0.0.0/24"),       # IETF Protocol Assignments (RFC 6890)
    ipaddress.IPv4Network("192.0.2.0/24"),       # Documentation TEST-NET-1 (RFC 5737)
    ipaddress.IPv4Network("192.88.99.0/24"),     # 6to4 Relay Anycast (RFC 7526)
    ipaddress.IPv4Network("192.168.0.0/16"),     # Private-Use (RFC 1918)
    ipaddress.IPv4Network("198.18.0.0/15"),      # Benchmarking (RFC 2544)
    ipaddress.IPv4Network("198.51.100.0/24"),    # Documentation TEST-NET-2 (RFC 5737)
    ipaddress.IPv4Network("203.0.113.0/24"),     # Documentation TEST-NET-3 (RFC 5737)
    ipaddress.IPv4Network("224.0.0.0/4"),        # Multicast (RFC 5771)
    ipaddress.IPv4Network("240.0.0.0/4"),        # Reserved / Former Class E (RFC 1112)
    ipaddress.IPv4Network("255.255.255.255/32"), # Limited Broadcast (RFC 919)
]

# Non-global IPv6 address ranges to exclude from public internet exposure
NON_GLOBAL_IPV6_NETWORKS: list[ipaddress.IPv6Network] = [
    ipaddress.IPv6Network("::1/128"),            # Loopback (RFC 4291)
    ipaddress.IPv6Network("::/128"),             # Unspecified (RFC 4291)
    ipaddress.IPv6Network("::ffff:0:0/96"),      # IPv4-Mapped IPv6 (RFC 4291)
    ipaddress.IPv6Network("100::/64"),           # Discard-Only (RFC 6666)
    ipaddress.IPv6Network("2001:db8::/32"),      # Documentation (RFC 3849)
    ipaddress.IPv6Network("2001:2::/48"),        # Benchmarking (RFC 5180)
    ipaddress.IPv6Network("fc00::/7"),           # Unique Local Address (ULA / RFC 4193)
    ipaddress.IPv6Network("fe80::/10"),          # Link-Local Unicast (RFC 4291)
    ipaddress.IPv6Network("ff00::/8"),           # Multicast (RFC 4291)
]


def get_candidate_service_port_interval(
    from_port: int | None,
    to_port: int | None,
    protocol: str,
) -> tuple[int, int] | None:
    """
    Extracts the candidate service port interval [cand_s, cand_e] to evaluate for reachability.

    Handles:
    - protocol == '-1' (all protocols): evaluates the entire valid service range (1, 65535).
    - single port: from_port == to_port (clamped to 1-65535, port 0 excluded).
    - explicit range: [from_port, to_port] (clamped to 1-65535, port 0 excluded).
    - missing or None port ranges on TCP/UDP: returns None (fails closed).
    """
    if protocol == "-1":
        return (1, 65535)

    if from_port is None or to_port is None:
        return None

    try:
        fp = int(from_port)
        tp = int(to_port)
    except (ValueError, TypeError):
        return None

    if fp > tp or fp < 0 or tp > 65535:
        return None

    # Exclude port 0 from valid service port flows
    cand_s = max(1, fp)
    cand_e = min(65535, tp)
    if cand_s > cand_e:
        return None

    return (cand_s, cand_e)


def get_candidate_service_ports(
    from_port: int | None,
    to_port: int | None,
    protocol: str,
) -> list[int]:
    """
    Extracts candidate discrete service ports to evaluate for reachability.
    Preserved for backward compatibility.
    """
    if protocol == "-1":
        return sorted(ADMIN_SENSITIVE_PORTS | STANDARD_WEB_PORTS)

    if from_port is None or to_port is None:
        return []

    try:
        fp = int(from_port)
        tp = int(to_port)
    except (ValueError, TypeError):
        return []

    if fp > tp or fp < 0 or tp > 65535:
        return []

    if fp == tp:
        return [fp]

    ports: set[int] = set()
    for sp in ADMIN_SENSITIVE_PORTS:
        if fp <= sp <= tp:
            ports.add(sp)
    for wp in STANDARD_WEB_PORTS:
        if fp <= wp <= tp:
            ports.add(wp)

    if fp > 0:
        ports.add(fp)
    if tp > 0:
        ports.add(tp)

    return sorted(ports)


def partition_candidate_for_public_igw(
    cand_net: IPNetwork,
    routes: list[dict[str, Any]],
    internet_gateways: list[dict[str, Any]],
    vpc_id: str,
    vpc_cidr_strings: list[str],
    execution_summary: ExecutionSummary | None = None,
) -> list[IPNetwork]:
    """
    Partitions a candidate network by route table LPM and returns only the subnets that:
    1. Resolve to an active Internet Gateway attached to the target VPC in state 'available'.
    2. Are outside any VPC local CIDR.
    3. Are outside any non-global (private, loopback, link-local, multicast, reserved, documentation) range.
    """
    excluded_nets: list[IPNetwork] = []
    if cand_net.version == 4:
        excluded_nets.extend(NON_GLOBAL_IPV4_NETWORKS)
    else:
        excluded_nets.extend(NON_GLOBAL_IPV6_NETWORKS)

    for v_str in vpc_cidr_strings:
        if not v_str or not isinstance(v_str, str):
            continue
        try:
            v_net = ipaddress.ip_network(v_str.strip())
            if v_net.version == cand_net.version:
                excluded_nets.append(v_net)
        except ValueError:
            pass

    # 1. Partition candidate network by route table LPM
    try:
        route_partitions = partition_network_by_routes(
            candidate_network=cand_net,
            routes=routes,
            internet_gateways=internet_gateways,
            vpc_id=vpc_id,
        )
    except Exception as exc:
        logger.warning("Error partitioning network by routes: %s", exc)
        if execution_summary is not None:
            execution_summary.status = ScanStatus.PARTIAL
            err_msg = f"NET-005: Route partitioning error on network {cand_net}: {exc}"
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
        return []

    public_igw_subnets: list[IPNetwork] = []
    for part_net, resolved_route in route_partitions:
        # Must resolve to an active IGW attached to this VPC
        if not resolved_route.is_active_igw_route:
            continue

        # Subtract all excluded non-global and VPC networks from this partition
        current = [part_net]
        for exc in excluded_nets:
            new_current = []
            for c in current:
                inter, rem = intersect_and_subtract_networks(c, exc)
                if inter is not None:
                    new_current.extend(rem)
                else:
                    new_current.append(c)
            current = new_current

        public_igw_subnets.extend(current)

    return public_igw_subnets


class NetworkEC2ExposureRule(BaseRule):
    """Evaluates running EC2 instances for confirmed public exposure across all network layers."""

    rule_id = "NET-005"
    title = "EC2 Instance Publicly Exposed via Correlated Network Path"
    service = "ec2"
    severity = Severity.HIGH  # Dynamically assigned: HIGH for admin/sensitive ports, MEDIUM for web
    cis_id = None
    description = (
        "An EC2 instance is directly reachable from the public internet across all networking layers. "
        "The instance is in a running state, possesses a public IP address, resides in a subnet with an "
        "active default route to an attached Internet Gateway, has Security Groups allowing public ingress, "
        "and has Network ACLs permitting both inbound client traffic and outbound ephemeral return traffic."
    )
    remediation = (
        "To remediate public exposure: (1) Remove unneeded public IPv4 or Elastic IP addresses; "
        "(2) Restrict Security Group ingress rules to authorized corporate or bastion CIDRs; "
        "(3) Place compute instances in private subnets with default routes pointing to NAT Gateways; "
        "(4) Apply Network ACL ingress and egress filtering."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate correlated public exposure across all collected EC2 instances.

        Args:
            collected_data: Dict returned by NetworkCollector.
            execution_summary: Optional ExecutionSummary tracking check execution stats and status.

        Returns:
            List of Finding objects for any confirmed publicly exposed instances.
        """
        findings: list[Finding] = []
        is_valid, resources, region = validate_ec2_exposure_evidence(
            self.rule_id, collected_data, execution_summary
        )
        if not is_valid:
            return []

        unassessed_items: list[str] = []

        required_categories = [
            "instances",
            "subnets",
            "route_tables",
            "internet_gateways",
            "security_groups",
            "network_acls",
            "vpcs",
        ]
        cat_status = collected_data.get("category_status") or {}
        for cat in required_categories:
            if cat_status.get(cat) == "PARTIAL":
                unassessed_items.append(f"category:{cat}:partial_collection")

        # Build index maps for fast and safe reference resolution
        subnets_map: dict[str, dict[str, Any]] = {}
        for i, s in enumerate(resources.get("subnets", [])):
            if isinstance(s, dict) and s.get("subnet_id"):
                subnets_map[str(s["subnet_id"])] = s
            else:
                unassessed_items.append(f"subnets:index_{i}:malformed_entry")

        nacls_map: dict[str, dict[str, Any]] = {}
        for i, n in enumerate(resources.get("network_acls", [])):
            if isinstance(n, dict) and n.get("nacl_id"):
                nacls_map[str(n["nacl_id"])] = n
            else:
                unassessed_items.append(f"network_acls:index_{i}:malformed_entry")

        sgs_map: dict[str, dict[str, Any]] = {}
        for i, g in enumerate(resources.get("security_groups", [])):
            if isinstance(g, dict) and g.get("group_id"):
                sgs_map[str(g["group_id"])] = g
            else:
                unassessed_items.append(f"security_groups:index_{i}:malformed_entry")

        vpcs_map: dict[str, dict[str, Any]] = {}
        for i, v in enumerate(resources.get("vpcs", [])):
            if isinstance(v, dict) and v.get("vpc_id"):
                vpcs_map[str(v["vpc_id"])] = v
            else:
                unassessed_items.append(f"vpcs:index_{i}:malformed_entry")

        route_tables: list[dict[str, Any]] = []
        for i, r in enumerate(resources.get("route_tables", [])):
            if isinstance(r, dict) and r.get("route_table_id"):
                route_tables.append(r)
                raw_routes = r.get("routes")
                if raw_routes is not None and not isinstance(raw_routes, list):
                    unassessed_items.append(f"route_table:{r.get('route_table_id')}:routes_not_list")
                elif isinstance(raw_routes, list):
                    for r_idx, r_entry in enumerate(raw_routes):
                        if not isinstance(r_entry, dict):
                            unassessed_items.append(f"route_table:{r.get('route_table_id')}:route_{r_idx}:not_dict")
            else:
                unassessed_items.append(f"route_tables:index_{i}:malformed_entry")

        internet_gateways: list[dict[str, Any]] = []
        for i, igw in enumerate(resources.get("internet_gateways", [])):
            if isinstance(igw, dict) and igw.get("igw_id"):
                internet_gateways.append(igw)
            else:
                unassessed_items.append(f"internet_gateways:index_{i}:malformed_entry")

        for inst_idx, inst in enumerate(resources.get("instances", [])):
            if not isinstance(inst, dict) or not inst.get("instance_id"):
                unassessed_items.append(f"instances:index_{inst_idx}:Encountered malformed instance entry")
                continue

            inst_id = str(inst.get("instance_id"))
            inst_state = str(inst.get("state") or "").lower().strip()

            # Lifecycle Filter: Only running instances can be actively exposed
            if inst_state != "running":
                continue

            vpc_id = str(inst.get("vpc_id") or "")
            vpc_record = vpcs_map.get(vpc_id, {})
            vpc_v4_cidrs = [vpc_record.get("cidr_block")] if vpc_record.get("cidr_block") else []
            vpc_v6_cidrs = list(vpc_record.get("ipv6_cidr_blocks") or [])

            raw_enis = inst.get("network_interfaces")
            if raw_enis is None:
                enis: list[Any] = []
            elif isinstance(raw_enis, list):
                enis = raw_enis
            else:
                unassessed_items.append(f"instance:{inst_id}:network_interfaces_not_list")
                continue

            if not enis:
                continue

            # Evaluate each Network Interface (ENI) strictly independently
            seen_enis: set[str] = set()
            for e_idx, eni in enumerate(enis):
                if not isinstance(eni, dict):
                    unassessed_items.append(f"instance:{inst_id}:eni_index_{e_idx}:malformed_entry")
                    continue

                eni_id = str(eni.get("eni_id") or "unknown")
                if eni_id != "unknown" and eni_id in seen_enis:
                    continue
                if eni_id != "unknown":
                    seen_enis.add(eni_id)
                primary_ip = eni.get("primary_public_ip")
                eip = eni.get("elastic_ip")
                v6_addrs = eni.get("globally_routable_ipv6_addresses") or []

                # If this ENI has no public IPv4, EIP, or global IPv6, it cannot be publicly reachable
                if not primary_ip and not eip and not v6_addrs:
                    continue

                # Subnet Resolution
                subnet_id = str(eni.get("subnet_id") or "")
                if not subnet_id or subnet_id not in subnets_map:
                    unassessed_items.append(f"instance:{inst_id}:eni:{eni_id}:missing or uncollected subnet:{subnet_id}")
                    continue

                subnet = subnets_map[subnet_id]

                # Route Table Resolution
                rt = resolve_subnet_route_table(subnet_id, vpc_id, route_tables)
                if rt is None:
                    unassessed_items.append(f"instance:{inst_id}:eni:{eni_id}:Unable to resolve route table for subnet:{subnet_id}")
                    continue

                # Network ACL Resolution
                nacl_id = subnet.get("network_acl_id")
                if not nacl_id:
                    # Fallback to VPC default NACL if unassigned
                    for n in nacls_map.values():
                        if n.get("vpc_id") == vpc_id and n.get("is_default"):
                            nacl_id = n.get("nacl_id")
                            break

                if not nacl_id or nacl_id not in nacls_map:
                    unassessed_items.append(f"instance:{inst_id}:eni:{eni_id}:missing or uncollected Network ACL:{nacl_id}")
                    continue

                nacl = nacls_map[nacl_id]

                # Security Group Resolution for THIS ENI
                eni_sg_ids = eni.get("security_group_ids") or []
                if not eni_sg_ids:
                    continue

                eni_sgs: list[dict[str, Any]] = []
                missing_sgs: list[str] = []
                for sg_id in eni_sg_ids:
                    if str(sg_id) in sgs_map:
                        eni_sgs.append(sgs_map[str(sg_id)])
                    else:
                        missing_sgs.append(str(sg_id))

                if missing_sgs:
                    unassessed_items.append(f"instance:{inst_id}:eni:{eni_id}:missing or uncollected Security Group(s):{missing_sgs}")
                    continue

                confirmed_flows: list[dict[str, Any]] = []
                confirmed_client_cidrs: set[str] = set()
                exposed_ports: set[int] = set()
                raw_port_ranges: set[tuple[int, int]] = set()
                exposed_protocols: set[str] = set()

                # -------------------------------------------------------------
                # 1. IPv4 Evaluation Track
                # -------------------------------------------------------------
                public_v4_ips = list(dict.fromkeys(filter(None, [primary_ip, eip])))
                if public_v4_ips:
                    for sg in eni_sgs:
                        for rule in (sg.get("inbound_rules") or []):
                            proto = str(rule.get("protocol") or "-1").strip()
                            from_p = rule.get("from_port")
                            to_p = rule.get("to_port")
                            ipv4_cidrs = rule.get("ipv4_cidrs") or []
                            if not ipv4_cidrs:
                                continue
                            if proto not in ("6", "17", "-1"):
                                continue

                            cand_interval = get_candidate_service_port_interval(from_p, to_p, proto)
                            if cand_interval is None:
                                continue
                            cand_s, cand_e = cand_interval

                            for cidr_str in ipv4_cidrs:
                                try:
                                    cand_net = ipaddress.ip_network(str(cidr_str).strip())
                                except ValueError:
                                    continue
                                if cand_net.version != 4:
                                    continue

                                public_nets = partition_candidate_for_public_igw(
                                    cand_net=cand_net,
                                    routes=rt.get("routes") or [],
                                    internet_gateways=internet_gateways,
                                    vpc_id=vpc_id,
                                    vpc_cidr_strings=vpc_v4_cidrs,
                                    execution_summary=execution_summary,
                                )
                                if not public_nets:
                                    continue

                                eval_protos = ["6", "17"] if proto == "-1" else [proto]
                                for eval_proto in eval_protos:
                                    for p_net in public_nets:
                                        try:
                                            in_segs = evaluate_nacl_2d(
                                                candidate_network=p_net,
                                                candidate_port_range=(cand_s, cand_e),
                                                candidate_protocol=eval_proto,
                                                rules=nacl.get("ingress_rules") or [],
                                                direction="ingress",
                                            )
                                            out_segs = evaluate_nacl_2d(
                                                candidate_network=p_net,
                                                candidate_port_range=(1024, 65535),
                                                candidate_protocol=eval_proto,
                                                rules=nacl.get("egress_rules") or [],
                                                direction="egress",
                                            )
                                            flows = correlate_cross_direction_traffic(
                                                inbound_allowed_segments=in_segs,
                                                outbound_allowed_segments=out_segs,
                                                service_port=(cand_s, cand_e),
                                                candidate_protocol=eval_proto,
                                                assumed_ephemeral_range=(1024, 65535),
                                            )
                                        except Exception as exc:
                                            if execution_summary is not None:
                                                execution_summary.status = ScanStatus.PARTIAL
                                                err_msg = (
                                                    f"{self.rule_id}: Evaluator error on "
                                                    f"port interval {cand_interval}: {exc}"
                                                )
                                                if err_msg not in execution_summary.errors:
                                                    execution_summary.errors.append(err_msg)
                                            continue

                                        for flow in flows:
                                            f_start = flow.service_port
                                            f_end = flow.effective_service_port_end
                                            exposed_protocols.add(eval_proto)
                                            confirmed_client_cidrs.add(str(flow.client_network))

                                            if f_start == f_end:
                                                exposed_ports.add(f_start)
                                            else:
                                                raw_port_ranges.add((f_start, f_end))
                                                for sp in ADMIN_SENSITIVE_PORTS:
                                                    if f_start <= sp <= f_end:
                                                        exposed_ports.add(sp)
                                                for wp in STANDARD_WEB_PORTS:
                                                    if f_start <= wp <= f_end:
                                                        exposed_ports.add(wp)
                                                exposed_ports.add(f_start)
                                                exposed_ports.add(f_end)

                                            confirmed_flows.append({
                                                "address_family": "IPv4",
                                                "protocol": eval_proto,
                                                "service_port": f_start,
                                                "service_port_end": f_end,
                                                "client_network": str(flow.client_network),
                                                "ephemeral_port_range": [
                                                    flow.ephemeral_port_start,
                                                    flow.ephemeral_port_end,
                                                ],
                                                "is_full_ephemeral_coverage": flow.is_full_ephemeral_coverage,
                                                "security_group_id": sg.get("group_id"),
                                            })

                # -------------------------------------------------------------
                # 2. IPv6 Evaluation Track
                # -------------------------------------------------------------
                if v6_addrs:
                    for sg in eni_sgs:
                        for rule in (sg.get("inbound_rules") or []):
                            proto = str(rule.get("protocol") or "-1").strip()
                            from_p = rule.get("from_port")
                            to_p = rule.get("to_port")
                            ipv6_cidrs = rule.get("ipv6_cidrs") or []
                            if not ipv6_cidrs:
                                continue
                            if proto not in ("6", "17", "-1"):
                                continue

                            cand_interval = get_candidate_service_port_interval(from_p, to_p, proto)
                            if cand_interval is None:
                                continue
                            cand_s, cand_e = cand_interval

                            for cidr_str in ipv6_cidrs:
                                try:
                                    cand_net = ipaddress.ip_network(str(cidr_str).strip())
                                except ValueError:
                                    continue
                                if cand_net.version != 6:
                                    continue

                                public_nets = partition_candidate_for_public_igw(
                                    cand_net=cand_net,
                                    routes=rt.get("routes") or [],
                                    internet_gateways=internet_gateways,
                                    vpc_id=vpc_id,
                                    vpc_cidr_strings=vpc_v6_cidrs,
                                    execution_summary=execution_summary,
                                )
                                if not public_nets:
                                    continue

                                eval_protos = ["6", "17"] if proto == "-1" else [proto]
                                for eval_proto in eval_protos:
                                    for p_net in public_nets:
                                        try:
                                            in_segs = evaluate_nacl_2d(
                                                candidate_network=p_net,
                                                candidate_port_range=(cand_s, cand_e),
                                                candidate_protocol=eval_proto,
                                                rules=nacl.get("ingress_rules") or [],
                                                direction="ingress",
                                            )
                                            out_segs = evaluate_nacl_2d(
                                                candidate_network=p_net,
                                                candidate_port_range=(1024, 65535),
                                                candidate_protocol=eval_proto,
                                                rules=nacl.get("egress_rules") or [],
                                                direction="egress",
                                            )
                                            flows = correlate_cross_direction_traffic(
                                                inbound_allowed_segments=in_segs,
                                                outbound_allowed_segments=out_segs,
                                                service_port=(cand_s, cand_e),
                                                candidate_protocol=eval_proto,
                                                assumed_ephemeral_range=(1024, 65535),
                                            )
                                        except Exception as exc:
                                            if execution_summary is not None:
                                                execution_summary.status = ScanStatus.PARTIAL
                                                err_msg = (
                                                    f"{self.rule_id}: Evaluator error on "
                                                    f"IPv6 port interval {cand_interval}: {exc}"
                                                )
                                                if err_msg not in execution_summary.errors:
                                                    execution_summary.errors.append(err_msg)
                                            continue

                                        for flow in flows:
                                            f_start = flow.service_port
                                            f_end = flow.effective_service_port_end
                                            exposed_protocols.add(eval_proto)
                                            confirmed_client_cidrs.add(str(flow.client_network))

                                            if f_start == f_end:
                                                exposed_ports.add(f_start)
                                            else:
                                                raw_port_ranges.add((f_start, f_end))
                                                for sp in ADMIN_SENSITIVE_PORTS:
                                                    if f_start <= sp <= f_end:
                                                        exposed_ports.add(sp)
                                                for wp in STANDARD_WEB_PORTS:
                                                    if f_start <= wp <= f_end:
                                                        exposed_ports.add(wp)
                                                exposed_ports.add(f_start)
                                                exposed_ports.add(f_end)

                                            confirmed_flows.append({
                                                "address_family": "IPv6",
                                                "protocol": eval_proto,
                                                "service_port": f_start,
                                                "service_port_end": f_end,
                                                "client_network": str(flow.client_network),
                                                "ephemeral_port_range": [
                                                    flow.ephemeral_port_start,
                                                    flow.ephemeral_port_end,
                                                ],
                                                "is_full_ephemeral_coverage": flow.is_full_ephemeral_coverage,
                                                "security_group_id": sg.get("group_id"),
                                            })

                # -------------------------------------------------------------
                # Finding Generation for Confirmed Exposed ENI
                # -------------------------------------------------------------
                if confirmed_flows:
                    # Merge overlapping or contiguous multi-port ranges
                    sorted_ranges = sorted(raw_port_ranges, key=lambda r: (r[0], r[1]))
                    merged_ranges: list[list[int]] = []
                    if sorted_ranges:
                        cur_s, cur_e = sorted_ranges[0]
                        for s, e in sorted_ranges[1:]:
                            if s <= cur_e + 1:
                                cur_e = max(cur_e, e)
                            else:
                                merged_ranges.append([cur_s, cur_e])
                                cur_s, cur_e = s, e
                        merged_ranges.append([cur_s, cur_e])

                    sensitive_hits = exposed_ports.intersection(ADMIN_SENSITIVE_PORTS)
                    if sensitive_hits:
                        finding_sev = Severity.HIGH
                        sev_rationale = (
                            f"Confirmed public exposure of administrative/sensitive service "
                            f"port(s): {sorted(sensitive_hits)}"
                        )
                    else:
                        finding_sev = Severity.MEDIUM
                        sev_rationale = (
                            f"Confirmed public exposure of standard/web service "
                            f"port(s): {sorted(exposed_ports)}"
                        )

                    has_v4 = any(f["address_family"] == "IPv4" for f in confirmed_flows)
                    has_v6 = any(f["address_family"] == "IPv6" for f in confirmed_flows)
                    family_str = "dual-stack" if (has_v4 and has_v6) else ("IPv4" if has_v4 else "IPv6")

                    resource_arn = f"arn:aws:ec2:{region}::network-interface/{eni_id}"
                    findings.append(
                        self.build_finding(
                            resource_id=resource_arn,
                            severity_override=finding_sev,
                            evidence={
                                "instance_id": inst_id,
                                "instance_arn": f"arn:aws:ec2:{region}::instance/{inst_id}",
                                "instance_state": inst_state,
                                "eni_id": eni_id,
                                "vpc_id": vpc_id,
                                "subnet_id": subnet_id,
                                "address_family": family_str,
                                "public_ips": public_v4_ips,
                                "elastic_ip": eip,
                                "globally_routable_ipv6_addresses": v6_addrs,
                                "security_group_ids": [sg["group_id"] for sg in eni_sgs],
                                "route_table_id": rt.get("route_table_id"),
                                "network_acl_id": nacl.get("nacl_id"),
                                "exposed_service_ports": sorted(exposed_ports),
                                "exposed_port_ranges": merged_ranges,
                                "exposed_protocols": sorted(exposed_protocols),
                                "confirmed_client_cidrs": sorted(confirmed_client_cidrs),
                                "reachable_flows": confirmed_flows[:50],  # cap to 50 for clean reporting
                                "severity_rationale": sev_rationale,
                                "assessed_region": region,
                            },
                        )
                    )

        if unassessed_items and execution_summary is not None:
            execution_summary.status = ScanStatus.PARTIAL
            diag_msg = (
                f"{self.rule_id}: {len(unassessed_items)} item(s) could not be fully assessed "
                f"(incomplete topology, malformed structure, or unresolvable reference): "
                f"{', '.join(unassessed_items[:5])}"
            )
            execution_summary.errors.append(diag_msg)

        return findings
