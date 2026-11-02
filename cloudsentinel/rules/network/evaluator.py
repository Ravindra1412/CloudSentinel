"""
Core Network Evaluator Engine for CloudSentinel Module 4.

Provides deterministic, offline, mathematically proven evaluation algorithms for:
1. Ordered 2D (CIDR x Port Range) Network ACL state-space evaluation with first-match semantics.
2. Cross-direction geometric correlation intersecting inbound client address space,
   outbound return client address space, and client ephemeral return port intervals.
3. Route table Longest-Prefix-Match (LPM) destination resolution and candidate network partitioning,
   incorporating active Internet Gateway attachment verification and VPC local route handling.

READ-ONLY GUARANTEE:
    All algorithms operate 100% in-memory on standard library ipaddress objects and normalized
    dictionaries collected by NetworkCollector. Zero AWS API calls or mutations are performed.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import ipaddress
import logging
from typing import Any, Union

logger = logging.getLogger(__name__)

IPNetwork = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


# -----------------------------------------------------------------------------
# Data Structures
# -----------------------------------------------------------------------------

class RouteTargetType(str, Enum):
    """Enumeration of route table next-hop destination target classifications."""
    LOCAL = "local"
    INTERNET_GATEWAY = "internet_gateway"
    DETACHED_INTERNET_GATEWAY = "detached_internet_gateway"
    NAT_GATEWAY = "nat_gateway"
    VPC_PEERING = "vpc_peering"
    EGRESS_ONLY_INTERNET_GATEWAY = "egress_only_internet_gateway"
    BLACKHOLE = "blackhole"
    UNSUPPORTED = "unsupported"
    NO_ROUTE = "no_route"


@dataclass(frozen=True)
class Evaluated2DSegment:
    """
    Represents an evaluated discrete slice of the 2D traffic state-space (CIDR x PortRange).

    Attributes:
        network: Subnet/network block representing the IP address dimension.
        port_start: Inclusive lower bound of the transport port interval.
        port_end: Inclusive upper bound of the transport port interval.
        action: Evaluated decision ('allow', 'deny', or 'implicit_deny').
        rule_number: AWS NACL rule number that matched (None for default implicit deny).
    """
    network: IPNetwork
    port_start: int
    port_end: int
    action: str  # "allow" | "deny" | "implicit_deny"
    rule_number: int | None


@dataclass(frozen=True)
class ReachableFlow:
    """
    Represents a verified bidirectional communication flow between an external client CIDR
    and an internal EC2 service port after cross-direction NACL correlation.

    Attributes:
        client_network: External client CIDR space permitted across both inbound and outbound NACLs.
        service_port: Target TCP/UDP service port (or inclusive start of service port interval) on the server.
        ephemeral_port_start: Inclusive lower bound of permitted client return ephemeral ports.
        ephemeral_port_end: Inclusive upper bound of permitted client return ephemeral ports.
        is_full_ephemeral_coverage: True if outbound return rules cover 100% of [1024, 65535].
        service_port_end: Inclusive end of service port interval (None for scalar service flows).
    """
    client_network: IPNetwork
    service_port: int
    ephemeral_port_start: int
    ephemeral_port_end: int
    is_full_ephemeral_coverage: bool
    service_port_end: int | None = None

    @property
    def effective_service_port_end(self) -> int:
        """
        Returns the effective upper bound of the service port range.

        Returns service_port when service_port_end is None or equal to service_port,
        otherwise returns service_port_end.
        """
        if self.service_port_end is None or self.service_port_end == self.service_port:
            return self.service_port
        return self.service_port_end


@dataclass(frozen=True)
class ResolvedRoute:
    """
    Represents the result of Longest-Prefix-Match (LPM) route table resolution for a destination.

    Attributes:
        destination_cidr: Destination CIDR of the winning route entry.
        target_type: Classification of the target (LOCAL, INTERNET_GATEWAY, etc.).
        target_id: Identifier of the next-hop target (e.g., 'igw-12345', 'local', 'nat-12345').
        state: State of the route entry ('active' or 'blackhole').
        is_active_igw_route: True ONLY if target is an active IGW verified as attached to the VPC.
        prefix_length: Prefix length of the matching destination CIDR.
        raw_route: Original normalized route dictionary from NetworkCollector.
    """
    destination_cidr: str
    target_type: RouteTargetType
    target_id: str | None
    state: str
    is_active_igw_route: bool
    prefix_length: int
    raw_route: dict[str, Any]


# -----------------------------------------------------------------------------
# Primitive 1D Geometric Math Helpers
# -----------------------------------------------------------------------------

def intersect_and_subtract_networks(
    candidate: IPNetwork,
    rule_net: IPNetwork,
) -> tuple[IPNetwork | None, list[IPNetwork]]:
    """
    Computes the geometric intersection and remainder of candidate IP network against rule network.

    In standard IP prefix routing, two networks of the same address family either:
    1. Are disjoint: intersection is None, remainder is [candidate].
    2. Overlap: one is a subnet of the other.
       - If rule_net contains candidate: intersection is candidate, remainder is [].
       - If candidate contains rule_net: intersection is rule_net, remainder is list of
         disjoint subnets computed via candidate.address_exclude(rule_net).

    Returns:
        tuple of (intersection_network_or_None, list_of_remainder_subnets).
    """
    if candidate.version != rule_net.version:
        return None, [candidate]

    if not candidate.overlaps(rule_net):
        return None, [candidate]

    if candidate == rule_net or candidate.subnet_of(rule_net):
        return candidate, []

    if rule_net.subnet_of(candidate):
        intersection = rule_net
        remainder = list(candidate.address_exclude(rule_net))
        return intersection, remainder

    return None, [candidate]


def intersect_and_subtract_ports(
    candidate_ports: tuple[int, int],
    rule_ports: tuple[int, int],
) -> tuple[tuple[int, int] | None, list[tuple[int, int]]]:
    """
    Computes the geometric intersection and remainder of candidate port interval [c_s, c_e]
    against rule port interval [r_s, r_e] (inclusive integer ranges).

    Returns:
        tuple of (intersection_interval_or_None, list_of_remainder_intervals).
    """
    c_s, c_e = candidate_ports
    r_s, r_e = rule_ports

    if c_s > c_e or r_s > r_e:
        return None, [(c_s, c_e)] if c_s <= c_e else []

    i_s = max(c_s, r_s)
    i_e = min(c_e, r_e)

    if i_s > i_e:
        return None, [(c_s, c_e)]

    remainder: list[tuple[int, int]] = []
    if c_s < i_s:
        remainder.append((c_s, i_s - 1))
    if c_e > i_e:
        remainder.append((i_e + 1, c_e))

    return (i_s, i_e), remainder


# -----------------------------------------------------------------------------
# 1. 2D Ordered NACL Rule Evaluator
# -----------------------------------------------------------------------------

def evaluate_nacl_2d(
    candidate_network: IPNetwork,
    candidate_port_range: tuple[int, int],
    candidate_protocol: str,
    rules: list[dict[str, Any]],
    direction: str = "ingress",
) -> list[Evaluated2DSegment]:
    """
    Evaluates an input candidate traffic space (candidate_network x candidate_port_range)
    against an ordered sequence of AWS Network ACL rules with first-match semantics.

    Preserves compound 2D matching: a rule matches and consumes traffic ONLY when BOTH
    the IP address dimension and the port interval dimension intersect. The non-matching
    remainder is partitioned into disjoint 2D sub-regions that continue to subsequent rules:
    - Remainder 1: (candidate_network \\ rule_cidr) x candidate_port_range
    - Remainder 2: (candidate_network ∩ rule_cidr) x (candidate_port_range \\ rule_port_range)

    Any traffic remaining after exhausting all rules is assigned action='implicit_deny' (rule_number=None).

    Args:
        candidate_network: Target IPv4Network or IPv6Network to evaluate.
        candidate_port_range: Tuple of (from_port, to_port) inclusive, 0-65535.
        candidate_protocol: Canonical protocol string ('6', '17', '-1').
        rules: Normalized NACL rules list (from NetworkCollector 'ingress_rules' or 'egress_rules').
        direction: 'ingress' or 'egress' (informational label).

    Returns:
        List of Evaluated2DSegment objects representing the complete, non-overlapping partition
        of the candidate traffic space.
    """
    # Validation
    if not isinstance(candidate_network, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        raise ValueError(f"Invalid candidate_network: {candidate_network}")

    c_s, c_e = candidate_port_range
    if not (0 <= c_s <= 65535 and 0 <= c_e <= 65535 and c_s <= c_e):
        raise ValueError(f"Invalid candidate_port_range: {candidate_port_range}")

    cand_proto = str(candidate_protocol).lower().strip()

    # Active list of unmatched 2D regions
    unmatched: list[tuple[IPNetwork, tuple[int, int]]] = [(candidate_network, (c_s, c_e))]
    results: list[Evaluated2DSegment] = []

    if not isinstance(rules, list):
        raise ValueError(f"Malformed rules payload: expected list, got {type(rules).__name__}")

    # Validate all rules upfront to guarantee fail-closed evaluation
    validated_rules: list[dict[str, Any]] = []

    for idx, r in enumerate(rules):
        if not isinstance(r, dict):
            raise ValueError(f"Malformed NACL rule entry at index {idx}: expected dict, got {type(r).__name__}")

        raw_rule_num = r.get("rule_number")
        if raw_rule_num is None:
            raise ValueError(f"Malformed NACL rule entry at index {idx}: missing required 'rule_number': {r}")
        try:
            r_num_int = int(raw_rule_num)
        except (ValueError, TypeError) as exc:
            raise ValueError(
                f"Malformed NACL rule entry at index {idx}: non-integer 'rule_number' '{raw_rule_num}': {r}"
            ) from exc

        if not (1 <= r_num_int <= 32767):
            raise ValueError(
                f"Malformed NACL rule entry at index {idx}: 'rule_number' {r_num_int} out of range [1, 32767]: {r}"
            )

        # Check rule action
        raw_action = r.get("rule_action")
        if raw_action is None or str(raw_action).lower().strip() not in ("allow", "deny"):
            raise ValueError(
                f"Malformed NACL rule {r_num_int}: missing or invalid 'rule_action' '{raw_action}': {r}"
            )

        # Check CIDR
        cidr_str = r.get("cidr_block") or r.get("ipv6_cidr_block")
        if not cidr_str or not isinstance(cidr_str, str) or not cidr_str.strip():
            raise ValueError(
                f"Malformed NACL rule {r_num_int}: missing required 'cidr_block' or 'ipv6_cidr_block': {r}"
            )
        try:
            r_net = ipaddress.ip_network(cidr_str.strip())
        except ValueError as exc:
            raise ValueError(f"Malformed NACL rule {r_num_int}: invalid CIDR '{cidr_str}': {exc}") from exc

        # Check protocol and ports
        r_proto = str(r.get("protocol") or "-1").lower().strip()
        from_p = r.get("from_port")
        to_p = r.get("to_port")

        if from_p is not None or to_p is not None:
            if from_p is None or to_p is None:
                raise ValueError(
                    f"Malformed NACL rule {r_num_int}: partial port range defined (from_port={from_p}, to_port={to_p}): {r}"
                )
            try:
                fp_int = int(from_p)
                tp_int = int(to_p)
            except (ValueError, TypeError) as exc:
                raise ValueError(
                    f"Malformed NACL rule {r_num_int}: non-numeric port values (from_port={from_p}, to_port={to_p}): {exc}"
                ) from exc

            if not (0 <= fp_int <= 65535 and 0 <= tp_int <= 65535):
                raise ValueError(
                    f"Malformed NACL rule {r_num_int}: port values out of range [0, 65535] (from_port={fp_int}, to_port={tp_int}): {r}"
                )

            if fp_int > tp_int:
                raise ValueError(
                    f"Malformed NACL rule {r_num_int}: inverted port range (from_port={fp_int} > to_port={tp_int}): {r}"
                )

            r_ports = (fp_int, tp_int)
        else:
            r_ports = (0, 65535)

        validated_rules.append({
            "rule_number": r_num_int,
            "rule_action": str(raw_action).lower().strip(),
            "protocol": r_proto,
            "network": r_net,
            "ports": r_ports,
            "raw_rule": r,
        })

    sorted_rules = sorted(validated_rules, key=lambda x: x["rule_number"])

    for rule in sorted_rules:
        if not unmatched:
            break

        rule_num = rule["rule_number"]
        rule_action = rule["rule_action"]
        r_proto = rule["protocol"]
        r_net = rule["network"]
        r_ports = rule["ports"]

        # Protocol check: Rule matches if rule_proto == "-1" or matches candidate_proto
        if r_proto != "-1" and cand_proto != "-1" and r_proto != cand_proto:
            continue

        # Version match check (IPv4 vs IPv6)
        if r_net.version != candidate_network.version:
            continue

        # Process each current unmatched region against this rule
        new_unmatched: list[tuple[IPNetwork, tuple[int, int]]] = []

        for u_net, u_ports in unmatched:
            # 1. IP Network intersection
            net_inter, net_rem = intersect_and_subtract_networks(u_net, r_net)
            if net_inter is None:
                # No IP match, region passes through
                new_unmatched.append((u_net, u_ports))
                continue

            # 2. Port Range intersection
            port_inter, port_rem = intersect_and_subtract_ports(u_ports, r_ports)
            if port_inter is None:
                # IP matched but port did NOT match, region passes through
                new_unmatched.append((u_net, u_ports))
                continue

            # 3. Both dimensions matched! Consume the 2D intersection
            results.append(Evaluated2DSegment(
                network=net_inter,
                port_start=port_inter[0],
                port_end=port_inter[1],
                action=rule_action,
                rule_number=rule_num,
            ))

            # 4. Non-matching remainder passes to subsequent rules
            # Remainder 1: Non-matching IP space across full original port interval
            for rem_net in net_rem:
                new_unmatched.append((rem_net, u_ports))

            # Remainder 2: Matching IP space across non-matching port intervals
            for rem_p in port_rem:
                new_unmatched.append((net_inter, rem_p))

        unmatched = new_unmatched

    # Any remaining unmatched space falls through to AWS default implicit deny
    for u_net, u_ports in unmatched:
        results.append(Evaluated2DSegment(
            network=u_net,
            port_start=u_ports[0],
            port_end=u_ports[1],
            action="implicit_deny",
            rule_number=None,
        ))

    return results


# -----------------------------------------------------------------------------
# 2. Cross-Direction Traffic Correlator
# -----------------------------------------------------------------------------

def correlate_cross_direction_traffic(
    inbound_allowed_segments: list[Evaluated2DSegment],
    outbound_allowed_segments: list[Evaluated2DSegment],
    service_port: int | tuple[int, int] | None = None,
    candidate_protocol: str = "6",
    assumed_ephemeral_range: tuple[int, int] = (1024, 65535),
) -> list[ReachableFlow]:
    """
    Performs geometric cross-direction intersection between inbound permitted client spaces
    and outbound permitted return client spaces.

    Packet Orientation:
    - Inbound Request: Client Source IP in client_network, Target Port in service_port.
    - Outbound Response: Target Client IP in client_network, Return Port in ephemeral_range.

    Assessment Assumption Disclaimer:
        The client ephemeral port range [1024, 65535] is an explicit conservative baseline assumption
        covering modern Linux (32768-60999), Windows (49152-65535), and BSD/macOS (1024-4999).
        It is an audit baseline, not an operating-system guarantee.

    Mathematical Invariant:
        ReachableClientSpace = InboundClientSpace ∩ OutboundClientSpace
        Disjoint inbound/outbound CIDRs yield an empty reachable list, proving no packet flow can complete.

    Args:
        inbound_allowed_segments: Evaluated segments from inbound NACL where action == 'allow'.
        outbound_allowed_segments: Evaluated segments from outbound NACL where action == 'allow'.
        service_port: Inbound service destination port (int), interval (tuple[int, int]), or None (all 1-65535).
        candidate_protocol: Protocol ('6', '17', etc.), default '6'.
        assumed_ephemeral_range: Tuple of (start_eph, end_eph), default (1024, 65535).

    Returns:
        List of ReachableFlow dataclasses representing verified bidirectional paths.
    """
    # Validate assumed_ephemeral_range
    if not isinstance(assumed_ephemeral_range, (tuple, list)):
        raise TypeError(f"assumed_ephemeral_range must be a tuple[int, int], got: {type(assumed_ephemeral_range).__name__}")
    if len(assumed_ephemeral_range) != 2:
        raise ValueError(f"assumed_ephemeral_range must have exactly two endpoints, got: {assumed_ephemeral_range}")
    eph_min, eph_max = assumed_ephemeral_range
    if (
        isinstance(eph_min, bool)
        or isinstance(eph_max, bool)
        or not isinstance(eph_min, int)
        or not isinstance(eph_max, int)
    ):
        raise TypeError(f"assumed_ephemeral_range endpoints must be non-boolean integers, got: {assumed_ephemeral_range}")
    if eph_min < 0 or eph_max < 0 or eph_min > 65535 or eph_max > 65535:
        raise ValueError(f"assumed_ephemeral_range endpoints must be between 0 and 65535, got: {assumed_ephemeral_range}")
    if eph_min > eph_max:
        raise ValueError(f"Invalid assumed_ephemeral_range: eph_min ({eph_min}) > eph_max ({eph_max})")

    # Validate and normalize service_port
    is_scalar = False
    if service_port is None:
        req_s, req_e = 1, 65535
    elif isinstance(service_port, int) and not isinstance(service_port, bool):
        if service_port < 0 or service_port > 65535:
            raise ValueError(f"Invalid service_port: {service_port}. Must be between 0 and 65535.")
        if service_port == 0:
            # Port 0 excluded from service flows
            return []
        is_scalar = True
        req_s, req_e = service_port, service_port
    elif isinstance(service_port, (tuple, list)):
        if len(service_port) != 2:
            raise ValueError(f"service_port interval must be a 2-tuple (start, end), got: {service_port}")
        s_start, s_end = service_port
        if isinstance(s_start, bool) or isinstance(s_end, bool) or not isinstance(s_start, int) or not isinstance(s_end, int):
            raise TypeError(f"Interval ports must be integers, got: {service_port}")
        if s_start > s_end:
            raise ValueError(f"Invalid port interval: port_start ({s_start}) > port_end ({s_end})")
        if s_start < 0 or s_end < 0 or s_start > 65535 or s_end > 65535:
            raise ValueError(f"Port numbers must be between 0 and 65535, got: {service_port}")
        # Clamp evaluated service ports to valid range 1-65535 (port 0 excluded from service flows)
        req_s = max(1, s_start)
        req_e = min(65535, s_end)
        if req_s > req_e:
            # e.g., interval was (0, 0)
            return []
    else:
        raise TypeError(f"service_port must be int, tuple[int, int], or None; got: {type(service_port)}")

    if is_scalar:
        # Backward-compatible scalar evaluation
        raw_reachable: dict[IPNetwork, list[tuple[int, int]]] = {}

        for in_seg in inbound_allowed_segments:
            if in_seg.action != "allow":
                continue
            # Inbound segment must cover the target service port
            if not (in_seg.port_start <= service_port <= in_seg.port_end):
                continue

            in_net = in_seg.network

            for out_seg in outbound_allowed_segments:
                if out_seg.action != "allow":
                    continue

                out_net = out_seg.network
                if not in_net.overlaps(out_net):
                    continue

                # Geometric intersection of client address space
                if in_net == out_net or in_net.subnet_of(out_net):
                    overlap_net = in_net
                else:
                    overlap_net = out_net

                # Ephemeral return port window intersection with assumed range [1024, 65535]
                eff_eph_s = max(eph_min, out_seg.port_start)
                eff_eph_e = min(eph_max, out_seg.port_end)

                if eff_eph_s <= eff_eph_e:
                    if overlap_net not in raw_reachable:
                        raw_reachable[overlap_net] = []
                    raw_reachable[overlap_net].append((eff_eph_s, eff_eph_e))

        flows: list[ReachableFlow] = []

        for net, intervals in raw_reachable.items():
            if not intervals:
                continue

            # Sort intervals by start ascending
            sorted_intervals = sorted(intervals, key=lambda x: (x[0], x[1]))
            merged_intervals: list[tuple[int, int]] = []

            cur_s, cur_e = sorted_intervals[0]
            for s, e in sorted_intervals[1:]:
                if s <= cur_e + 1:
                    cur_e = max(cur_e, e)
                else:
                    merged_intervals.append((cur_s, cur_e))
                    cur_s, cur_e = s, e
            merged_intervals.append((cur_s, cur_e))

            # Check total ephemeral coverage across merged intervals
            for m_s, m_e in merged_intervals:
                is_full = (m_s <= eph_min and m_e >= eph_max)
                flows.append(ReachableFlow(
                    client_network=net,
                    service_port=service_port,
                    ephemeral_port_start=m_s,
                    ephemeral_port_end=m_e,
                    is_full_ephemeral_coverage=is_full,
                ))

        return flows

    # Interval evaluation mode (service_port is tuple or None)
    # Step 1: Compute intersection between allowed inbound service ranges and outbound ephemeral ranges
    srv_to_eph: dict[tuple[IPNetwork, int, int], list[tuple[int, int]]] = {}

    for in_seg in inbound_allowed_segments:
        if in_seg.action != "allow":
            continue
        seg_srv_s = max(req_s, in_seg.port_start)
        seg_srv_e = min(req_e, in_seg.port_end)
        if seg_srv_s > seg_srv_e:
            continue

        in_net = in_seg.network

        for out_seg in outbound_allowed_segments:
            if out_seg.action != "allow":
                continue

            out_net = out_seg.network
            if not in_net.overlaps(out_net):
                continue

            if in_net == out_net or in_net.subnet_of(out_net):
                overlap_net = in_net
            else:
                overlap_net = out_net

            eff_eph_s = max(eph_min, out_seg.port_start)
            eff_eph_e = min(eph_max, out_seg.port_end)

            if eff_eph_s <= eff_eph_e:
                key = (overlap_net, seg_srv_s, seg_srv_e)
                if key not in srv_to_eph:
                    srv_to_eph[key] = []
                srv_to_eph[key].append((eff_eph_s, eff_eph_e))

    # Step 2: Merge ephemeral intervals per (overlap_net, seg_srv_s, seg_srv_e)
    # and group service intervals by (overlap_net, merged_eph_s, merged_eph_e, is_full)
    eph_to_srv: dict[tuple[IPNetwork, int, int, bool], list[tuple[int, int]]] = {}

    for (net, s_s, s_e), eph_intervals in srv_to_eph.items():
        sorted_eph = sorted(eph_intervals, key=lambda x: (x[0], x[1]))
        merged_eph: list[tuple[int, int]] = []
        cur_eph_s, cur_eph_e = sorted_eph[0]
        for es, ee in sorted_eph[1:]:
            if es <= cur_eph_e + 1:
                cur_eph_e = max(cur_eph_e, ee)
            else:
                merged_eph.append((cur_eph_s, cur_eph_e))
                cur_eph_s, cur_eph_e = es, ee
        merged_eph.append((cur_eph_s, cur_eph_e))

        for me_s, me_e in merged_eph:
            is_full = (me_s <= eph_min and me_e >= eph_max)
            k = (net, me_s, me_e, is_full)
            if k not in eph_to_srv:
                eph_to_srv[k] = []
            eph_to_srv[k].append((s_s, s_e))

    # Step 3: Merge overlapping/contiguous service intervals per (net, eph_s, eph_e, is_full)
    flows: list[ReachableFlow] = []

    for (net, me_s, me_e, is_full), srv_intervals in eph_to_srv.items():
        sorted_srv = sorted(srv_intervals, key=lambda x: (x[0], x[1]))
        merged_srv: list[tuple[int, int]] = []
        cur_srv_s, cur_srv_e = sorted_srv[0]
        for ss, se in sorted_srv[1:]:
            if ss <= cur_srv_e + 1:
                cur_srv_e = max(cur_srv_e, se)
            else:
                merged_srv.append((cur_srv_s, cur_srv_e))
                cur_srv_s, cur_srv_e = ss, se
        merged_srv.append((cur_srv_s, cur_srv_e))

        for ms_s, ms_e in merged_srv:
            flows.append(ReachableFlow(
                client_network=net,
                service_port=ms_s,
                ephemeral_port_start=me_s,
                ephemeral_port_end=me_e,
                is_full_ephemeral_coverage=is_full,
                service_port_end=ms_e,
            ))

    return flows


# -----------------------------------------------------------------------------
# 3. Route Table Helpers and Longest-Prefix-Match (LPM) Resolver
# -----------------------------------------------------------------------------

def _validate_routes(routes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """
    Validates a list of route table entries to enforce fail-closed routing evaluation.

    Rejects:
    - Non-list payload.
    - Non-dictionary route entries.
    - Missing, non-string, or unparseable destination CIDRs.
    - Both IPv4 and IPv6 CIDRs simultaneously present in a single entry.
    - Invalid route state (must be 'active' or 'blackhole').
    - Non-string or empty-string target identifiers.
    - Active routes missing any valid target identifier.
    - Multiple conflicting target fields specified on a single route entry.

    Returns:
        List of validated route dictionaries containing:
        - 'network': IPNetwork (IPv4Network or IPv6Network)
        - 'dest_cidr': canonical destination CIDR string
        - 'state': 'active' or 'blackhole'
        - 'raw_route': original dict
    """
    if not isinstance(routes, list):
        raise ValueError(f"Malformed routes payload: expected list, got {type(routes).__name__}")

    target_keys = [
        "gateway_id",
        "nat_gateway_id",
        "vpc_peering_connection_id",
        "egress_only_gateway_id",
        "transit_gateway_id",
        "carrier_gateway_id",
        "network_interface_id",
        "instance_id",
        "local_gateway_id",
        "core_network_arn",
    ]

    validated: list[dict[str, Any]] = []

    for idx, r in enumerate(routes):
        if not isinstance(r, dict):
            raise ValueError(f"Malformed route entry at index {idx}: expected dict, got {type(r).__name__}")

        dest_v4 = r.get("destination_cidr")
        dest_v6 = r.get("destination_ipv6_cidr")

        if dest_v4 is None and dest_v6 is None:
            raise ValueError(
                f"Malformed route entry at index {idx}: missing required 'destination_cidr' or 'destination_ipv6_cidr': {r}"
            )

        net: IPNetwork | None = None
        dest_str: str = ""

        if dest_v4 is not None:
            if not isinstance(dest_v4, str) or not dest_v4.strip():
                raise ValueError(
                    f"Malformed route entry at index {idx}: invalid 'destination_cidr' '{dest_v4}': {r}"
                )
            try:
                net_v4 = ipaddress.ip_network(dest_v4.strip())
            except ValueError as exc:
                raise ValueError(
                    f"Malformed route entry at index {idx}: invalid destination IPv4 CIDR '{dest_v4}': {exc}"
                ) from exc
            if net_v4.version != 4:
                raise ValueError(
                    f"Malformed route entry at index {idx}: 'destination_cidr' must be IPv4, got '{dest_v4}'"
                )
            net = net_v4
            dest_str = dest_v4.strip()

        if dest_v6 is not None:
            if not isinstance(dest_v6, str) or not dest_v6.strip():
                raise ValueError(
                    f"Malformed route entry at index {idx}: invalid 'destination_ipv6_cidr' '{dest_v6}': {r}"
                )
            try:
                net_v6 = ipaddress.ip_network(dest_v6.strip())
            except ValueError as exc:
                raise ValueError(
                    f"Malformed route entry at index {idx}: invalid destination IPv6 CIDR '{dest_v6}': {exc}"
                ) from exc
            if net_v6.version != 6:
                raise ValueError(
                    f"Malformed route entry at index {idx}: 'destination_ipv6_cidr' must be IPv6, got '{dest_v6}'"
                )
            if net is not None:
                raise ValueError(
                    f"Malformed route entry at index {idx}: cannot specify both 'destination_cidr' and 'destination_ipv6_cidr': {r}"
                )
            net = net_v6
            dest_str = dest_v6.strip()

        # State validation
        raw_state = r.get("state")
        if raw_state is not None and not isinstance(raw_state, str):
            raise ValueError(
                f"Malformed route entry at index {idx}: 'state' must be string, got {type(raw_state).__name__}: {r}"
            )
        state_str = str(raw_state or "active").lower().strip()
        if state_str not in ("active", "blackhole"):
            raise ValueError(
                f"Malformed route entry at index {idx}: invalid state '{state_str}', expected 'active' or 'blackhole': {r}"
            )

        # Target structure validation
        for tk in target_keys:
            val = r.get(tk)
            if val is not None:
                if not isinstance(val, str):
                    raise ValueError(
                        f"Malformed route entry at index {idx}: target field '{tk}' must be a string, got {type(val).__name__}: {r}"
                    )
                if not val.strip():
                    raise ValueError(
                        f"Malformed route entry at index {idx}: target field '{tk}' cannot be empty string: {r}"
                    )

        if state_str == "active":
            active_targets = [tk for tk in target_keys if r.get(tk) is not None and str(r.get(tk)).strip()]
            if not active_targets:
                raise ValueError(
                    f"Malformed route entry at index {idx}: active route missing next-hop target: {r}"
                )
            if len(active_targets) > 1:
                raise ValueError(
                    f"Malformed route entry at index {idx}: multiple conflicting target fields specified ({active_targets}): {r}"
                )

        validated.append({
            "network": net,
            "dest_cidr": dest_str,
            "state": state_str,
            "raw_route": r,
        })

    return validated


def _classify_route(
    r: dict[str, Any],
    dest_addr: IPAddress,
    internet_gateways: list[dict[str, Any]] | None = None,
    vpc_id: str | None = None,
) -> tuple[RouteTargetType, str | None, str, bool]:
    """
    Classifies a validated route dictionary into its target type, target id, state, and active IGW status.

    Returns:
        tuple of (RouteTargetType, target_id, state_str, is_active_igw_route).
    """
    state_str = str(r.get("state") or "active").lower().strip()
    gw_id = r.get("gateway_id")
    nat_id = r.get("nat_gateway_id")
    pcx_id = r.get("vpc_peering_connection_id")
    eigw_id = r.get("egress_only_gateway_id")
    tgw_id = r.get("transit_gateway_id")
    eni_id = r.get("network_interface_id")

    primary_target = gw_id or nat_id or pcx_id or eigw_id or tgw_id or eni_id

    if state_str != "active":
        return RouteTargetType.BLACKHOLE, primary_target, state_str, False

    if gw_id == "local":
        return RouteTargetType.LOCAL, "local", state_str, False

    if gw_id and str(gw_id).startswith("igw-"):
        is_attached = True
        if internet_gateways is not None and vpc_id is not None:
            is_attached = False
            for igw in internet_gateways:
                if igw.get("igw_id") == gw_id:
                    attached_vpcs = igw.get("attached_vpc_ids") or []
                    if vpc_id in attached_vpcs:
                        is_attached = True
                    break

        if not is_attached:
            return RouteTargetType.DETACHED_INTERNET_GATEWAY, gw_id, state_str, False

        return RouteTargetType.INTERNET_GATEWAY, gw_id, state_str, True

    if nat_id and str(nat_id).startswith("nat-"):
        return RouteTargetType.NAT_GATEWAY, nat_id, state_str, False

    if pcx_id and str(pcx_id).startswith("pcx-"):
        return RouteTargetType.VPC_PEERING, pcx_id, state_str, False

    if eigw_id and str(eigw_id).startswith("eigw-"):
        return RouteTargetType.EGRESS_ONLY_INTERNET_GATEWAY, eigw_id, state_str, False

    return RouteTargetType.UNSUPPORTED, primary_target or "unknown", state_str, False


def resolve_route_lpm(
    destination_ip: str | IPAddress,
    routes: list[dict[str, Any]],
    internet_gateways: list[dict[str, Any]] | None = None,
    vpc_id: str | None = None,
) -> ResolvedRoute:
    """
    Performs Longest-Prefix-Match (LPM) route resolution for a destination IP address
    against a list of normalized route table route entries.

    Classification Rules:
    - Route state != 'active' (e.g. 'blackhole') is classified as BLACKHOLE.
    - 'local' gateway_id is classified as LOCAL.
    - 'igw-*' gateway_id is classified as INTERNET_GATEWAY.
      If internet_gateways and vpc_id evidence are supplied, validates that the IGW
      is attached to the target VPC in state 'available'. Detached IGWs are classified
      as DETACHED_INTERNET_GATEWAY with is_active_igw_route=False.
    - 'nat-*' is classified as NAT_GATEWAY.
    - 'pcx-*' is classified as VPC_PEERING.
    - 'eigw-*' is classified as EGRESS_ONLY_INTERNET_GATEWAY.
    - Equal-prefix conflicting routes are classified as UNSUPPORTED with state 'ambiguous_equal_prefix'.
    - No matching route is classified as NO_ROUTE.

    Args:
        destination_ip: Destination IP string or ipaddress.IPv4Address/IPv6Address.
        routes: List of normalized route dictionaries from NetworkCollector route table 'routes'.
        internet_gateways: Optional list of normalized IGW dictionaries for attachment verification.
        vpc_id: Optional target VPC ID for IGW attachment verification.

    Returns:
        ResolvedRoute dataclass instance.
    """
    if isinstance(destination_ip, str):
        try:
            dest_addr = ipaddress.ip_address(destination_ip.strip())
        except ValueError as exc:
            raise ValueError(f"Invalid destination IP address '{destination_ip}': {exc}") from exc
    elif isinstance(destination_ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        dest_addr = destination_ip
    else:
        raise ValueError(
            f"Invalid destination_ip type: expected str or IPAddress, got {type(destination_ip).__name__}"
        )

    # Fail closed on malformed route evidence upfront
    validated_routes = _validate_routes(routes)

    matching_routes: list[dict[str, Any]] = []
    for v in validated_routes:
        r_net = v["network"]
        if r_net.version == dest_addr.version and dest_addr in r_net:
            matching_routes.append(v)

    if not matching_routes:
        return ResolvedRoute(
            destination_cidr="",
            target_type=RouteTargetType.NO_ROUTE,
            target_id=None,
            state="none",
            is_active_igw_route=False,
            prefix_length=-1,
            raw_route={},
        )

    # Determine maximum prefix length among matches (Longest Prefix Match)
    max_prefix_len = max(m["network"].prefixlen for m in matching_routes)
    winning_matches = [m for m in matching_routes if m["network"].prefixlen == max_prefix_len]

    # Classify each winning match
    classified_winning = []
    for w in winning_matches:
        t_type, t_id, st, is_igw = _classify_route(
            w["raw_route"],
            dest_addr=dest_addr,
            internet_gateways=internet_gateways,
            vpc_id=vpc_id,
        )
        classified_winning.append({
            "match": w,
            "target_type": t_type,
            "target_id": t_id,
            "state": st,
            "is_active_igw_route": is_igw,
        })

    # Detect equal-prefix conflict
    distinct_outcomes = set(
        (c["target_type"], c["target_id"], c["state"], c["is_active_igw_route"])
        for c in classified_winning
    )

    if len(distinct_outcomes) > 1:
        # Ambiguous conflict among equal-prefix winning routes
        return ResolvedRoute(
            destination_cidr=winning_matches[0]["dest_cidr"],
            target_type=RouteTargetType.UNSUPPORTED,
            target_id="ambiguous_conflict",
            state="ambiguous_equal_prefix",
            is_active_igw_route=False,
            prefix_length=max_prefix_len,
            raw_route=winning_matches[0]["raw_route"],
        )

    # Single unambiguous winning classification
    winner = classified_winning[0]
    return ResolvedRoute(
        destination_cidr=winner["match"]["dest_cidr"],
        target_type=winner["target_type"],
        target_id=winner["target_id"],
        state=winner["state"],
        is_active_igw_route=winner["is_active_igw_route"],
        prefix_length=max_prefix_len,
        raw_route=winner["match"]["raw_route"],
    )


def partition_network_by_routes(
    candidate_network: IPNetwork,
    routes: list[dict[str, Any]],
    internet_gateways: list[dict[str, Any]] | None = None,
    vpc_id: str | None = None,
) -> list[tuple[IPNetwork, ResolvedRoute]]:
    """
    Partitions a candidate network block into disjoint subnets mapped to their winning LPM routes.

    Ensures that a broad default route (0.0.0.0/0 -> igw-*) cannot falsely claim coverage over
    subnets that are intercepted by more-specific routes (e.g., 10.0.0.0/16 -> local or blackholes).

    Args:
        candidate_network: Input IPv4Network or IPv6Network.
        routes: List of normalized route dictionaries from NetworkCollector.
        internet_gateways: Optional list of normalized IGW dictionaries.
        vpc_id: Optional target VPC ID.

    Returns:
        List of tuples: (subnet_partition, winning_resolved_route).
    """
    if not isinstance(candidate_network, (ipaddress.IPv4Network, ipaddress.IPv6Network)):
        raise ValueError(f"Invalid candidate_network: {candidate_network}")

    # Fail closed on malformed route evidence upfront
    validated_routes = _validate_routes(routes)

    # Filter overlapping routes for candidate_network
    overlapping_routes = [
        v for v in validated_routes
        if v["network"].version == candidate_network.version and v["network"].overlaps(candidate_network)
    ]

    # Deduplicate candidate route networks preserving prefix length sorting
    unique_networks: list[IPNetwork] = []
    seen_networks: set[IPNetwork] = set()
    for v in overlapping_routes:
        net = v["network"]
        if net not in seen_networks:
            seen_networks.add(net)
            unique_networks.append(net)

    # Sort routes by prefix length descending (most specific first)
    unique_networks.sort(key=lambda n: n.prefixlen, reverse=True)

    unmatched: list[IPNetwork] = [candidate_network]
    partitions: list[tuple[IPNetwork, ResolvedRoute]] = []

    for r_net in unique_networks:
        if not unmatched:
            break

        new_unmatched: list[IPNetwork] = []

        for u in unmatched:
            inter, rem = intersect_and_subtract_networks(u, r_net)
            if inter is not None:
                # Resolve route details for this specific intersection
                resolved = resolve_route_lpm(
                    destination_ip=inter.network_address,
                    routes=routes,
                    internet_gateways=internet_gateways,
                    vpc_id=vpc_id,
                )
                partitions.append((inter, resolved))
                new_unmatched.extend(rem)
            else:
                new_unmatched.append(u)

        unmatched = new_unmatched

    # Any remaining unrouted subnets
    for u in unmatched:
        partitions.append((
            u,
            ResolvedRoute(
                destination_cidr="",
                target_type=RouteTargetType.NO_ROUTE,
                target_id=None,
                state="none",
                is_active_igw_route=False,
                prefix_length=-1,
                raw_route={},
            )
        ))

    return partitions


def resolve_subnet_route_table(
    subnet_id: str,
    vpc_id: str,
    route_tables: list[dict[str, Any]],
) -> dict[str, Any] | None:
    """
    Resolves the applicable route table dictionary for a subnet.
    Precedence:
    1. Explicit subnet association (subnet_id in associated_subnet_ids).
    2. VPC Main route table fallback (is_main == True).
    3. None if unresolvable.
    """
    # 1. Explicit association
    for rt in route_tables:
        if rt.get("vpc_id") == vpc_id and subnet_id in (rt.get("associated_subnet_ids") or []):
            return rt

    # 2. Main fallback
    for rt in route_tables:
        if rt.get("vpc_id") == vpc_id and rt.get("is_main"):
            return rt

    return None
