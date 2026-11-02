"""
Unit tests for CloudSentinel Core Network Evaluator Engine (Sub-Milestone 3B).

Tests offline, deterministic algorithms in cloudsentinel/rules/network/evaluator.py:
1. 2D Ordered NACL rule evaluation (CIDR x PortRange) with first-match semantics.
2. Cross-direction inbound/outbound correlation and client ephemeral-port window tracking.
3. Route table Longest-Prefix-Match (LPM) resolution and candidate network partitioning.

Guaranteed 100% offline using synthetic in-memory data structures. Zero live AWS calls.
"""

from __future__ import annotations

import ipaddress
import pytest

from cloudsentinel.rules.network.evaluator import (
    Evaluated2DSegment,
    ReachableFlow,
    ResolvedRoute,
    RouteTargetType,
    correlate_cross_direction_traffic,
    evaluate_nacl_2d,
    intersect_and_subtract_networks,
    intersect_and_subtract_ports,
    partition_network_by_routes,
    resolve_route_lpm,
    resolve_subnet_route_table,
)


# =============================================================================
# 1. 2D Ordered NACL Evaluation Tests
# =============================================================================

class TestNacl2DEvaluator:
    """Test suite for evaluate_nacl_2d and 1D geometric math primitives."""

    def test_primitive_network_intersection_and_subtraction(self):
        """Test geometric CIDR intersection and subtraction."""
        c1 = ipaddress.ip_network("198.51.100.0/24")
        c2 = ipaddress.ip_network("198.51.100.0/25")
        inter, rem = intersect_and_subtract_networks(c1, c2)
        assert inter == ipaddress.ip_network("198.51.100.0/25")
        assert rem == [ipaddress.ip_network("198.51.100.128/25")]

        # Disjoint
        c3 = ipaddress.ip_network("203.0.113.0/24")
        inter_disjoint, rem_disjoint = intersect_and_subtract_networks(c1, c3)
        assert inter_disjoint is None
        assert rem_disjoint == [c1]

        # Candidate is subnet of rule
        inter_sub, rem_sub = intersect_and_subtract_networks(c2, c1)
        assert inter_sub == c2
        assert rem_sub == []

    def test_primitive_port_intersection_and_subtraction(self):
        """Test integer port interval intersection and subtraction."""
        cand_p = (1024, 65535)
        rule_p = (1024, 32767)
        inter, rem = intersect_and_subtract_ports(cand_p, rule_p)
        assert inter == (1024, 32767)
        assert rem == [(32768, 65535)]

        # Interior sub-interval produces two remainders
        cand_wide = (1, 1000)
        rule_mid = (100, 200)
        inter_mid, rem_mid = intersect_and_subtract_ports(cand_wide, rule_mid)
        assert inter_mid == (100, 200)
        assert rem_mid == [(1, 99), (201, 1000)]

        # Disjoint port intervals
        cand_disjoint = (80, 80)
        rule_disjoint = (443, 443)
        inter_d, rem_d = intersect_and_subtract_ports(cand_disjoint, rule_disjoint)
        assert inter_d is None
        assert rem_d == [(80, 80)]

    def test_nacl_full_cidr_and_full_port_match(self):
        """A single matching ALLOW rule consumes 100% of candidate traffic."""
        cand_net = ipaddress.ip_network("198.51.100.0/24")
        cand_ports = (80, 80)
        rules = [
            {
                "rule_number": 100,
                "rule_action": "allow",
                "protocol": "6",
                "cidr_block": "198.51.100.0/24",
                "from_port": 80,
                "to_port": 80,
            }
        ]
        segments = evaluate_nacl_2d(cand_net, cand_ports, "6", rules)
        assert len(segments) == 1
        assert segments[0].network == cand_net
        assert segments[0].port_start == 80
        assert segments[0].port_end == 80
        assert segments[0].action == "allow"
        assert segments[0].rule_number == 100

    def test_nacl_partial_cidr_overlap_first_match(self):
        """Rule covers subset of candidate CIDR; remainder passes to subsequent rules."""
        cand_net = ipaddress.ip_network("198.51.100.0/24")
        cand_ports = (22, 22)
        rules = [
            {
                "rule_number": 50,
                "rule_action": "deny",
                "protocol": "6",
                "cidr_block": "198.51.100.0/25",
                "from_port": 22,
                "to_port": 22,
            },
            {
                "rule_number": 100,
                "rule_action": "allow",
                "protocol": "6",
                "cidr_block": "0.0.0.0/0",
                "from_port": 22,
                "to_port": 22,
            },
        ]
        segments = evaluate_nacl_2d(cand_net, cand_ports, "6", rules)
        assert len(segments) == 2

        # 198.51.100.0/25 matches Rule 50 first -> DENY
        seg_deny = next(s for s in segments if s.network == ipaddress.ip_network("198.51.100.0/25"))
        assert seg_deny.action == "deny"
        assert seg_deny.rule_number == 50

        # Remainder 198.51.100.128/25 matches Rule 100 -> ALLOW
        seg_allow = next(s for s in segments if s.network == ipaddress.ip_network("198.51.100.128/25"))
        assert seg_allow.action == "allow"
        assert seg_allow.rule_number == 100

    def test_nacl_cidr_match_with_no_port_match(self):
        """Rule matches IP range but not port; candidate traffic passes unchanged."""
        cand_net = ipaddress.ip_network("198.51.100.0/24")
        cand_ports = (80, 80)
        rules = [
            {
                "rule_number": 100,
                "rule_action": "deny",
                "protocol": "6",
                "cidr_block": "0.0.0.0/0",
                "from_port": 443,
                "to_port": 443,
            }
        ]
        segments = evaluate_nacl_2d(cand_net, cand_ports, "6", rules)
        assert len(segments) == 1
        assert segments[0].action == "implicit_deny"
        assert segments[0].rule_number is None

    def test_nacl_port_match_with_no_cidr_match(self):
        """Rule matches port but CIDR is disjoint; candidate passes unchanged."""
        cand_net = ipaddress.ip_network("198.51.100.0/24")
        cand_ports = (80, 80)
        rules = [
            {
                "rule_number": 100,
                "rule_action": "allow",
                "protocol": "6",
                "cidr_block": "203.0.113.0/24",
                "from_port": 80,
                "to_port": 80,
            }
        ]
        segments = evaluate_nacl_2d(cand_net, cand_ports, "6", rules)
        assert len(segments) == 1
        assert segments[0].action == "implicit_deny"
        assert segments[0].rule_number is None

    def test_nacl_two_dimensional_interleaved_overlap(self):
        """Compound 2D test: Rule 100 denies /25 and ports 1024-32767; Rule 110 allows all."""
        cand_net = ipaddress.ip_network("198.51.100.0/24")
        cand_ports = (1024, 65535)
        rules = [
            {
                "rule_number": 100,
                "rule_action": "deny",
                "protocol": "6",
                "cidr_block": "198.51.100.0/25",
                "from_port": 1024,
                "to_port": 32767,
            },
            {
                "rule_number": 110,
                "rule_action": "allow",
                "protocol": "6",
                "cidr_block": "0.0.0.0/0",
                "from_port": 1024,
                "to_port": 65535,
            },
        ]
        segments = evaluate_nacl_2d(cand_net, cand_ports, "6", rules)
        assert len(segments) == 3

        # 1. 198.51.100.0/25 ports 1024-32767 -> DENY (Rule 100)
        s1 = next(
            s for s in segments
            if s.network == ipaddress.ip_network("198.51.100.0/25") and s.port_start == 1024 and s.port_end == 32767
        )
        assert s1.action == "deny"
        assert s1.rule_number == 100

        # 2. 198.51.100.0/25 ports 32768-65535 -> ALLOW (Rule 110)
        s2 = next(
            s for s in segments
            if s.network == ipaddress.ip_network("198.51.100.0/25") and s.port_start == 32768 and s.port_end == 65535
        )
        assert s2.action == "allow"
        assert s2.rule_number == 110

        # 3. 198.51.100.128/25 ports 1024-65535 -> ALLOW (Rule 110)
        s3 = next(
            s for s in segments
            if s.network == ipaddress.ip_network("198.51.100.128/25") and s.port_start == 1024 and s.port_end == 65535
        )
        assert s3.action == "allow"
        assert s3.rule_number == 110

    def test_nacl_protocol_minus_one_wildcard(self):
        """Protocol -1 matches any transport protocol and port range."""
        cand_net = ipaddress.ip_network("0.0.0.0/0")
        cand_ports = (22, 22)
        rules = [
            {
                "rule_number": 100,
                "rule_action": "allow",
                "protocol": "-1",
                "cidr_block": "0.0.0.0/0",
                "from_port": None,
                "to_port": None,
            }
        ]
        segments = evaluate_nacl_2d(cand_net, cand_ports, "6", rules)
        assert len(segments) == 1
        assert segments[0].action == "allow"
        assert segments[0].rule_number == 100

    def test_nacl_protocol_mismatch_ignored(self):
        """Rule protocol UDP 17 does not match candidate protocol TCP 6."""
        cand_net = ipaddress.ip_network("0.0.0.0/0")
        cand_ports = (53, 53)
        rules = [
            {
                "rule_number": 100,
                "rule_action": "allow",
                "protocol": "17",
                "cidr_block": "0.0.0.0/0",
                "from_port": 53,
                "to_port": 53,
            }
        ]
        segments = evaluate_nacl_2d(cand_net, cand_ports, "6", rules)
        assert len(segments) == 1
        assert segments[0].action == "implicit_deny"

    def test_nacl_ipv6_evaluation_separate(self):
        """IPv6 candidate evaluates cleanly against IPv6 rules without IPv4 contamination."""
        cand_net = ipaddress.ip_network("2001:db8::/32")
        cand_ports = (443, 443)
        rules = [
            {
                "rule_number": 100,
                "rule_action": "allow",
                "protocol": "6",
                "ipv6_cidr_block": "2001:db8::/32",
                "from_port": 443,
                "to_port": 443,
            },
            {
                "rule_number": 110,
                "rule_action": "deny",
                "protocol": "6",
                "cidr_block": "0.0.0.0/0",  # IPv4 rule must be skipped
                "from_port": 443,
                "to_port": 443,
            },
        ]
        segments = evaluate_nacl_2d(cand_net, cand_ports, "6", rules)
        assert len(segments) == 1
        assert segments[0].action == "allow"
        assert segments[0].rule_number == 100

    def test_nacl_malformed_candidate_network_and_ports_fail_closed(self):
        """Malformed candidate network and candidate port ranges fail closed with ValueError."""
        with pytest.raises(ValueError, match="Invalid candidate_network"):
            evaluate_nacl_2d("not_a_network", (80, 80), "6", [])  # type: ignore

        with pytest.raises(ValueError, match="Invalid candidate_port_range"):
            evaluate_nacl_2d(ipaddress.ip_network("10.0.0.0/24"), (80, 79), "6", [])

        with pytest.raises(ValueError, match="Invalid candidate_port_range"):
            evaluate_nacl_2d(ipaddress.ip_network("10.0.0.0/24"), (-1, 80), "6", [])

        with pytest.raises(ValueError, match="Invalid candidate_port_range"):
            evaluate_nacl_2d(ipaddress.ip_network("10.0.0.0/24"), (80, 70000), "6", [])

    def test_nacl_malformed_cidr_in_earlier_deny_rule_fails_closed(self):
        """
        Malformed CIDR in an earlier DENY rule followed by a valid ALLOW rule MUST raise
        ValueError immediately and fail closed. The evaluator must never silently skip
        the malformed rule to let the subsequent ALLOW rule consume candidate traffic.
        """
        rules = [
            {
                "rule_number": 10,
                "rule_action": "deny",
                "protocol": "6",
                "cidr_block": "invalid_cidr_string",
                "from_port": 80,
                "to_port": 80,
            },
            {
                "rule_number": 20,
                "rule_action": "allow",
                "protocol": "6",
                "cidr_block": "0.0.0.0/0",
                "from_port": 80,
                "to_port": 80,
            },
        ]
        with pytest.raises(ValueError, match="Malformed NACL rule 10.*invalid CIDR"):
            evaluate_nacl_2d(ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6", rules)

    def test_nacl_missing_and_invalid_rule_numbers_fail_closed(self):
        """Missing, non-integer, or out-of-range rule numbers fail closed with ValueError."""
        # Missing rule_number
        with pytest.raises(ValueError, match="missing required 'rule_number'"):
            evaluate_nacl_2d(
                ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6",
                [{"rule_action": "allow", "cidr_block": "0.0.0.0/0"}]
            )

        # Non-integer rule_number
        with pytest.raises(ValueError, match="non-integer 'rule_number'"):
            evaluate_nacl_2d(
                ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6",
                [{"rule_number": "not_an_int", "rule_action": "allow", "cidr_block": "0.0.0.0/0"}]
            )

        # Out-of-range rule_numbers (< 1 or > 32767)
        with pytest.raises(ValueError, match="out of range"):
            evaluate_nacl_2d(
                ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6",
                [{"rule_number": 0, "rule_action": "allow", "cidr_block": "0.0.0.0/0"}]
            )

        with pytest.raises(ValueError, match="out of range"):
            evaluate_nacl_2d(
                ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6",
                [{"rule_number": 32768, "rule_action": "allow", "cidr_block": "0.0.0.0/0"}]
            )

    def test_nacl_non_dictionary_rule_entry_fails_closed(self):
        """Non-dictionary rule entry or non-list rules payload fails closed with ValueError."""
        with pytest.raises(ValueError, match="Malformed rules payload"):
            evaluate_nacl_2d(ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6", "not_a_list")  # type: ignore

        with pytest.raises(ValueError, match="Malformed NACL rule entry at index 0"):
            evaluate_nacl_2d(ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6", ["not_a_dict"])  # type: ignore

    def test_nacl_invalid_numeric_and_partial_ports_fail_closed(self):
        """Non-numeric, out-of-range, and partial port definitions fail closed with ValueError."""
        # Non-numeric port
        with pytest.raises(ValueError, match="non-numeric port values"):
            evaluate_nacl_2d(
                ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6",
                [{
                    "rule_number": 100,
                    "rule_action": "allow",
                    "protocol": "6",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": "bad_port",
                    "to_port": 80,
                }]
            )

        # Out-of-range port
        with pytest.raises(ValueError, match="port values out of range"):
            evaluate_nacl_2d(
                ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6",
                [{
                    "rule_number": 100,
                    "rule_action": "allow",
                    "protocol": "6",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 80,
                    "to_port": 70000,
                }]
            )

        # Partial port range (from_port defined, to_port None)
        with pytest.raises(ValueError, match="partial port range defined"):
            evaluate_nacl_2d(
                ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6",
                [{
                    "rule_number": 100,
                    "rule_action": "allow",
                    "protocol": "6",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 80,
                    "to_port": None,
                }]
            )

    def test_nacl_inverted_port_range_fails_closed(self):
        """Inverted port range (from_port > to_port) fails closed with ValueError."""
        with pytest.raises(ValueError, match="inverted port range"):
            evaluate_nacl_2d(
                ipaddress.ip_network("0.0.0.0/0"), (80, 80), "6",
                [{
                    "rule_number": 100,
                    "rule_action": "allow",
                    "protocol": "6",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 443,
                    "to_port": 80,
                }]
            )


# =============================================================================
# 2. Cross-Direction Traffic Correlation Tests
# =============================================================================

class TestCrossDirectionCorrelation:
    """Test suite for correlate_cross_direction_traffic."""

    def test_cross_direction_full_overlap_and_full_ephemeral_window(self):
        """Identical inbound/outbound CIDRs with full ephemeral return range [1024, 65535]."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=443,
                port_end=443,
                action="allow",
                rule_number=100,
            )
        ]
        out_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=1024,
                port_end=65535,
                action="allow",
                rule_number=100,
            )
        ]
        flows = correlate_cross_direction_traffic(in_segs, out_segs, service_port=443, candidate_protocol="6")
        assert len(flows) == 1
        assert flows[0].client_network == ipaddress.ip_network("0.0.0.0/0")
        assert flows[0].service_port == 443
        assert flows[0].ephemeral_port_start == 1024
        assert flows[0].ephemeral_port_end == 65535
        assert flows[0].is_full_ephemeral_coverage is True

    def test_cross_direction_disjoint_cidrs_produce_empty_reachable_set(self):
        """Inbound /25 and Outbound /25 are disjoint; reachable flow must be EMPTY."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("198.51.100.0/25"),
                port_start=80,
                port_end=80,
                action="allow",
                rule_number=100,
            )
        ]
        out_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("198.51.100.128/25"),
                port_start=1024,
                port_end=65535,
                action="allow",
                rule_number=100,
            )
        ]
        flows = correlate_cross_direction_traffic(in_segs, out_segs, service_port=80, candidate_protocol="6")
        assert flows == []

    def test_cross_direction_partial_cidr_intersection(self):
        """Inbound /24 and Outbound /25 intersect at /25; only /25 is reachable."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("198.51.100.0/24"),
                port_start=80,
                port_end=80,
                action="allow",
                rule_number=100,
            )
        ]
        out_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("198.51.100.0/25"),
                port_start=1024,
                port_end=65535,
                action="allow",
                rule_number=100,
            )
        ]
        flows = correlate_cross_direction_traffic(in_segs, out_segs, service_port=80, candidate_protocol="6")
        assert len(flows) == 1
        assert flows[0].client_network == ipaddress.ip_network("198.51.100.0/25")
        assert flows[0].is_full_ephemeral_coverage is True

    def test_cross_direction_partial_ephemeral_port_coverage(self):
        """Outbound allows restricted ephemeral sub-window [1024, 32767]; is_full_coverage is False."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=22,
                port_end=22,
                action="allow",
                rule_number=100,
            )
        ]
        out_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=1024,
                port_end=32767,
                action="allow",
                rule_number=100,
            )
        ]
        flows = correlate_cross_direction_traffic(in_segs, out_segs, service_port=22, candidate_protocol="6")
        assert len(flows) == 1
        assert flows[0].ephemeral_port_start == 1024
        assert flows[0].ephemeral_port_end == 32767
        assert flows[0].is_full_ephemeral_coverage is False

    def test_cross_direction_contiguous_ephemeral_intervals_merged(self):
        """Contiguous outbound intervals [1024, 32767] and [32768, 65535] merge to full coverage."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=80,
                port_end=80,
                action="allow",
                rule_number=100,
            )
        ]
        out_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=1024,
                port_end=32767,
                action="allow",
                rule_number=100,
            ),
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=32768,
                port_end=65535,
                action="allow",
                rule_number=110,
            ),
        ]
        flows = correlate_cross_direction_traffic(in_segs, out_segs, service_port=80, candidate_protocol="6")
        assert len(flows) == 1
        assert flows[0].ephemeral_port_start == 1024
        assert flows[0].ephemeral_port_end == 65535
        assert flows[0].is_full_ephemeral_coverage is True

    def test_cross_direction_no_ephemeral_overlap_produces_empty_flow(self):
        """Outbound allows ports 80-80 (non-ephemeral); no ephemeral traffic can return."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=80,
                port_end=80,
                action="allow",
                rule_number=100,
            )
        ]
        out_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=80,
                port_end=80,
                action="allow",
                rule_number=100,
            )
        ]
        flows = correlate_cross_direction_traffic(in_segs, out_segs, service_port=80, candidate_protocol="6")
        assert flows == []


# =============================================================================
# 3. Route Table Longest-Prefix-Match Resolution Tests
# =============================================================================

class TestRouteTableLpmResolver:
    """Test suite for resolve_route_lpm, partition_network_by_routes, and resolve_subnet_route_table."""

    def test_default_igw_route_resolution(self):
        """Default 0.0.0.0/0 route to active IGW attached to VPC resolves to INTERNET_GATEWAY."""
        routes = [
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
            {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]

        resolved = resolve_route_lpm("54.210.1.1", routes, igws, vpc_id="vpc-01")
        assert resolved.target_type == RouteTargetType.INTERNET_GATEWAY
        assert resolved.target_id == "igw-01"
        assert resolved.is_active_igw_route is True
        assert resolved.destination_cidr == "0.0.0.0/0"
        assert resolved.prefix_length == 0

    def test_more_specific_local_route_overrides_default_igw(self):
        """Internal VPC IP 10.0.1.5 resolves to LOCAL (prefix /16) over default IGW (prefix /0)."""
        routes = [
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
            {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]

        resolved = resolve_route_lpm("10.0.1.5", routes, igws, vpc_id="vpc-01")
        assert resolved.target_type == RouteTargetType.LOCAL
        assert resolved.target_id == "local"
        assert resolved.is_active_igw_route is False
        assert resolved.destination_cidr == "10.0.0.0/16"
        assert resolved.prefix_length == 16

    def test_more_specific_blackhole_route_overrides_default_igw(self):
        """Targeted blackhole route /24 overrides default IGW route; classified as BLACKHOLE."""
        routes = [
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
            {"destination_cidr": "198.51.100.0/24", "gateway_id": "igw-01", "state": "blackhole"},
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]

        resolved = resolve_route_lpm("198.51.100.15", routes, igws, vpc_id="vpc-01")
        assert resolved.target_type == RouteTargetType.BLACKHOLE
        assert resolved.is_active_igw_route is False
        assert resolved.destination_cidr == "198.51.100.0/24"
        assert resolved.prefix_length == 24

    def test_detached_internet_gateway_rejected(self):
        """IGW not attached to target VPC is classified as DETACHED_INTERNET_GATEWAY with is_active=False."""
        routes = [
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-detached", "state": "active"},
        ]
        igws = [{"igw_id": "igw-detached", "attached_vpc_ids": ["vpc-other"]}]

        resolved = resolve_route_lpm("54.210.1.1", routes, igws, vpc_id="vpc-01")
        assert resolved.target_type == RouteTargetType.DETACHED_INTERNET_GATEWAY
        assert resolved.is_active_igw_route is False

    def test_nat_gateway_peering_and_egress_only_targets(self):
        """Validates classification of NAT Gateways, Peering, and Egress-Only IGWs."""
        routes = [
            {"destination_cidr": "198.51.100.0/24", "nat_gateway_id": "nat-01", "state": "active"},
            {"destination_cidr": "203.0.113.0/24", "vpc_peering_connection_id": "pcx-01", "state": "active"},
            {"destination_ipv6_cidr": "2001:db8::/32", "egress_only_gateway_id": "eigw-01", "state": "active"},
        ]

        r_nat = resolve_route_lpm("198.51.100.5", routes)
        assert r_nat.target_type == RouteTargetType.NAT_GATEWAY
        assert r_nat.target_id == "nat-01"

        r_pcx = resolve_route_lpm("203.0.113.5", routes)
        assert r_pcx.target_type == RouteTargetType.VPC_PEERING
        assert r_pcx.target_id == "pcx-01"

        r_eigw = resolve_route_lpm("2001:db8::1", routes)
        assert r_eigw.target_type == RouteTargetType.EGRESS_ONLY_INTERNET_GATEWAY
        assert r_eigw.target_id == "eigw-01"

    def test_no_matching_route_resolution(self):
        """IP address with no matching route table entry returns NO_ROUTE."""
        routes = [
            {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"}
        ]
        resolved = resolve_route_lpm("198.51.100.1", routes)
        assert resolved.target_type == RouteTargetType.NO_ROUTE
        assert resolved.is_active_igw_route is False
        assert resolved.prefix_length == -1

    def test_partition_network_by_routes_isolates_specific_routes(self):
        """partition_network_by_routes isolates specific /16 and /25 subnets from 0.0.0.0/0."""
        routes = [
            {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
            {"destination_cidr": "198.51.100.0/25", "gateway_id": "igw-01", "state": "blackhole"},
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]

        cand = ipaddress.ip_network("0.0.0.0/0")
        partitions = partition_network_by_routes(cand, routes, igws, vpc_id="vpc-01")

        # Must contain exact partitions for 10.0.0.0/16 (LOCAL) and 198.51.100.0/25 (BLACKHOLE)
        p_local = next(p for p in partitions if p[0] == ipaddress.ip_network("10.0.0.0/16"))
        assert p_local[1].target_type == RouteTargetType.LOCAL

        p_bh = next(p for p in partitions if p[0] == ipaddress.ip_network("198.51.100.0/25"))
        assert p_bh[1].target_type == RouteTargetType.BLACKHOLE

        # Subnet 198.51.100.128/25 must route to active IGW
        p_igw = next(p for p in partitions if p[0] == ipaddress.ip_network("198.51.100.128/25"))
        assert p_igw[1].target_type == RouteTargetType.INTERNET_GATEWAY
        assert p_igw[1].is_active_igw_route is True

    def test_resolve_subnet_route_table_precedence(self):
        """Tests explicit association precedence over VPC main route table fallback."""
        rts = [
            {"route_table_id": "rt-main", "vpc_id": "vpc-01", "is_main": True, "associated_subnet_ids": []},
            {"route_table_id": "rt-explicit", "vpc_id": "vpc-01", "is_main": False, "associated_subnet_ids": ["sub-01"]},
        ]

        # Explicit association wins
        rt_exp = resolve_subnet_route_table("sub-01", "vpc-01", rts)
        assert rt_exp is not None
        assert rt_exp["route_table_id"] == "rt-explicit"

        # Fallback to main route table
        rt_main = resolve_subnet_route_table("sub-other", "vpc-01", rts)
        assert rt_main is not None
        assert rt_main["route_table_id"] == "rt-main"

        # Unresolvable in different VPC
        rt_none = resolve_subnet_route_table("sub-01", "vpc-99", rts)
        assert rt_none is None

    def test_route_invalid_cidr_in_more_specific_route_fails_closed(self):
        """
        Invalid CIDR in a more-specific route alongside a valid default IGW route
        MUST fail closed and raise ValueError immediately. The broad default IGW
        must never be allowed to win when another route entry is malformed.
        """
        routes = [
            {"destination_cidr": "invalid_cidr_string", "gateway_id": "local", "state": "active"},
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]
        with pytest.raises(ValueError, match="invalid destination IPv4 CIDR 'invalid_cidr_string'"):
            resolve_route_lpm("54.210.1.1", routes, igws, vpc_id="vpc-01")

    def test_route_missing_destination_cidr_fails_closed(self):
        """Missing destination CIDR in a route entry raises ValueError."""
        routes = [
            {"gateway_id": "local", "state": "active"},
        ]
        with pytest.raises(ValueError, match="missing required 'destination_cidr' or 'destination_ipv6_cidr'"):
            resolve_route_lpm("10.0.0.1", routes)

    def test_route_non_dictionary_entry_fails_closed(self):
        """Non-dictionary route entries or non-list routes payload fail closed with ValueError."""
        with pytest.raises(ValueError, match="Malformed routes payload: expected list"):
            resolve_route_lpm("10.0.0.1", "not_a_list")  # type: ignore

        with pytest.raises(ValueError, match="Malformed route entry at index 0: expected dict"):
            resolve_route_lpm("10.0.0.1", ["not_a_dict"])  # type: ignore

    def test_route_malformed_target_structure_fails_closed(self):
        """Malformed target structure (missing target, non-string, conflicting targets, invalid state) fails closed."""
        # Active route missing target
        with pytest.raises(ValueError, match="active route missing next-hop target"):
            resolve_route_lpm("10.0.0.1", [{"destination_cidr": "10.0.0.0/16", "state": "active"}])

        # Target field is non-string
        with pytest.raises(ValueError, match="target field 'gateway_id' must be a string"):
            resolve_route_lpm("10.0.0.1", [{"destination_cidr": "10.0.0.0/16", "gateway_id": 12345, "state": "active"}])

        # Target field is empty string
        with pytest.raises(ValueError, match="target field 'gateway_id' cannot be empty string"):
            resolve_route_lpm("10.0.0.1", [{"destination_cidr": "10.0.0.0/16", "gateway_id": "   ", "state": "active"}])

        # Multiple conflicting target fields
        with pytest.raises(ValueError, match="multiple conflicting target fields specified"):
            resolve_route_lpm("0.0.0.0", [{
                "destination_cidr": "0.0.0.0/0",
                "gateway_id": "igw-01",
                "nat_gateway_id": "nat-01",
                "state": "active",
            }])

        # Invalid route state
        with pytest.raises(ValueError, match="invalid state 'unknown_state'"):
            resolve_route_lpm("10.0.0.1", [{
                "destination_cidr": "10.0.0.0/16",
                "gateway_id": "local",
                "state": "unknown_state",
            }])

    def test_route_resolution_functions_reject_malformed_evidence_consistently(self):
        """Both resolve_route_lpm and partition_network_by_routes consistently reject malformed evidence."""
        malformed_routes = [
            {"destination_cidr": "bad_cidr", "gateway_id": "local", "state": "active"},
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
        ]
        cand_net = ipaddress.ip_network("0.0.0.0/0")

        with pytest.raises(ValueError, match="invalid destination IPv4 CIDR 'bad_cidr'"):
            resolve_route_lpm("54.210.1.1", malformed_routes)

        with pytest.raises(ValueError, match="invalid destination IPv4 CIDR 'bad_cidr'"):
            partition_network_by_routes(cand_net, malformed_routes)

    def test_route_equal_prefix_conflicting_active_routes_marked_ambiguous(self):
        """
        Two conflicting active routes sharing identical prefix length and network
        are classified as UNSUPPORTED with state 'ambiguous_equal_prefix' and is_active_igw_route=False.
        Alphabetical tie-breaking is strictly forbidden.
        """
        routes = [
            {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
            {"destination_cidr": "10.0.0.0/16", "nat_gateway_id": "nat-01", "state": "active"},
        ]
        resolved = resolve_route_lpm("10.0.1.5", routes)
        assert resolved.target_type == RouteTargetType.UNSUPPORTED
        assert resolved.target_id == "ambiguous_conflict"
        assert resolved.state == "ambiguous_equal_prefix"
        assert resolved.is_active_igw_route is False
        assert resolved.destination_cidr == "10.0.0.0/16"
        assert resolved.prefix_length == 16

    def test_route_equal_prefix_igw_and_nat_routes_marked_ambiguous(self):
        """IGW and NAT routes sharing 0.0.0.0/0 prefix produce an ambiguous conflict, never an active IGW."""
        routes = [
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
            {"destination_cidr": "0.0.0.0/0", "nat_gateway_id": "nat-01", "state": "active"},
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]
        resolved = resolve_route_lpm("54.210.1.1", routes, igws, vpc_id="vpc-01")

        assert resolved.target_type == RouteTargetType.UNSUPPORTED
        assert resolved.target_id == "ambiguous_conflict"
        assert resolved.state == "ambiguous_equal_prefix"
        assert resolved.is_active_igw_route is False

    def test_route_equal_prefix_active_and_blackhole_marked_ambiguous(self):
        """Active and blackhole routes sharing the same prefix produce an ambiguous conflict."""
        routes = [
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "blackhole"},
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]
        resolved = resolve_route_lpm("54.210.1.1", routes, igws, vpc_id="vpc-01")

        assert resolved.target_type == RouteTargetType.UNSUPPORTED
        assert resolved.target_id == "ambiguous_conflict"
        assert resolved.state == "ambiguous_equal_prefix"
        assert resolved.is_active_igw_route is False

    def test_partition_network_by_routes_preserves_equal_prefix_ambiguity(self):
        """partition_network_by_routes preserves ambiguous equal-prefix partitions and does NOT mark them as active IGW."""
        routes = [
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
            {"destination_cidr": "0.0.0.0/0", "nat_gateway_id": "nat-01", "state": "active"},
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]
        cand_net = ipaddress.ip_network("0.0.0.0/0")

        partitions = partition_network_by_routes(cand_net, routes, igws, vpc_id="vpc-01")
        assert len(partitions) == 1
        net_part, res_route = partitions[0]
        assert net_part == cand_net
        assert res_route.target_type == RouteTargetType.UNSUPPORTED
        assert res_route.state == "ambiguous_equal_prefix"
        assert res_route.is_active_igw_route is False

    def test_route_equal_prefix_identical_duplicates_resolved_deterministically(self):
        """Identical duplicate entries with identical effective targets and states resolve deterministically without conflict."""
        routes = [
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
            {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]
        resolved = resolve_route_lpm("54.210.1.1", routes, igws, vpc_id="vpc-01")

        assert resolved.target_type == RouteTargetType.INTERNET_GATEWAY
        assert resolved.target_id == "igw-01"
        assert resolved.state == "active"
        assert resolved.is_active_igw_route is True
