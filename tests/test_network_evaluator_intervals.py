"""
Tests for interval-aware cross-direction traffic correlation in CloudSentinel Network Evaluator.

Phase 2 Test Suite:
1. Scalar-port correlation backward compatibility (service_port=443).
2. TCP interval correlation detects allowed intermediate port (SG 5000-6000, NACL allows 5500).
3. Inbound and outbound intervals with overlapping ranges.
4. Inbound interval whose endpoints are denied but intermediate port is allowed.
5. Multiple non-contiguous allowed intervals.
6. Disjoint client CIDRs produce no reachable flow.
7. Different protocols not correlated.
8. Ephemeral range boundaries handled correctly ([1024, 65535] vs restricted).
9. Invalid or reversed intervals ((6000, 5000)) rejected with ValueError.
10. Port 0 does not produce a service flow (clamped or rejected).
11. Port 65535 handled correctly.
12. Existing first-match NACL behaviour remains correct.
"""

from __future__ import annotations

import ipaddress
import pytest

from cloudsentinel.rules.network.evaluator import (
    Evaluated2DSegment,
    ReachableFlow,
    correlate_cross_direction_traffic,
    evaluate_nacl_2d,
)


class TestNetworkEvaluatorIntervals:
    """Test suite verifying interval-aware cross-direction traffic correlation."""

    def test_01_scalar_port_correlation_backward_compatibility(self):
        """Scenario 1: Scalar-port correlation backward compatibility (service_port=443)."""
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
        flows = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=443,
            candidate_protocol="6",
        )
        assert len(flows) == 1
        flow = flows[0]
        assert flow.client_network == ipaddress.ip_network("0.0.0.0/0")
        assert flow.service_port == 443
        assert flow.service_port_end is None
        assert flow.effective_service_port_end == 443
        assert flow.ephemeral_port_start == 1024
        assert flow.ephemeral_port_end == 65535
        assert flow.is_full_ephemeral_coverage is True

    def test_02_tcp_interval_detects_allowed_intermediate_port(self):
        """Scenario 2: TCP interval correlation detects allowed intermediate port (SG 5000-6000, NACL allows 5500)."""
        # Security Group allows TCP 5000-6000
        # Inbound NACL only allows TCP 5500
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=5500,
                port_end=5500,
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
        flows = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=(5000, 6000),
            candidate_protocol="6",
        )
        assert len(flows) == 1
        flow = flows[0]
        assert flow.client_network == ipaddress.ip_network("0.0.0.0/0")
        assert flow.service_port == 5500
        assert flow.service_port_end == 5500
        assert flow.effective_service_port_end == 5500
        assert flow.ephemeral_port_start == 1024
        assert flow.ephemeral_port_end == 65535
        assert flow.is_full_ephemeral_coverage is True

    def test_03_inbound_and_outbound_overlapping_intervals(self):
        """Scenario 3: Inbound and outbound intervals with overlapping ranges."""
        # Inbound NACL allows 5000-6000; candidate requested range is 5500-6500
        # Intersection must be 5500-6000
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=5000,
                port_end=6000,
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
        flows = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=(5500, 6500),
            candidate_protocol="6",
        )
        assert len(flows) == 1
        flow = flows[0]
        assert flow.client_network == ipaddress.ip_network("0.0.0.0/0")
        assert flow.service_port == 5500
        assert flow.service_port_end == 6000
        assert flow.effective_service_port_end == 6000
        assert flow.ephemeral_port_start == 1024
        assert flow.ephemeral_port_end == 65535
        assert flow.is_full_ephemeral_coverage is True

    def test_04_inbound_interval_endpoints_denied_intermediate_allowed(self):
        """Scenario 4: Inbound interval whose endpoints are denied but intermediate port is allowed."""
        # Rules: Rule 100 DENY 5000, Rule 110 DENY 6000, Rule 120 ALLOW 5000-6000
        rules = [
            {
                "rule_number": 100,
                "protocol": "6",
                "rule_action": "deny",
                "cidr_block": "0.0.0.0/0",
                "from_port": 5000,
                "to_port": 5000,
            },
            {
                "rule_number": 110,
                "protocol": "6",
                "rule_action": "deny",
                "cidr_block": "0.0.0.0/0",
                "from_port": 6000,
                "to_port": 6000,
            },
            {
                "rule_number": 120,
                "protocol": "6",
                "rule_action": "allow",
                "cidr_block": "0.0.0.0/0",
                "from_port": 5000,
                "to_port": 6000,
            },
        ]
        in_segs = evaluate_nacl_2d(
            candidate_network=ipaddress.ip_network("0.0.0.0/0"),
            candidate_port_range=(5000, 6000),
            candidate_protocol="6",
            rules=rules,
            direction="ingress",
        )
        allowed_in = [s for s in in_segs if s.action == "allow"]
        # Endpoints 5000 and 6000 denied, intermediate [5001, 5999] allowed
        assert len(allowed_in) == 1
        assert allowed_in[0].port_start == 5001
        assert allowed_in[0].port_end == 5999

        out_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=1024,
                port_end=65535,
                action="allow",
                rule_number=100,
            )
        ]
        flows = correlate_cross_direction_traffic(
            inbound_allowed_segments=allowed_in,
            outbound_allowed_segments=out_segs,
            service_port=(5000, 6000),
            candidate_protocol="6",
        )
        assert len(flows) == 1
        flow = flows[0]
        assert flow.service_port == 5001
        assert flow.service_port_end == 5999
        assert flow.effective_service_port_end == 5999
        assert flow.is_full_ephemeral_coverage is True

    def test_05_multiple_non_contiguous_allowed_intervals(self):
        """Scenario 5: Multiple non-contiguous allowed intervals."""
        # Inbound NACL allows [5000, 5100] and [5500, 5600]
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=5000,
                port_end=5100,
                action="allow",
                rule_number=100,
            ),
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=5500,
                port_end=5600,
                action="allow",
                rule_number=110,
            ),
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
        flows = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=(5000, 6000),
            candidate_protocol="6",
        )
        assert len(flows) == 2
        sorted_flows = sorted(flows, key=lambda f: f.service_port)
        assert sorted_flows[0].service_port == 5000
        assert sorted_flows[0].service_port_end == 5100
        assert sorted_flows[0].effective_service_port_end == 5100
        assert sorted_flows[1].service_port == 5500
        assert sorted_flows[1].service_port_end == 5600
        assert sorted_flows[1].effective_service_port_end == 5600

    def test_06_disjoint_client_cidrs_produce_no_reachable_flow(self):
        """Scenario 6: Disjoint client CIDRs produce no reachable flow."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("198.51.100.0/25"),
                port_start=5000,
                port_end=6000,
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
        flows = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=(5000, 6000),
            candidate_protocol="6",
        )
        assert flows == []

    def test_07_different_protocols_not_correlated(self):
        """Scenario 7: Different protocols not correlated."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=5000,
                port_end=6000,
                action="allow",
                rule_number=100,
            )
        ]
        # Outbound NACL only has UDP rule; evaluating against TCP ("6") yields no allowed segments
        out_rules = [
            {
                "rule_number": 100,
                "protocol": "17",  # UDP only
                "rule_action": "allow",
                "cidr_block": "0.0.0.0/0",
                "from_port": 1024,
                "to_port": 65535,
            }
        ]
        out_segs = evaluate_nacl_2d(
            candidate_network=ipaddress.ip_network("0.0.0.0/0"),
            candidate_port_range=(1024, 65535),
            candidate_protocol="6",  # Evaluating TCP against UDP-only rules
            rules=out_rules,
            direction="egress",
        )
        allowed_out = [s for s in out_segs if s.action == "allow"]
        assert allowed_out == []

        flows = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=allowed_out,
            service_port=(5000, 6000),
            candidate_protocol="6",
        )
        assert flows == []

    def test_08_ephemeral_range_boundaries_handled_correctly(self):
        """Scenario 8: Ephemeral range boundaries handled correctly ([1024, 65535] vs restricted)."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=8000,
                port_end=8080,
                action="allow",
                rule_number=100,
            )
        ]
        # 8a: Restricted ephemeral window [1024, 32767]
        out_restricted = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=1024,
                port_end=32767,
                action="allow",
                rule_number=100,
            )
        ]
        flows_restr = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_restricted,
            service_port=(8000, 8080),
            candidate_protocol="6",
        )
        assert len(flows_restr) == 1
        assert flows_restr[0].ephemeral_port_start == 1024
        assert flows_restr[0].ephemeral_port_end == 32767
        assert flows_restr[0].is_full_ephemeral_coverage is False

        # 8b: Full ephemeral window [1024, 65535]
        out_full = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=1024,
                port_end=65535,
                action="allow",
                rule_number=100,
            )
        ]
        flows_full = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_full,
            service_port=(8000, 8080),
            candidate_protocol="6",
        )
        assert len(flows_full) == 1
        assert flows_full[0].ephemeral_port_start == 1024
        assert flows_full[0].ephemeral_port_end == 65535
        assert flows_full[0].is_full_ephemeral_coverage is True

        # 8c: Non-ephemeral outbound window [80, 80]
        out_non_eph = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=80,
                port_end=80,
                action="allow",
                rule_number=100,
            )
        ]
        flows_none = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_non_eph,
            service_port=(8000, 8080),
            candidate_protocol="6",
        )
        assert flows_none == []

    def test_09_invalid_or_reversed_intervals_rejected_with_value_error(self):
        """Scenario 9: Invalid or reversed intervals ((6000, 5000)) rejected with ValueError."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=5000,
                port_end=6000,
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
        # Reversed interval
        with pytest.raises(ValueError, match="Invalid port interval"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=(6000, 5000),
            )

        # Negative port in interval
        with pytest.raises(ValueError, match="Port numbers must be between 0 and 65535"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=(-1, 80),
            )

        # Port exceeding 65535 in interval
        with pytest.raises(ValueError, match="Port numbers must be between 0 and 65535"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=(80, 70000),
            )

        # Scalar negative port
        with pytest.raises(ValueError, match="Invalid service_port"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=-1,
            )

        # Scalar port exceeding 65535
        with pytest.raises(ValueError, match="Invalid service_port"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=70000,
            )

    def test_10_port_zero_does_not_produce_service_flow(self):
        """Scenario 10: Port 0 does not produce a service flow (clamped or rejected)."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=0,
                port_end=80,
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
        # Scalar port 0 returns empty
        flows_scalar_0 = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=0,
            candidate_protocol="6",
        )
        assert flows_scalar_0 == []

        # Interval (0, 0) returns empty
        flows_interval_0 = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=(0, 0),
            candidate_protocol="6",
        )
        assert flows_interval_0 == []

        # Interval (0, 80) clamps out 0 and evaluates 1-80
        flows_interval_clamp = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=(0, 80),
            candidate_protocol="6",
        )
        assert len(flows_interval_clamp) == 1
        assert flows_interval_clamp[0].service_port == 1
        assert flows_interval_clamp[0].service_port_end == 80
        assert flows_interval_clamp[0].effective_service_port_end == 80

    def test_11_port_65535_handled_correctly(self):
        """Scenario 11: Port 65535 handled correctly."""
        in_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=65535,
                port_end=65535,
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
        # Scalar 65535
        flows_scalar = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=65535,
            candidate_protocol="6",
        )
        assert len(flows_scalar) == 1
        assert flows_scalar[0].service_port == 65535
        assert flows_scalar[0].effective_service_port_end == 65535

        # Interval (65535, 65535)
        flows_interval = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=(65535, 65535),
            candidate_protocol="6",
        )
        assert len(flows_interval) == 1
        assert flows_interval[0].service_port == 65535
        assert flows_interval[0].service_port_end == 65535
        assert flows_interval[0].effective_service_port_end == 65535

    def test_12_existing_first_match_nacl_behaviour_remains_correct(self):
        """Scenario 12: Existing first-match NACL behaviour remains correct."""
        # Rules:
        # 100: ALLOW 198.51.100.0/24 on 8080
        # 110: DENY 0.0.0.0/0 on 8080
        # 120: ALLOW 0.0.0.0/0 on 8080
        rules = [
            {
                "rule_number": 100,
                "protocol": "6",
                "rule_action": "allow",
                "cidr_block": "198.51.100.0/24",
                "from_port": 8080,
                "to_port": 8080,
            },
            {
                "rule_number": 110,
                "protocol": "6",
                "rule_action": "deny",
                "cidr_block": "0.0.0.0/0",
                "from_port": 8080,
                "to_port": 8080,
            },
            {
                "rule_number": 120,
                "protocol": "6",
                "rule_action": "allow",
                "cidr_block": "0.0.0.0/0",
                "from_port": 8080,
                "to_port": 8080,
            },
        ]
        in_segs = evaluate_nacl_2d(
            candidate_network=ipaddress.ip_network("0.0.0.0/0"),
            candidate_port_range=(8080, 8080),
            candidate_protocol="6",
            rules=rules,
            direction="ingress",
        )
        allowed_in = [s for s in in_segs if s.action == "allow"]
        # Only 198.51.100.0/24 is allowed; the rest of 0.0.0.0/0 was denied by rule 110
        assert len(allowed_in) == 1
        assert allowed_in[0].network == ipaddress.ip_network("198.51.100.0/24")

        out_segs = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=1024,
                port_end=65535,
                action="allow",
                rule_number=100,
            )
        ]
        flows = correlate_cross_direction_traffic(
            inbound_allowed_segments=allowed_in,
            outbound_allowed_segments=out_segs,
            service_port=(8080, 8080),
            candidate_protocol="6",
        )
        assert len(flows) == 1
        flow = flows[0]
        assert flow.client_network == ipaddress.ip_network("198.51.100.0/24")
        assert flow.service_port == 8080
        assert flow.service_port_end == 8080
        assert flow.effective_service_port_end == 8080

    def test_13_ephemeral_range_validation_hardened(self):
        """Scenario 13: Phase 2.1 defensive validation of assumed_ephemeral_range."""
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

        # 1. Boolean lower endpoint rejected
        with pytest.raises(TypeError, match="endpoints must be non-boolean integers"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=(True, 65535),  # type: ignore[arg-type]
            )

        # 2. Boolean upper endpoint rejected
        with pytest.raises(TypeError, match="endpoints must be non-boolean integers"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=(1024, False),  # type: ignore[arg-type]
            )

        # 3. String endpoint rejected
        with pytest.raises(TypeError, match="endpoints must be non-boolean integers"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=("1024", 65535),  # type: ignore[arg-type]
            )
        with pytest.raises(TypeError, match="endpoints must be non-boolean integers"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=(1024, "65535"),  # type: ignore[arg-type]
            )

        # 4. Float endpoint rejected
        with pytest.raises(TypeError, match="endpoints must be non-boolean integers"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=(1024.0, 65535),  # type: ignore[arg-type]
            )

        # 5. Negative endpoint rejected
        with pytest.raises(ValueError, match="endpoints must be between 0 and 65535"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=(-1, 65535),
            )
        with pytest.raises(ValueError, match="endpoints must be between 0 and 65535"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=(1024, -1),
            )

        # 6. Endpoint greater than 65535 rejected
        with pytest.raises(ValueError, match="endpoints must be between 0 and 65535"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=(1024, 70000),
            )

        # 7. Reversed interval rejected
        with pytest.raises(ValueError, match="eph_min .* > eph_max"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=(65535, 1024),
            )

        # Non-pair length rejected
        with pytest.raises(ValueError, match="must have exactly two endpoints"):
            correlate_cross_direction_traffic(
                inbound_allowed_segments=in_segs,
                outbound_allowed_segments=out_segs,
                service_port=443,
                assumed_ephemeral_range=(1024,),  # type: ignore[arg-type]
            )

        # 8. Valid default interval (1024, 65535) accepted
        flows_default = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_segs,
            service_port=443,
            assumed_ephemeral_range=(1024, 65535),
        )
        assert len(flows_default) == 1
        assert flows_default[0].ephemeral_port_start == 1024
        assert flows_default[0].ephemeral_port_end == 65535
        assert flows_default[0].is_full_ephemeral_coverage is True

        # 9. Valid custom interval (32768, 60999) accepted
        out_custom = [
            Evaluated2DSegment(
                network=ipaddress.ip_network("0.0.0.0/0"),
                port_start=32768,
                port_end=60999,
                action="allow",
                rule_number=100,
            )
        ]
        flows_custom = correlate_cross_direction_traffic(
            inbound_allowed_segments=in_segs,
            outbound_allowed_segments=out_custom,
            service_port=443,
            assumed_ephemeral_range=(32768, 60999),
        )
        assert len(flows_custom) == 1
        assert flows_custom[0].ephemeral_port_start == 32768
        assert flows_custom[0].ephemeral_port_end == 60999
        assert flows_custom[0].is_full_ephemeral_coverage is True
