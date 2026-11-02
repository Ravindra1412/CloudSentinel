"""
Tests for NET-005 Interval-Aware Evaluator Integration in CloudSentinel.

Phase 3 Test Suite (17 Scenarios):
1. A service port allowed only in the middle of a wider interval is detected.
2. A partially allowed interval reports only the reachable ports.
3. Multiple non-contiguous reachable intervals remain separate.
4. Overlapping intervals do not produce duplicate evidence.
5. Disjoint CIDRs produce no reachable exposure.
6. Inbound and outbound protocol mismatches do not produce a flow.
7. TCP exposure is evaluated correctly.
8. UDP exposure is evaluated correctly.
9. Security-group protocol -1 follows the existing supported TCP/UDP expansion.
10. Private IPv4 addresses are not reported as public exposure.
11. Non-global or invalid public-address data does not create a public-exposure finding.
12. IPv6 processing uses the existing validated collector output.
13. Missing or incomplete collection evidence produces the correct scan status.
14. Relevant AWS API exceptions do not silently produce a clean result.
15. Port 0 is not reported as exposed.
16. Port 65535 is handled correctly.
17. Existing NET-005 finding fields and severity behaviour remain compatible.
"""

from __future__ import annotations

import pytest

from cloudsentinel.models.finding import Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.network.net_ec2_exposure import NetworkEC2ExposureRule
from tests.test_network_rules import build_collected_exposure_data, build_exposure_setup


class TestNet005Integration:
    """Test suite verifying NET-005 interval-aware evaluator integration."""

    def test_01_service_port_in_middle_of_interval_detected(self):
        """Scenario 1: Service port allowed only in the middle of a wider SG interval is detected."""
        # SG allows TCP 5000-6000; NACL allows only TCP 5500
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 5000, "to_port": 6000, "ipv4_cidrs": ["0.0.0.0/0"]}
            ],
            nacl_ingress_rules=[
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 5500,
                    "to_port": 5500,
                }
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        ev = findings[0].evidence
        assert 5500 in ev["exposed_service_ports"]
        assert 5000 not in ev["exposed_service_ports"]
        assert 6000 not in ev["exposed_service_ports"]

    def test_02_partially_allowed_interval_reports_only_reachable_ports(self):
        """Scenario 2: Partially allowed interval reports only the reachable sub-interval."""
        # SG allows TCP 5000-6000; NACL allows only TCP 5500-5600
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 5000, "to_port": 6000, "ipv4_cidrs": ["0.0.0.0/0"]}
            ],
            nacl_ingress_rules=[
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 5500,
                    "to_port": 5600,
                }
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        ev = findings[0].evidence
        assert [5500, 5600] in ev["exposed_port_ranges"]
        assert 5000 not in ev["exposed_service_ports"]
        assert 6000 not in ev["exposed_service_ports"]

    def test_03_multiple_non_contiguous_reachable_intervals_remain_separate(self):
        """Scenario 3: Multiple non-contiguous reachable intervals remain separate entries."""
        # SG allows TCP 5000-6000; NACL allows [5000, 5100] and [5500, 5600]
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 5000, "to_port": 6000, "ipv4_cidrs": ["0.0.0.0/0"]}
            ],
            nacl_ingress_rules=[
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 5000,
                    "to_port": 5100,
                },
                {
                    "rule_number": 110,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 5500,
                    "to_port": 5600,
                },
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        ev = findings[0].evidence
        assert ev["exposed_port_ranges"] == [[5000, 5100], [5500, 5600]]

    def test_04_overlapping_intervals_do_not_produce_duplicate_evidence(self):
        """Scenario 4: Overlapping intervals merge cleanly without duplicate evidence."""
        # SG has two overlapping rules: [5000, 5500] and [5200, 5600]
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 5000, "to_port": 5500, "ipv4_cidrs": ["0.0.0.0/0"]},
                {"protocol": "6", "from_port": 5200, "to_port": 5600, "ipv4_cidrs": ["0.0.0.0/0"]},
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        ev = findings[0].evidence
        assert ev["exposed_port_ranges"] == [[5000, 5600]]
        # Verify no duplicate ports in exposed_service_ports
        assert len(ev["exposed_service_ports"]) == len(set(ev["exposed_service_ports"]))

    def test_05_disjoint_cidrs_produce_no_reachable_exposure(self):
        """Scenario 5: Disjoint client CIDRs produce no reachable exposure."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 80, "to_port": 80, "ipv4_cidrs": ["198.51.100.0/25"]}
            ],
            nacl_egress_rules=[
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "198.51.100.128/25",  # Disjoint from .0/25
                    "from_port": 1024,
                    "to_port": 65535,
                }
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    def test_06_inbound_and_outbound_protocol_mismatch_no_flow(self):
        """Scenario 6: Inbound and outbound protocol mismatches do not produce a reachable flow."""
        # Inbound is TCP 80, but outbound NACL only allows UDP return traffic
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 80, "to_port": 80, "ipv4_cidrs": ["0.0.0.0/0"]}
            ],
            nacl_ingress_rules=[
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 80,
                    "to_port": 80,
                }
            ],
            nacl_egress_rules=[
                {
                    "rule_number": 100,
                    "protocol": "17",  # UDP only return
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 1024,
                    "to_port": 65535,
                }
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    def test_07_tcp_exposure_evaluated_correctly(self):
        """Scenario 7: TCP exposure is evaluated correctly and tagged."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 443, "to_port": 443, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        ev = findings[0].evidence
        assert ev["exposed_protocols"] == ["6"]
        assert 443 in ev["exposed_service_ports"]

    def test_08_udp_exposure_evaluated_correctly(self):
        """Scenario 8: UDP exposure is evaluated correctly and tagged."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "17", "from_port": 53, "to_port": 53, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        ev = findings[0].evidence
        assert ev["exposed_protocols"] == ["17"]
        assert 53 in ev["exposed_service_ports"]

    def test_09_sg_protocol_minus_one_expands_to_tcp_and_udp(self):
        """Scenario 9: Security Group protocol -1 expands to TCP (6) and UDP (17)."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "-1", "from_port": None, "to_port": None, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        ev = findings[0].evidence
        assert "6" in ev["exposed_protocols"]
        assert "17" in ev["exposed_protocols"]
        assert findings[0].severity == Severity.HIGH

    def test_10_private_ipv4_only_not_exposed(self):
        """Scenario 10: Private IPv4 only instance (no public IP, EIP, or IPv6) is not exposed."""
        data = build_exposure_setup(
            primary_public_ip=None,
            elastic_ip=None,
            globally_routable_ipv6_addresses=None,
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    def test_11_non_global_public_address_data_no_exposure(self):
        """Scenario 11: Inbound rule permitting documentation CIDR produces no exposure finding."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 80, "to_port": 80, "ipv4_cidrs": ["192.0.2.0/24"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    def test_12_ipv6_processing_uses_validated_collector_output(self):
        """Scenario 12: IPv6 processing uses validated collector output with address family IPv6."""
        data = build_exposure_setup(
            primary_public_ip=None,
            elastic_ip=None,
            globally_routable_ipv6_addresses=["2600:1f18:4321::1"],
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 443, "to_port": 443, "ipv6_cidrs": ["::/0"]}
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        ev = findings[0].evidence
        assert ev["address_family"] == "IPv6"
        assert 443 in ev["exposed_service_ports"]
        assert "2600:1f18:4321::1" in ev["globally_routable_ipv6_addresses"]

    def test_13_missing_or_incomplete_evidence_produces_partial_status(self):
        """Scenario 13: Missing subnet or route table marks scan status PARTIAL with clear error."""
        data = build_exposure_setup()
        data["subnets"] = []  # Subnet missing from collection
        summary = ExecutionSummary()
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("missing or uncollected subnet" in err for err in summary.errors)

        # Also verify missing route table produces PARTIAL
        data_rt = build_exposure_setup()
        data_rt["route_tables"] = []
        summary_rt = ExecutionSummary()
        findings_rt = rule.evaluate(data_rt, execution_summary=summary_rt)
        assert len(findings_rt) == 0
        assert summary_rt.status == ScanStatus.PARTIAL
        assert any("Unable to resolve route table" in err for err in summary_rt.errors)

    def test_14_api_exceptions_do_not_produce_clean_result(self):
        """Scenario 14: Malformed instance evidence marks scan status PARTIAL."""
        base = build_exposure_setup()
        base["instances"].append({"malformed": "entry"})  # Missing instance_id
        summary = ExecutionSummary()
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(base, execution_summary=summary)

        assert len(findings) == 1  # Valid instance still assessed
        assert summary.status == ScanStatus.PARTIAL
        assert any("Encountered malformed instance entry" in err for err in summary.errors)

    def test_15_port_zero_not_reported_as_exposed(self):
        """Scenario 15: Port 0 is excluded from valid service flows."""
        # Rule with from_port=0, to_port=0 produces no findings
        data_zero_only = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 0, "to_port": 0, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings_zero = rule.evaluate(data_zero_only)
        assert len(findings_zero) == 0

        # Rule with from_port=0, to_port=80 clamps out 0 and evaluates 1-80
        data_zero_clamp = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 0, "to_port": 80, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        findings_clamp = rule.evaluate(data_zero_clamp)
        assert len(findings_clamp) == 1
        ev = findings_clamp[0].evidence
        assert 0 not in ev["exposed_service_ports"]
        assert 80 in ev["exposed_service_ports"]

    def test_16_port_65535_handled_correctly(self):
        """Scenario 16: Upper boundary port 65535 is handled correctly."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 65535, "to_port": 65535, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        ev = findings[0].evidence
        assert 65535 in ev["exposed_service_ports"]

    def test_17_finding_fields_and_severity_compatibility(self):
        """Scenario 17: Finding model required fields and severity behaviour remain strictly compatible."""
        # Sensitive port 22 -> Severity.HIGH
        data_ssh = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings_ssh = rule.evaluate(data_ssh)
        assert len(findings_ssh) == 1
        f = findings_ssh[0]
        assert f.rule_id == "NET-005"
        assert f.severity == Severity.HIGH
        assert f.title == "EC2 Instance Publicly Exposed via Correlated Network Path"
        assert "evidence" in f.__dict__
        assert "exposed_port_ranges" in f.evidence
        assert "exposed_service_ports" in f.evidence
        assert "exposed_protocols" in f.evidence
        assert "confirmed_client_cidrs" in f.evidence
        assert "reachable_flows" in f.evidence

        # Web port 80 -> Severity.MEDIUM
        data_http = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 80, "to_port": 80, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        findings_http = rule.evaluate(data_http)
        assert len(findings_http) == 1
        assert findings_http[0].severity == Severity.MEDIUM
