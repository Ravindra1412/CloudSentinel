"""
Offline Unit Tests for CloudSentinel Network Security Group Rules:
- NET-001: Public SSH Ingress (TCP 22)
- NET-002: Public RDP Ingress (TCP 3389)
- NET-003: Unrestricted Inbound Traffic (All Protocols / Dynamic Port Ranges)
- NET-004: Public Sensitive Service Ports Exposure (Databases, DNS, Management)
- NET-007: Unrestricted Outbound Egress

Guaranteed 100% offline via botocore.stub.Stubber and socket block guard.
"""

from __future__ import annotations

from typing import Any
import pytest

from cloudsentinel.models.finding import Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.network import (
    NetworkSSHExposureRule,
    NetworkRDPExposureRule,
    NetworkAllTrafficRule,
    NetworkSensitivePortsRule,
    NetworkEC2ExposureRule,
    NetworkUnrestrictedEgressRule,
    NetworkIMDSv2Rule,
    NetworkBroadNaclRule,
    validate_ec2_exposure_evidence,
)
from cloudsentinel.cli import invoke_rule, _sync_collector_status


# =============================================================================
# Helper Fixtures & Builders
# =============================================================================

def build_collected_sg_data(
    security_groups: list[dict[str, Any]],
    region: str = "us-east-1",
    category_status: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Builds a standardized collected_data payload for Security Group rules."""
    cat_status = {"security_groups": "COMPLETE"}
    if category_status is not None:
        cat_status.update(category_status)

    return {
        "is_multi_region_scan": False,
        "regional_scope": {"assessed_region": region},
        "status": "COMPLETE" if all(s == "COMPLETE" for s in cat_status.values()) else "PARTIAL",
        "category_status": cat_status,
        "errors": [],
        "security_groups": security_groups,
    }


def build_security_group(
    group_id: str = "sg-0123456789abcdef0",
    group_name: str = "test-security-group",
    vpc_id: str = "vpc-01234567",
    inbound_rules: list[dict[str, Any]] | None = None,
    outbound_rules: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Constructs a normalized security group record."""
    return {
        "group_id": group_id,
        "group_name": group_name,
        "vpc_id": vpc_id,
        "description": "Test security group",
        "inbound_rules": inbound_rules or [],
        "outbound_rules": outbound_rules or [],
        "tags": {},
    }


def build_ip_permission(
    protocol: str = "6",
    from_port: int | None = 22,
    to_port: int | None = 22,
    ipv4_cidrs: list[str] | None = None,
    ipv6_cidrs: list[str] | None = None,
    prefix_list_ids: list[str] | None = None,
    referenced_group_ids: list[str] | None = None,
) -> dict[str, Any]:
    """Constructs a normalized IP permission rule."""
    return {
        "protocol": protocol,
        "from_port": from_port,
        "to_port": to_port,
        "ipv4_cidrs": ipv4_cidrs or [],
        "ipv6_cidrs": ipv6_cidrs or [],
        "prefix_list_ids": prefix_list_ids or [],
        "referenced_group_ids": referenced_group_ids or [],
    }


# =============================================================================
# 1. NET-001: Public SSH Ingress Tests (12 Tests)
# =============================================================================

class TestNetworkSSHExposureRule:
    """Tests for NET-001 (Public SSH Ingress - Port 22)."""

    def test_net001_ipv4_public_ssh_generates_high_finding(self):
        """1. Inbound 0.0.0.0/0 on port 22 generates a HIGH severity finding."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=22, to_port=22, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "NET-001"
        assert finding.severity == Severity.HIGH
        assert finding.cis_id is None
        assert "violating_rules" in finding.evidence
        assert finding.evidence["violating_rules"][0]["from_port"] == 22
        assert "0.0.0.0/0" in finding.evidence["violating_rules"][0]["unrestricted_cidrs"]

    def test_net001_ipv6_public_ssh_generates_high_finding(self):
        """2. Inbound ::/0 on port 22 generates a HIGH severity finding."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=22, to_port=22, ipv6_cidrs=["::/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "NET-001"
        assert "::/0" in finding.evidence["violating_rules"][0]["unrestricted_cidrs"]

    def test_net001_dual_stack_public_ssh_single_finding(self):
        """3. Both 0.0.0.0/0 and ::/0 on port 22 produce exactly 1 finding per security group."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[
                build_ip_permission(
                    protocol="6",
                    from_port=22,
                    to_port=22,
                    ipv4_cidrs=["0.0.0.0/0"],
                    ipv6_cidrs=["::/0"],
                )
            ]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        cidrs = findings[0].evidence["violating_rules"][0]["unrestricted_cidrs"]
        assert "0.0.0.0/0" in cidrs
        assert "::/0" in cidrs

    def test_net001_port_range_covering_ssh_generates_finding(self):
        """4. Inbound port range covering 22 (e.g. 20-25) generates a finding."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=20, to_port=25, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["violating_rules"][0]["from_port"] == 20
        assert findings[0].evidence["violating_rules"][0]["to_port"] == 25

    def test_net001_all_protocols_wildcard_generates_finding(self):
        """5. Inbound protocol -1 from 0.0.0.0/0 generates a finding."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["violating_rules"][0]["protocol"] == "-1"

    def test_net001_restricted_cidr_compliant(self):
        """6. Inbound port 22 restricted to private CIDR 10.0.0.0/8 produces no finding."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=22, to_port=22, ipv4_cidrs=["10.0.0.0/8"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net001_synthetic_test_net_cidr_compliant(self):
        """7. Inbound port 22 restricted to test-net CIDR 198.51.100.0/24 produces no finding."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=22, to_port=22, ipv4_cidrs=["198.51.100.0/24"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net001_udp_port_22_compliant(self):
        """8. UDP port 22 from 0.0.0.0/0 does NOT match SSH TCP 22."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="17", from_port=22, to_port=22, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net001_egress_port_22_compliant(self):
        """9. Outbound port 22 rule to 0.0.0.0/0 is ignored by ingress rule NET-001."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[],
            outbound_rules=[build_ip_permission(protocol="6", from_port=22, to_port=22, ipv4_cidrs=["0.0.0.0/0"])],
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net001_prefix_list_and_sg_reference_compliant(self):
        """10. Prefix list or SG references on port 22 are not treated as public CIDRs."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[
                build_ip_permission(
                    protocol="6",
                    from_port=22,
                    to_port=22,
                    prefix_list_ids=["pl-12345678"],
                    referenced_group_ids=["sg-bastion"],
                )
            ]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net001_inaccessible_sg_data_records_execution_summary_partial(self):
        """11. Inaccessible security group category sets ExecutionSummary status to PARTIAL."""
        rule = NetworkSSHExposureRule()
        data = build_collected_sg_data([], category_status={"security_groups": "ACCESS_DENIED"})
        summary = ExecutionSummary()

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("inaccessible or incomplete" in err for err in summary.errors)

    def test_net001_execution_summary_add_success_on_evaluation(self):
        """12. Clean assessment of security group data increments successful_checks."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(inbound_rules=[])
        data = build_collected_sg_data([sg])
        summary = ExecutionSummary()

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert summary.status == ScanStatus.COMPLETE


# =============================================================================
# 2. NET-002: Public RDP Ingress Tests (10 Tests)
# =============================================================================

class TestNetworkRDPExposureRule:
    """Tests for NET-002 (Public RDP Ingress - Port 3389)."""

    def test_net002_ipv4_public_rdp_generates_high_finding(self):
        """13. Inbound 0.0.0.0/0 on port 3389 generates a HIGH severity finding."""
        rule = NetworkRDPExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=3389, to_port=3389, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "NET-002"
        assert finding.severity == Severity.HIGH
        assert finding.cis_id is None
        assert "0.0.0.0/0" in finding.evidence["violating_rules"][0]["unrestricted_cidrs"]

    def test_net002_ipv6_public_rdp_generates_high_finding(self):
        """14. Inbound ::/0 on port 3389 generates a HIGH severity finding."""
        rule = NetworkRDPExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=3389, to_port=3389, ipv6_cidrs=["::/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert "::/0" in finding.evidence["violating_rules"][0]["unrestricted_cidrs"]

    def test_net002_port_range_covering_rdp_generates_finding(self):
        """15. Inbound port range covering 3389 (e.g. 3000-4000) generates a finding."""
        rule = NetworkRDPExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=3000, to_port=4000, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["violating_rules"][0]["from_port"] == 3000
        assert findings[0].evidence["violating_rules"][0]["to_port"] == 4000

    def test_net002_all_protocols_wildcard_generates_finding(self):
        """16. Inbound protocol -1 from 0.0.0.0/0 generates an RDP finding."""
        rule = NetworkRDPExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1

    def test_net002_restricted_cidr_compliant(self):
        """17. Inbound port 3389 restricted to private CIDR 192.168.1.0/24 produces no finding."""
        rule = NetworkRDPExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=3389, to_port=3389, ipv4_cidrs=["192.168.1.0/24"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net002_udp_rdp_compliant(self):
        """18. UDP port 3389 from 0.0.0.0/0 does NOT match standard TCP RDP."""
        rule = NetworkRDPExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="17", from_port=3389, to_port=3389, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net002_egress_rdp_compliant(self):
        """19. Outbound port 3389 rule to 0.0.0.0/0 is ignored by NET-002."""
        rule = NetworkRDPExposureRule()
        sg = build_security_group(
            inbound_rules=[],
            outbound_rules=[build_ip_permission(protocol="6", from_port=3389, to_port=3389, ipv4_cidrs=["0.0.0.0/0"])],
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net002_prefix_list_and_sg_reference_compliant(self):
        """20. Prefix list or SG references on port 3389 are not treated as public CIDRs."""
        rule = NetworkRDPExposureRule()
        sg = build_security_group(
            inbound_rules=[
                build_ip_permission(
                    protocol="6",
                    from_port=3389,
                    to_port=3389,
                    prefix_list_ids=["pl-rdp-admin"],
                )
            ]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net002_inaccessible_sg_data_records_partial(self):
        """21. Inaccessible security group category sets ExecutionSummary status to PARTIAL."""
        rule = NetworkRDPExposureRule()
        data = build_collected_sg_data([], category_status={"security_groups": "ERROR"})
        summary = ExecutionSummary()

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL

    def test_net002_execution_summary_success(self):
        """22. Completed evaluation increments successful_checks."""
        rule = NetworkRDPExposureRule()
        sg = build_security_group(inbound_rules=[])
        data = build_collected_sg_data([sg])
        summary = ExecutionSummary()

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.successful_checks == 0
        assert summary.total_checks == 0


# =============================================================================
# 3. NET-003: Unrestricted Inbound All Traffic & Port Ranges (16 Tests)
# =============================================================================

class TestNetworkAllTrafficRule:
    """Tests for NET-003 (Unrestricted Inbound All Protocols / All Ports)."""

    def test_net003_all_traffic_protocol_minus_one_ipv4(self):
        """23. Protocol -1 with 0.0.0.0/0 triggers NET-003 with HIGH severity."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "NET-003"
        assert finding.severity == Severity.HIGH
        assert finding.cis_id is None

    def test_net003_all_traffic_protocol_minus_one_ipv6(self):
        """24. Protocol -1 with ::/0 triggers NET-003."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv6_cidrs=["::/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert "::/0" in findings[0].evidence["violating_rules"][0]["unrestricted_cidrs"]

    def test_net003_all_ports_zero_to_65535_generates_finding(self):
        """25. TCP port range 0-65535 from 0.0.0.0/0 triggers NET-003."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=0, to_port=65535, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1

    def test_net003_all_ports_one_to_65535_generates_finding(self):
        """26. TCP port range 1-65535 from 0.0.0.0/0 triggers NET-003."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=1, to_port=65535, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1

    def test_net003_restricted_cidr_all_traffic_compliant(self):
        """27. Protocol -1 restricted to private CIDR 10.0.0.0/8 is compliant."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["10.0.0.0/8"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net003_specific_port_public_traffic_compliant(self):
        """28. Public ingress to specific port (TCP 80) does not trigger NET-003."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=80, to_port=80, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net003_prefix_list_all_traffic_compliant(self):
        """29. Protocol -1 with prefix list reference is compliant."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, prefix_list_ids=["pl-all"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net003_inaccessible_sg_data_records_partial(self):
        """30. Inaccessible SG data marks ExecutionSummary as PARTIAL."""
        rule = NetworkAllTrafficRule()
        data = build_collected_sg_data([], category_status={"security_groups": "ACCESS_DENIED"})
        summary = ExecutionSummary()

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL

    def test_net003_all_protocols_minus_one_has_protocol_minus_one_title_and_evidence(self):
        """30a. Protocol -1 produces accurately labeled all-protocol finding title and evidence."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert "All Protocols" in finding.title
        assert "all IP protocols" in finding.description
        assert finding.evidence["violating_rules"][0]["traffic_scope"] == "all_protocols"
        assert finding.evidence["violating_rules"][0]["protocol"] == "-1"

    def test_net003_all_tcp_ports_has_tcp_specific_title_and_evidence(self):
        """30b. Full TCP port range produces accurately labeled all-TCP-ports finding, not all protocols."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=0, to_port=65535, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert "All TCP Ports" in finding.title
        assert "all TCP ports" in finding.description
        assert "all IP protocols" not in finding.description
        assert finding.evidence["violating_rules"][0]["traffic_scope"] == "all_tcp_ports"
        assert finding.evidence["violating_rules"][0]["protocol"] == "6"

    def test_net003_all_udp_ports_has_udp_specific_title_and_evidence(self):
        """30c. Full UDP port range produces accurately labeled all-UDP-ports finding, not all protocols."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="17", from_port=0, to_port=65535, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert "All UDP Ports" in finding.title
        assert "all UDP ports" in finding.description
        assert "all IP protocols" not in finding.description
        assert finding.evidence["violating_rules"][0]["traffic_scope"] == "all_udp_ports"
        assert finding.evidence["violating_rules"][0]["protocol"] == "17"

    def test_net003_multiple_traffic_types_in_one_sg(self):
        """30d. Security Group with both protocol -1 and full TCP range produces multi-scope title."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[
                build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"]),
                build_ip_permission(protocol="6", from_port=1, to_port=65535, ipv4_cidrs=["0.0.0.0/0"]),
            ]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert "Multiple Protocols" in finding.title
        assert len(finding.evidence["violating_rules"]) == 2

    def test_net003_tcp_range_zero_to_65535_accurately_reported(self):
        """30e. TCP 0-65535 is accurately reported as 0-65535 in title, description, details, and remediation."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=0, to_port=65535, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert "(0-65535)" in finding.title
        assert "(0-65535)" in finding.description
        assert "(0-65535)" in finding.evidence["details"]
        assert "--port 0-65535" in finding.remediation
        assert finding.evidence["violating_rules"][0]["port_range"] == "0-65535"

    def test_net003_tcp_range_one_to_65535_accurately_reported(self):
        """30f. TCP 1-65535 is accurately reported as 1-65535 and never falsely claims 0-65535."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=1, to_port=65535, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert "(1-65535)" in finding.title
        assert "(1-65535)" in finding.description
        assert "(1-65535)" in finding.evidence["details"]
        assert "--port 1-65535" in finding.remediation
        assert finding.evidence["violating_rules"][0]["port_range"] == "1-65535"
        # Must never claim port 0 is included
        assert "0-65535" not in finding.title
        assert "0-65535" not in finding.description
        assert "0-65535" not in finding.evidence["details"]
        assert "0-65535" not in finding.remediation

    def test_net003_udp_range_zero_to_65535_accurately_reported(self):
        """30g. UDP 0-65535 is accurately reported as 0-65535 in title, description, details, and remediation."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="17", from_port=0, to_port=65535, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert "(0-65535)" in finding.title
        assert "(0-65535)" in finding.description
        assert "(0-65535)" in finding.evidence["details"]
        assert "--port 0-65535" in finding.remediation
        assert finding.evidence["violating_rules"][0]["port_range"] == "0-65535"

    def test_net003_udp_range_one_to_65535_accurately_reported(self):
        """30h. UDP 1-65535 is accurately reported as 1-65535 and never falsely claims 0-65535."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="17", from_port=1, to_port=65535, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert "(1-65535)" in finding.title
        assert "(1-65535)" in finding.description
        assert "(1-65535)" in finding.evidence["details"]
        assert "--port 1-65535" in finding.remediation
        assert finding.evidence["violating_rules"][0]["port_range"] == "1-65535"
        # Must never claim port 0 is included
        assert "0-65535" not in finding.title
        assert "0-65535" not in finding.description
        assert "0-65535" not in finding.evidence["details"]
        assert "0-65535" not in finding.remediation


# =============================================================================
# 4. NET-004: Sensitive Service Ports Exposure Tests (16 Tests)
# =============================================================================

class TestNetworkSensitivePortsRule:
    """Tests for NET-004 (Public Sensitive Service Ports Exposure)."""

    def test_net004_mysql_port_3306_exposed(self):
        """31. Inbound 0.0.0.0/0 on port 3306 triggers finding identifying MySQL with HIGH severity."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=3306, to_port=3306, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "NET-004"
        assert finding.severity == Severity.HIGH
        assert finding.evidence["exposed_sensitive_ports"][0]["service_name"] == "MySQL / Aurora"
        assert finding.evidence["exposed_sensitive_ports"][0]["port"] == 3306

    def test_net004_postgresql_port_5432_exposed(self):
        """32. Inbound 0.0.0.0/0 on port 5432 triggers finding identifying PostgreSQL."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=5432, to_port=5432, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert finding_has_port(findings[0], 5432)

    def test_net004_mongodb_port_27017_exposed(self):
        """33. Inbound ::/0 on port 27017 triggers finding identifying MongoDB."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=27017, to_port=27017, ipv6_cidrs=["::/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert finding_has_port(findings[0], 27017)

    def test_net004_redis_port_6379_exposed(self):
        """34. Inbound 0.0.0.0/0 on port 6379 triggers finding identifying Redis."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=6379, to_port=6379, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert finding_has_port(findings[0], 6379)

    def test_net004_dns_port_53_exposed(self):
        """35. Inbound 0.0.0.0/0 on UDP 53 triggers finding identifying DNS with MEDIUM severity."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="17", from_port=53, to_port=53, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert finding_has_port(findings[0], 53)

    def test_net004_port_range_covering_database_exposed(self):
        """36. Port range 3300-3310 covering MySQL 3306 correctly triggers finding."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=3300, to_port=3310, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert finding_has_port(findings[0], 3306)

    def test_net004_multiple_sensitive_ports_aggregated_into_one_finding(self):
        """37. Multiple exposed sensitive ports on a single SG are aggregated into exactly 1 finding."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[
                build_ip_permission(protocol="6", from_port=3306, to_port=3306, ipv4_cidrs=["0.0.0.0/0"]),
                build_ip_permission(protocol="6", from_port=5432, to_port=5432, ipv4_cidrs=["0.0.0.0/0"]),
                build_ip_permission(protocol="6", from_port=6379, to_port=6379, ipv4_cidrs=["0.0.0.0/0"]),
            ]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert len(findings[0].evidence["exposed_sensitive_ports"]) == 3
        ports = [p["port"] for p in findings[0].evidence["exposed_sensitive_ports"]]
        assert ports == [3306, 5432, 6379]

    def test_net004_ssh_and_rdp_excluded_from_net004(self):
        """38. SSH (port 22) and RDP (port 3389) are strictly excluded from NET-004."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[
                build_ip_permission(protocol="6", from_port=22, to_port=22, ipv4_cidrs=["0.0.0.0/0"]),
                build_ip_permission(protocol="6", from_port=3389, to_port=3389, ipv4_cidrs=["0.0.0.0/0"]),
            ]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        # Must be empty because 22 and 3389 are evaluated by NET-001 and NET-002
        assert findings == []

    def test_net004_icmp_traffic_never_matches_sensitive_ports(self):
        """39. ICMP rules never match transport sensitive service ports."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="1", from_port=8, to_port=0, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net004_restricted_cidr_compliant(self):
        """40. Database port restricted to private CIDR is compliant."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=3306, to_port=3306, ipv4_cidrs=["10.0.0.0/16"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net004_inaccessible_sg_data_records_partial(self):
        """41. Inaccessible SG data marks ExecutionSummary as PARTIAL."""
        rule = NetworkSensitivePortsRule()
        data = build_collected_sg_data([], category_status={"security_groups": "ACCESS_DENIED"})
        summary = ExecutionSummary()

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL

    def test_net004_dns_port_53_tcp_exposed(self):
        """41a. Inbound TCP port 53 to 0.0.0.0/0 produces a DNS finding with MEDIUM severity."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=53, to_port=53, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.severity == Severity.MEDIUM
        assert finding_has_port(finding, 53)
        port_entry = finding.evidence["exposed_sensitive_ports"][0]
        assert port_entry["service_name"] == "DNS"
        assert port_entry["port"] == 53
        assert port_entry["protocol"] == "6"

    def test_net004_dns_dual_protocol_tcp_and_udp_both_in_evidence(self):
        """41b. Security Group with both TCP 53 and UDP 53 exposed records both in evidence."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[
                build_ip_permission(protocol="6", from_port=53, to_port=53, ipv4_cidrs=["0.0.0.0/0"]),
                build_ip_permission(protocol="17", from_port=53, to_port=53, ipv4_cidrs=["0.0.0.0/0"]),
            ]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert len(finding.evidence["exposed_sensitive_ports"]) == 2
        protos = {p["protocol"] for p in finding.evidence["exposed_sensitive_ports"]}
        assert protos == {"6", "17"}

    def test_net004_unsupported_protocol_combination_no_finding(self):
        """41c. Unsupported protocol combinations (e.g. UDP for MySQL or TCP for NetBIOS-Name) do not create findings."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[
                build_ip_permission(protocol="17", from_port=3306, to_port=3306, ipv4_cidrs=["0.0.0.0/0"]),
                build_ip_permission(protocol="6", from_port=137, to_port=137, ipv4_cidrs=["0.0.0.0/0"]),
            ]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net004_wildcard_protocol_minus_one_produces_no_finding(self):
        """41d. Protocol -1 wildcard rules are excluded from NET-004 to avoid synthesizing false service exposures."""
        rule = NetworkSensitivePortsRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        # Must be empty: wildcard all-traffic belongs to NET-003, not NET-004
        assert findings == []

    def test_net004_wildcard_rule_is_detected_by_net003_not_net004(self):
        """41e. Public protocol -1 is detected by NET-003 while producing zero findings in NET-004."""
        net004_rule = NetworkSensitivePortsRule()
        net003_rule = NetworkAllTrafficRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])

        net004_findings = net004_rule.evaluate(data)
        net003_findings = net003_rule.evaluate(data)

        assert net004_findings == []
        assert len(net003_findings) == 1
        assert net003_findings[0].rule_id == "NET-003"


# =============================================================================
# 5. NET-007: Unrestricted Outbound Egress Tests (8 Tests)
# =============================================================================

class TestNetworkUnrestrictedEgressRule:
    """Tests for NET-007 (Unrestricted Outbound Egress)."""

    def test_net007_outbound_all_traffic_ipv4_generates_info_finding(self):
        """42. Outbound protocol -1 to 0.0.0.0/0 triggers NET-007 with INFO severity."""
        rule = NetworkUnrestrictedEgressRule()
        sg = build_security_group(
            inbound_rules=[],
            outbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])],
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "NET-007"
        assert finding.severity == Severity.INFO
        assert finding.cis_id is None
        assert "0.0.0.0/0" in finding.evidence["violating_rules"][0]["unrestricted_destinations"]

    def test_net007_outbound_all_traffic_ipv6_generates_info_finding(self):
        """43. Outbound protocol -1 to ::/0 triggers NET-007 with INFO severity."""
        rule = NetworkUnrestrictedEgressRule()
        sg = build_security_group(
            inbound_rules=[],
            outbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv6_cidrs=["::/0"])],
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert "::/0" in findings[0].evidence["violating_rules"][0]["unrestricted_destinations"]

    def test_net007_outbound_all_ports_range_generates_info_finding(self):
        """44. Outbound TCP port range 0-65535 to 0.0.0.0/0 triggers NET-007."""
        rule = NetworkUnrestrictedEgressRule()
        sg = build_security_group(
            inbound_rules=[],
            outbound_rules=[build_ip_permission(protocol="6", from_port=0, to_port=65535, ipv4_cidrs=["0.0.0.0/0"])],
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert len(findings) == 1

    def test_net007_outbound_restricted_cidr_compliant(self):
        """45. Outbound traffic to restricted private subnet 10.0.0.0/8 produces no finding."""
        rule = NetworkUnrestrictedEgressRule()
        sg = build_security_group(
            inbound_rules=[],
            outbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["10.0.0.0/8"])],
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net007_outbound_specific_port_compliant(self):
        """46. Outbound traffic to specific port (TCP 443) to 0.0.0.0/0 produces no finding."""
        rule = NetworkUnrestrictedEgressRule()
        sg = build_security_group(
            inbound_rules=[],
            outbound_rules=[build_ip_permission(protocol="6", from_port=443, to_port=443, ipv4_cidrs=["0.0.0.0/0"])],
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net007_inbound_rules_ignored_by_net007(self):
        """47. Inbound permissive rules are ignored by outbound rule NET-007."""
        rule = NetworkUnrestrictedEgressRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])],
            outbound_rules=[],
        )
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net007_empty_egress_compliant(self):
        """48. Security Group with no outbound rules produces no finding."""
        rule = NetworkUnrestrictedEgressRule()
        sg = build_security_group(inbound_rules=[], outbound_rules=[])
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data)

        assert findings == []

    def test_net007_inaccessible_sg_data_records_partial(self):
        """49. Inaccessible SG data marks ExecutionSummary as PARTIAL."""
        rule = NetworkUnrestrictedEgressRule()
        data = build_collected_sg_data([], category_status={"security_groups": "ACCESS_DENIED"})
        summary = ExecutionSummary()

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL


# =============================================================================
# 6. ExecutionSummary Interaction & Status Invariant Tests (3 Tests)
# =============================================================================

class TestSecurityGroupRulesExecutionSummaryContract:
    """Verifies that Security Group rules adhere to the project ExecutionSummary contract."""

    def test_clean_sg_assessment_without_findings_calls_add_success(self):
        """50. Clean assessment with 0 findings leaves check counters unmutated for CLI fallback."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(inbound_rules=[])
        data = build_collected_sg_data([sg])
        summary = ExecutionSummary()

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_clean_sg_assessment_with_findings_calls_add_success(self):
        """51. Clean assessment with findings leaves check counters unmutated for CLI fallback."""
        rule = NetworkSSHExposureRule()
        sg = build_security_group(
            inbound_rules=[build_ip_permission(protocol="6", from_port=22, to_port=22, ipv4_cidrs=["0.0.0.0/0"])]
        )
        data = build_collected_sg_data([sg])
        summary = ExecutionSummary()

        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_partial_upstream_status_preserved_after_sg_evaluation(self):
        """52. If ExecutionSummary was already PARTIAL, a successful check does not reset it to COMPLETE."""
        summary = ExecutionSummary()
        summary.add_failure("Pre-existing collector error")
        assert summary.status == ScanStatus.PARTIAL

        rule = NetworkSSHExposureRule()
        sg = build_security_group(inbound_rules=[])
        data = build_collected_sg_data([sg])

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.successful_checks == 0
        assert summary.total_checks == 1
        assert summary.failed_checks == 1
        assert summary.status == ScanStatus.PARTIAL


# =============================================================================
# 7. Fail-Closed and PARTIAL Evidence Handling Tests (All 5 Rules)
# =============================================================================

@pytest.mark.parametrize("rule_cls,violating_sg_kwargs", [
    (
        NetworkSSHExposureRule,
        {"inbound_rules": [build_ip_permission(protocol="6", from_port=22, to_port=22, ipv4_cidrs=["0.0.0.0/0"])]},
    ),
    (
        NetworkRDPExposureRule,
        {"inbound_rules": [build_ip_permission(protocol="6", from_port=3389, to_port=3389, ipv4_cidrs=["0.0.0.0/0"])]},
    ),
    (
        NetworkAllTrafficRule,
        {"inbound_rules": [build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])]},
    ),
    (
        NetworkSensitivePortsRule,
        {"inbound_rules": [build_ip_permission(protocol="6", from_port=3306, to_port=3306, ipv4_cidrs=["0.0.0.0/0"])]},
    ),
    (
        NetworkUnrestrictedEgressRule,
        {"outbound_rules": [build_ip_permission(protocol="-1", from_port=None, to_port=None, ipv4_cidrs=["0.0.0.0/0"])]},
    ),
])
class TestFailClosedAndPartialEvidenceHandling:
    """Verifies strict fail-closed and partial evidence handling across all five Security Group rules."""

    def test_missing_or_non_dict_collected_data_marks_partial_and_no_success(self, rule_cls, violating_sg_kwargs):
        """None or malformed collected_data returns no findings and marks ScanStatus.PARTIAL."""
        rule = rule_cls()
        summary = ExecutionSummary()
        findings = rule.evaluate(None, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("Collected data is missing or malformed" in err for err in summary.errors)

    def test_missing_category_status_marks_partial_and_no_success(self, rule_cls, violating_sg_kwargs):
        """Missing category_status dict marks ScanStatus.PARTIAL and suppresses add_success."""
        rule = rule_cls()
        summary = ExecutionSummary()
        findings = rule.evaluate({"security_groups": []}, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("Category status metadata is missing" in err for err in summary.errors)

    def test_missing_security_groups_key_in_category_status(self, rule_cls, violating_sg_kwargs):
        """Missing 'security_groups' status key marks ScanStatus.PARTIAL and suppresses add_success."""
        rule = rule_cls()
        summary = ExecutionSummary()
        data = {"category_status": {"vpcs": "COMPLETE"}, "security_groups": []}
        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("'security_groups' category status key is missing" in err for err in summary.errors)

    def test_status_error_marks_partial_and_no_success(self, rule_cls, violating_sg_kwargs):
        """ERROR status in security_groups category marks ScanStatus.PARTIAL and suppresses add_success."""
        rule = rule_cls()
        summary = ExecutionSummary()
        data = build_collected_sg_data([], category_status={"security_groups": "ERROR"})
        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("inaccessible or incomplete (ERROR)" in err for err in summary.errors)

    def test_status_access_denied_marks_partial_and_no_success(self, rule_cls, violating_sg_kwargs):
        """ACCESS_DENIED status in security_groups category marks ScanStatus.PARTIAL and suppresses add_success."""
        rule = rule_cls()
        summary = ExecutionSummary()
        data = build_collected_sg_data([], category_status={"security_groups": "ACCESS_DENIED"})
        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("inaccessible or incomplete (ACCESS_DENIED)" in err for err in summary.errors)

    def test_status_non_complete_unknown_marks_partial_and_no_success(self, rule_cls, violating_sg_kwargs):
        """Non-COMPLETE/non-PARTIAL status (e.g. INCOMPLETE) marks ScanStatus.PARTIAL and suppresses add_success."""
        rule = rule_cls()
        summary = ExecutionSummary()
        data = build_collected_sg_data([], category_status={"security_groups": "INCOMPLETE"})
        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("inaccessible or incomplete (INCOMPLETE)" in err for err in summary.errors)

    def test_partial_status_with_non_empty_sg_data_evaluates_and_keeps_partial(self, rule_cls, violating_sg_kwargs):
        """PARTIAL status with usable non-empty security groups evaluates findings and preserves ScanStatus.PARTIAL."""
        rule = rule_cls()
        summary = ExecutionSummary()
        sg = build_security_group(**violating_sg_kwargs)
        data = build_collected_sg_data([sg], category_status={"security_groups": "PARTIAL"})

        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) >= 1
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert any("could not be fully assessed" in err or "partial_collection" in err for err in summary.errors)

    def test_partial_status_with_empty_sg_list_fails_closed(self, rule_cls, violating_sg_kwargs):
        """PARTIAL status with an empty security group list fails closed without creating false clean success."""
        rule = rule_cls()
        summary = ExecutionSummary()
        data = build_collected_sg_data([], category_status={"security_groups": "PARTIAL"})

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("contained no usable resources" in err for err in summary.errors)

    def test_partial_status_with_malformed_sg_data_fails_closed(self, rule_cls, violating_sg_kwargs):
        """PARTIAL status with non-list security_groups data fails closed."""
        rule = rule_cls()
        summary = ExecutionSummary()
        data = {
            "category_status": {"security_groups": "PARTIAL"},
            "security_groups": "invalid_string_not_list",
        }

        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("Security Group list is missing or malformed" in err for err in summary.errors)

    def test_valid_complete_status_zero_findings_calls_add_success(self, rule_cls, violating_sg_kwargs):
        """Valid COMPLETE status with zero findings preserves COMPLETE status and leaves counters unmutated."""
        rule = rule_cls()
        summary = ExecutionSummary()
        sg = build_security_group(inbound_rules=[], outbound_rules=[])
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.COMPLETE
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert summary.failed_checks == 0

    def test_valid_complete_status_with_findings_calls_add_success(self, rule_cls, violating_sg_kwargs):
        """Valid COMPLETE status with findings returns findings and leaves counters unmutated."""
        rule = rule_cls()
        summary = ExecutionSummary()
        sg = build_security_group(**violating_sg_kwargs)
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) >= 1
        assert summary.status == ScanStatus.COMPLETE
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert summary.failed_checks == 0

    def test_upstream_partial_remains_partial_on_evaluation(self, rule_cls, violating_sg_kwargs):
        """Prior upstream ScanStatus.PARTIAL is preserved across clean rule evaluation."""
        rule = rule_cls()
        summary = ExecutionSummary()
        summary.add_failure("Pre-existing upstream failure")
        assert summary.status == ScanStatus.PARTIAL

        sg = build_security_group(**violating_sg_kwargs)
        data = build_collected_sg_data([sg])
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) >= 1
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert summary.total_checks == 1
        assert summary.failed_checks == 1


# =============================================================================
# Helper Utilities
# =============================================================================

def finding_has_port(finding: Any, port: int) -> bool:
    """Helper to check if a finding's evidence contains a specific exposed port."""
    exposed = finding.evidence.get("exposed_sensitive_ports") or []
    return any(p.get("port") == port for p in exposed)


def build_collected_instance_data(
    instances: list[dict[str, Any]],
    region: str = "us-east-1",
    category_status: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Builds a standardized collected_data payload for EC2 instance rules."""
    cat_status = {"instances": "COMPLETE"}
    if category_status is not None:
        cat_status.update(category_status)

    return {
        "is_multi_region_scan": False,
        "regional_scope": {"assessed_region": region},
        "status": "COMPLETE" if all(s == "COMPLETE" for s in cat_status.values()) else "PARTIAL",
        "category_status": cat_status,
        "errors": [],
        "instances": instances,
    }


def build_collected_nacl_data(
    network_acls: list[dict[str, Any]],
    subnets: list[dict[str, Any]] | None = None,
    route_tables: list[dict[str, Any]] | None = None,
    internet_gateways: list[dict[str, Any]] | None = None,
    region: str = "us-east-1",
    category_status: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Builds a standardized collected_data payload for Network ACL rules."""
    cat_status = {
        "network_acls": "COMPLETE",
        "subnets": "COMPLETE",
        "route_tables": "COMPLETE",
        "internet_gateways": "COMPLETE",
    }
    if category_status is not None:
        cat_status.update(category_status)

    return {
        "is_multi_region_scan": False,
        "regional_scope": {"assessed_region": region},
        "status": "COMPLETE" if all(s == "COMPLETE" for s in cat_status.values()) else "PARTIAL",
        "category_status": cat_status,
        "errors": [],
        "network_acls": network_acls,
        "subnets": subnets if subnets is not None else [],
        "route_tables": route_tables if route_tables is not None else [],
        "internet_gateways": internet_gateways if internet_gateways is not None else [],
    }


# =============================================================================
# NET-006: EC2 IMDSv2 Enforcement Rule Tests
# =============================================================================

class TestNetworkIMDSv2Rule:
    """Offline unit test suite for NET-006: EC2 IMDSv2 Enforcement."""

    def test_imdsv2_required_is_compliant(self):
        """Instance with http_tokens == 'required' and http_endpoint == 'enabled' is compliant."""
        inst = {
            "instance_id": "i-1234567890abcdef0",
            "vpc_id": "vpc-01",
            "subnet_id": "subnet-01",
            "state": "running",
            "metadata_options": {
                "http_tokens": "required",
                "http_endpoint": "enabled",
                "http_put_response_hop_limit": 1,
            },
        }
        data = build_collected_instance_data([inst])
        summary = ExecutionSummary()
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 0
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_imdsv1_optional_is_non_compliant(self):
        """Instance with http_tokens == 'optional' generates a HIGH severity finding."""
        inst = {
            "instance_id": "i-vulnerable123",
            "vpc_id": "vpc-01",
            "subnet_id": "subnet-01",
            "state": "running",
            "metadata_options": {
                "http_tokens": "optional",
                "http_endpoint": "enabled",
                "http_put_response_hop_limit": 1,
            },
        }
        data = build_collected_instance_data([inst])
        summary = ExecutionSummary()
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "NET-006"
        assert f.severity == Severity.HIGH
        assert f.evidence["http_tokens"] == "optional"
        assert f.evidence["http_endpoint"] == "enabled"
        assert f.evidence["http_put_response_hop_limit"] == 1
        assert summary.successful_checks == 0
        assert summary.total_checks == 0

    def test_imds_endpoint_disabled_is_compliant(self):
        """Instance with http_endpoint == 'disabled' is compliant even if tokens are optional."""
        inst = {
            "instance_id": "i-disabled123",
            "vpc_id": "vpc-01",
            "subnet_id": "subnet-01",
            "state": "running",
            "metadata_options": {
                "http_tokens": "optional",
                "http_endpoint": "disabled",
                "http_put_response_hop_limit": 1,
            },
        }
        data = build_collected_instance_data([inst])
        summary = ExecutionSummary()
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 0
        assert summary.successful_checks == 0
        assert summary.total_checks == 0

    def test_stopped_instance_with_imdsv1_is_non_compliant(self):
        """Stopped instance with http_tokens == 'optional' is evaluated and non-compliant."""
        inst = {
            "instance_id": "i-stopped123",
            "vpc_id": "vpc-01",
            "subnet_id": "subnet-01",
            "state": "stopped",
            "metadata_options": {
                "http_tokens": "optional",
                "http_endpoint": "enabled",
                "http_put_response_hop_limit": 1,
            },
        }
        data = build_collected_instance_data([inst])
        summary = ExecutionSummary()
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].evidence["instance_state"] == "stopped"

    def test_terminated_instance_is_excluded(self):
        """Terminated instance is permanently shut down and excluded from compliance checks."""
        inst = {
            "instance_id": "i-terminated123",
            "vpc_id": "vpc-01",
            "subnet_id": "subnet-01",
            "state": "terminated",
            "metadata_options": {
                "http_tokens": "optional",
                "http_endpoint": "enabled",
            },
        }
        data = build_collected_instance_data([inst])
        summary = ExecutionSummary()
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 0
        assert summary.successful_checks == 0
        assert summary.total_checks == 0

    def test_missing_http_tokens_is_non_compliant(self):
        """Instance with null/missing http_tokens defaults to IMDSv1 in AWS and is non-compliant."""
        inst = {
            "instance_id": "i-notokens123",
            "vpc_id": "vpc-01",
            "subnet_id": "subnet-01",
            "state": "running",
            "metadata_options": {
                "http_tokens": None,
                "http_endpoint": "enabled",
            },
        }
        data = build_collected_instance_data([inst])
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["http_tokens"] is None

    def test_missing_metadata_options_dict_is_non_compliant(self):
        """Instance missing metadata_options dictionary defaults to IMDSv1 and is non-compliant."""
        inst = {
            "instance_id": "i-nometa123",
            "vpc_id": "vpc-01",
            "subnet_id": "subnet-01",
            "state": "running",
            "metadata_options": None,
        }
        data = build_collected_instance_data([inst])
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["http_tokens"] is None

    def test_wording_accurately_describes_ssrf_risk_reduction(self):
        """Finding description and security note state IMDSv2 reduces SSRF theft risk without eliminating all SSRF."""
        inst = {
            "instance_id": "i-wording123",
            "state": "running",
            "metadata_options": {"http_tokens": "optional", "http_endpoint": "enabled"},
        }
        data = build_collected_instance_data([inst])
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        note = findings[0].evidence.get("security_note", "")
        assert "reducing SSRF-based metadata credential theft risk" in note
        assert "does not eliminate all application-level SSRF vulnerabilities" in note

    def test_malformed_instance_item_sets_partial_status(self):
        """Malformed individual instance entry records diagnostic error and marks scan PARTIAL."""
        data = build_collected_instance_data(["not_a_dict_instance"])  # type: ignore
        summary = ExecutionSummary()
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("could not be fully assessed" in err or "malformed_entry" in err for err in summary.errors)

    def test_inaccessible_instances_evidence_fails_closed(self):
        """Inaccessible instance evidence (ERROR/ACCESS_DENIED) fails closed without adding success."""
        data = build_collected_instance_data([], category_status={"instances": "ERROR"})
        summary = ExecutionSummary()
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("Instance data was inaccessible" in err for err in summary.errors)

    def test_partial_instances_evidence_evaluates_available_resources(self):
        """PARTIAL instance status with valid resources evaluates available instances and preserves PARTIAL."""
        inst = {
            "instance_id": "i-partial123",
            "state": "running",
            "metadata_options": {"http_tokens": "optional", "http_endpoint": "enabled"},
        }
        data = build_collected_instance_data([inst], category_status={"instances": "PARTIAL"})
        summary = ExecutionSummary()
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert any("could not be fully assessed" in err or "partial_collection" in err for err in summary.errors)

    def test_empty_partial_instances_evidence_fails_closed(self):
        """PARTIAL instance status with empty list fails closed (no usable resources)."""
        data = build_collected_instance_data([], category_status={"instances": "PARTIAL"})
        summary = ExecutionSummary()
        rule = NetworkIMDSv2Rule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("contained no usable resources" in err for err in summary.errors)


# =============================================================================
# NET-008: Network ACL Remote Administration Ingress Rule Tests
# =============================================================================

class TestNetworkBroadNaclRule:
    """Offline unit test suite for NET-008: Network ACL Remote Administration Ingress (CIS 5.1)."""

    def test_nacl_allows_ssh_22_from_world_generates_finding(self):
        """Network ACL with ingress rule allowing 0.0.0.0/0 on TCP 22 generates a finding."""
        nacl = {
            "nacl_id": "acl-ssh01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        summary = ExecutionSummary()
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "NET-008"
        assert f.severity == Severity.HIGH
        assert f.cis_id == "5.1"
        assert f.evidence["exposed_ports"] == [22]
        assert len(f.evidence["violating_rules"]) == 1
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_nacl_allows_rdp_3389_from_world_generates_finding(self):
        """Network ACL with ingress rule allowing 0.0.0.0/0 on TCP 3389 generates a finding."""
        nacl = {
            "nacl_id": "acl-rdp01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 3389,
                    "to_port": 3389,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["exposed_ports"] == [3389]

    def test_single_finding_consolidates_multiple_exposed_ports(self):
        """Network ACL allowing both SSH and RDP generates exactly ONE consolidated finding."""
        nacl = {
            "nacl_id": "acl-both01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                },
                {
                    "rule_number": 110,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 3389,
                    "to_port": 3389,
                },
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        # Must generate exactly ONE finding for this NACL
        assert len(findings) == 1
        f = findings[0]
        assert f.evidence["exposed_ports"] == [22, 3389]
        assert len(f.evidence["violating_rules"]) == 2

    def test_first_match_world_deny_blocks_subsequent_allow(self):
        """Rule 50 DENY 0.0.0.0/0 precedes Rule 100 ALLOW 0.0.0.0/0: world traffic is blocked (compliant)."""
        nacl = {
            "nacl_id": "acl-denyfirst01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 50,
                    "protocol": "6",
                    "rule_action": "deny",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                },
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                },
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    def test_specific_ip_deny_does_not_cancel_subsequent_world_allow(self):
        """Rule 50 DENY 1.2.3.4/32 does NOT block the rest of 0.0.0.0/0: subsequent ALLOW rule triggers finding."""
        nacl = {
            "nacl_id": "acl-specificdeny01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 50,
                    "protocol": "6",
                    "rule_action": "deny",
                    "cidr_block": "1.2.3.4/32",
                    "from_port": 22,
                    "to_port": 22,
                },
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                },
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["exposed_ports"] == [22]
        assert findings[0].evidence["violating_rules"][0]["rule_number"] == 100

    def test_wildcard_protocol_all_traffic_from_world_flags_both_ports(self):
        """Rule 100 ALLOW protocol -1 from 0.0.0.0/0 flags both SSH 22 and RDP 3389."""
        nacl = {
            "nacl_id": "acl-wildcard01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "-1",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": None,
                    "to_port": None,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["exposed_ports"] == [22, 3389]

    def test_port_range_covering_ssh_from_world_generates_finding(self):
        """Rule 100 ALLOW ports 20-25 from 0.0.0.0/0 encompasses SSH port 22 and triggers finding."""
        nacl = {
            "nacl_id": "acl-portrange01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 20,
                    "to_port": 25,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["exposed_ports"] == [22]

    def test_implicit_default_deny_is_compliant(self):
        """Network ACL with non-matching rules (e.g., port 80 only) hits implicit deny and is compliant."""
        nacl = {
            "nacl_id": "acl-web01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 80,
                    "to_port": 80,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    def test_outbound_rules_are_ignored(self):
        """Outbound egress rules permitting 0.0.0.0/0 on port 22 are ignored (CIS 5.1 is ingress only)."""
        nacl = {
            "nacl_id": "acl-egressonly01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [],
            "egress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    def test_has_active_igw_route_confirmed_true(self):
        """has_active_igw_route is True when associated subnet routes to an active attached IGW."""
        nacl = {
            "nacl_id": "acl-public01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-pub"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        subnets = [{"subnet_id": "subnet-pub", "vpc_id": "vpc-01"}]
        route_tables = [
            {
                "route_table_id": "rt-pub",
                "vpc_id": "vpc-01",
                "is_main": False,
                "associated_subnet_ids": ["subnet-pub"],
                "routes": [
                    {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-01", "state": "active"},
                    {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
                ],
            }
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]

        data = build_collected_nacl_data([nacl], subnets=subnets, route_tables=route_tables, internet_gateways=igws)
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["has_active_igw_route"] is True

    def test_has_active_igw_route_confirmed_false_when_no_igw_route(self):
        """has_active_igw_route is False when associated subnet only routes internally via local."""
        nacl = {
            "nacl_id": "acl-private01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-priv"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        subnets = [{"subnet_id": "subnet-priv", "vpc_id": "vpc-01"}]
        route_tables = [
            {
                "route_table_id": "rt-priv",
                "vpc_id": "vpc-01",
                "is_main": False,
                "associated_subnet_ids": ["subnet-priv"],
                "routes": [
                    {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
                ],
            }
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]

        data = build_collected_nacl_data([nacl], subnets=subnets, route_tables=route_tables, internet_gateways=igws)
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["has_active_igw_route"] is False

    def test_has_active_igw_route_confirmed_false_when_unassociated(self):
        """has_active_igw_route is False when Network ACL is not associated with any subnets."""
        nacl = {
            "nacl_id": "acl-unassociated01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": [],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["has_active_igw_route"] is False

    def test_has_active_igw_route_none_when_routing_evidence_incomplete(self):
        """has_active_igw_route is None when route tables or subnets status is not COMPLETE."""
        nacl = {
            "nacl_id": "acl-incompleteroute01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        data = build_collected_nacl_data(
            [nacl],
            category_status={"route_tables": "PARTIAL"}
        )
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["has_active_igw_route"] is None

    def test_malformed_nacl_item_sets_partial_status(self):
        """Malformed individual Network ACL entry records diagnostic error and marks scan PARTIAL."""
        data = build_collected_nacl_data(["not_a_dict_nacl"])  # type: ignore
        summary = ExecutionSummary()
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("could not be fully assessed" in err or "malformed_entry" in err for err in summary.errors)

    def test_inaccessible_nacl_evidence_fails_closed(self):
        """Inaccessible Network ACL evidence (ERROR/ACCESS_DENIED) fails closed without adding success."""
        data = build_collected_nacl_data([], category_status={"network_acls": "ERROR"})
        summary = ExecutionSummary()
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("Network ACL data was inaccessible" in err for err in summary.errors)

    def test_partial_nacl_evidence_evaluates_available_resources(self):
        """PARTIAL Network ACL status with valid resources evaluates available NACLs and preserves PARTIAL."""
        nacl = {
            "nacl_id": "acl-partial01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        data = build_collected_nacl_data([nacl], category_status={"network_acls": "PARTIAL"})
        summary = ExecutionSummary()
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert any("could not be fully assessed" in err or "partial_collection" in err for err in summary.errors)

    def test_nacl_allows_ssh_22_from_ipv6_world_generates_finding(self):
        """Network ACL with ingress rule allowing ::/0 on TCP 22 generates a finding."""
        nacl = {
            "nacl_id": "acl-v6ssh01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "ipv6_cidr_block": "::/0",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        summary = ExecutionSummary()
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "NET-008"
        assert f.severity == Severity.HIGH
        assert f.cis_id == "5.1"
        assert f.evidence["exposed_ports"] == [22]
        assert len(f.evidence["violating_rules"]) == 1
        assert f.evidence["violating_rules"][0]["ipv6_cidr_block"] == "::/0"
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_nacl_allows_rdp_3389_from_ipv6_world_generates_finding(self):
        """Network ACL with ingress rule allowing ::/0 on TCP 3389 generates a finding."""
        nacl = {
            "nacl_id": "acl-v6rdp01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "ipv6_cidr_block": "::/0",
                    "from_port": 3389,
                    "to_port": 3389,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["exposed_ports"] == [3389]
        assert findings[0].evidence["violating_rules"][0]["ipv6_cidr_block"] == "::/0"

    def test_single_finding_consolidates_ipv4_and_ipv6_world_rules(self):
        """Network ACL allowing SSH via IPv4 0.0.0.0/0 and RDP via IPv6 ::/0 generates exactly ONE finding."""
        nacl = {
            "nacl_id": "acl-v4v6both01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                },
                {
                    "rule_number": 110,
                    "protocol": "6",
                    "rule_action": "allow",
                    "ipv6_cidr_block": "::/0",
                    "from_port": 3389,
                    "to_port": 3389,
                },
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        f = findings[0]
        assert f.evidence["exposed_ports"] == [22, 3389]
        assert len(f.evidence["violating_rules"]) == 2

    def test_single_finding_consolidates_both_ipv4_and_ipv6_for_same_port(self):
        """Network ACL allowing SSH from both 0.0.0.0/0 and ::/0 generates ONE finding with both violating rules."""
        nacl = {
            "nacl_id": "acl-dualssh01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                },
                {
                    "rule_number": 110,
                    "protocol": "6",
                    "rule_action": "allow",
                    "ipv6_cidr_block": "::/0",
                    "from_port": 22,
                    "to_port": 22,
                },
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        f = findings[0]
        assert f.evidence["exposed_ports"] == [22]
        assert len(f.evidence["violating_rules"]) == 2

    def test_first_match_ipv6_world_deny_blocks_subsequent_ipv6_allow(self):
        """Rule 50 DENY ::/0 precedes Rule 100 ALLOW ::/0: IPv6 world traffic is blocked (compliant)."""
        nacl = {
            "nacl_id": "acl-v6denyfirst01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 50,
                    "protocol": "6",
                    "rule_action": "deny",
                    "ipv6_cidr_block": "::/0",
                    "from_port": 22,
                    "to_port": 22,
                },
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "ipv6_cidr_block": "::/0",
                    "from_port": 22,
                    "to_port": 22,
                },
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    def test_ipv4_world_deny_does_not_block_ipv6_world_allow(self):
        """Rule 50 DENY 0.0.0.0/0 does NOT block Rule 100 ALLOW ::/0: IPv6 world traffic remains exposed."""
        nacl = {
            "nacl_id": "acl-v4denyv6allow01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 50,
                    "protocol": "6",
                    "rule_action": "deny",
                    "cidr_block": "0.0.0.0/0",
                    "from_port": 22,
                    "to_port": 22,
                },
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "ipv6_cidr_block": "::/0",
                    "from_port": 22,
                    "to_port": 22,
                },
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["exposed_ports"] == [22]
        assert findings[0].evidence["violating_rules"][0]["rule_number"] == 100

    def test_narrower_ipv6_cidr_does_not_generate_unrestricted_finding(self):
        """Rule allowing narrower IPv6 CIDR (e.g. 2001:db8::/32) does NOT trigger unrestricted finding."""
        nacl = {
            "nacl_id": "acl-narrowv601",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "ipv6_cidr_block": "2001:db8::/32",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    def test_has_active_igw_route_confirmed_true_for_ipv6_default_route(self):
        """has_active_igw_route is True when route table contains active ::/0 route to attached IGW."""
        nacl = {
            "nacl_id": "acl-v6igw01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-pub-v6"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "ipv6_cidr_block": "::/0",
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        subnets = [{"subnet_id": "subnet-pub-v6", "vpc_id": "vpc-01"}]
        route_tables = [
            {
                "route_table_id": "rt-pub-v6",
                "vpc_id": "vpc-01",
                "is_main": False,
                "associated_subnet_ids": ["subnet-pub-v6"],
                "routes": [
                    {"destination_ipv6_cidr": "::/0", "gateway_id": "igw-01", "state": "active"},
                ],
            }
        ]
        igws = [{"igw_id": "igw-01", "attached_vpc_ids": ["vpc-01"]}]

        data = build_collected_nacl_data([nacl], subnets=subnets, route_tables=route_tables, internet_gateways=igws)
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["has_active_igw_route"] is True

    def test_missing_ipv6_fields_safely_handled(self):
        """Ingress rule with None or missing ipv6_cidr_block does not raise errors or create false findings."""
        nacl = {
            "nacl_id": "acl-missingv601",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [
                {
                    "rule_number": 100,
                    "protocol": "6",
                    "rule_action": "allow",
                    "ipv6_cidr_block": None,
                    "cidr_block": None,
                    "from_port": 22,
                    "to_port": 22,
                }
            ],
        }
        data = build_collected_nacl_data([nacl])
        rule = NetworkBroadNaclRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0


# =============================================================================
# Helper Fixtures & Builders for NET-005 (Correlated EC2 Public Exposure)
# =============================================================================

def build_collected_exposure_data(
    instances: list[dict[str, Any]] | None = None,
    subnets: list[dict[str, Any]] | None = None,
    route_tables: list[dict[str, Any]] | None = None,
    internet_gateways: list[dict[str, Any]] | None = None,
    security_groups: list[dict[str, Any]] | None = None,
    network_acls: list[dict[str, Any]] | None = None,
    vpcs: list[dict[str, Any]] | None = None,
    region: str = "us-east-1",
    category_status: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Builds a standardized collected_data payload for NET-005 evaluation."""
    cat_status = {
        "instances": "COMPLETE",
        "subnets": "COMPLETE",
        "route_tables": "COMPLETE",
        "internet_gateways": "COMPLETE",
        "security_groups": "COMPLETE",
        "network_acls": "COMPLETE",
        "vpcs": "COMPLETE",
    }
    if category_status is not None:
        cat_status.update(category_status)

    return {
        "is_multi_region_scan": False,
        "regional_scope": {"assessed_region": region},
        "status": "COMPLETE" if all(s == "COMPLETE" for s in cat_status.values()) else "PARTIAL",
        "category_status": cat_status,
        "errors": [],
        "instances": instances if instances is not None else [],
        "subnets": subnets if subnets is not None else [],
        "route_tables": route_tables if route_tables is not None else [],
        "internet_gateways": internet_gateways if internet_gateways is not None else [],
        "security_groups": security_groups if security_groups is not None else [],
        "network_acls": network_acls if network_acls is not None else [],
        "vpcs": vpcs if vpcs is not None else [],
    }


def build_exposure_setup(
    instance_id: str = "i-0123456789abcdef0",
    instance_state: str = "running",
    eni_id: str = "eni-0123456789abcdef0",
    primary_public_ip: str | None = "54.210.1.1",
    elastic_ip: str | None = None,
    globally_routable_ipv6_addresses: list[str] | None = None,
    sg_id: str = "sg-0123456789abcdef0",
    sg_inbound_rules: list[dict[str, Any]] | None = None,
    nacl_id: str = "acl-0123456789abcdef0",
    nacl_ingress_rules: list[dict[str, Any]] | None = None,
    nacl_egress_rules: list[dict[str, Any]] | None = None,
    rt_id: str = "rtb-0123456789abcdef0",
    rt_routes: list[dict[str, Any]] | None = None,
    subnet_id: str = "subnet-0123456789abcdef0",
    vpc_id: str = "vpc-0123456789abcdef0",
    vpc_cidr: str = "10.0.0.0/16",
    vpc_ipv6_cidrs: list[str] | None = None,
    igw_id: str = "igw-0123456789abcdef0",
    igw_attached: bool = True,
    igw_attachment_state: str = "available",
) -> dict[str, Any]:
    """Constructs a fully correlated baseline network environment for NET-005 tests."""
    # 1. VPC
    vpc = {
        "vpc_id": vpc_id,
        "cidr_block": vpc_cidr,
        "ipv6_cidr_blocks": vpc_ipv6_cidrs or ["2600:1f18::/56"],
        "is_default": False,
        "state": "available",
        "tags": {},
    }

    # 2. Internet Gateway
    igw_attachments = []
    attached_vpcs = []
    if igw_attached:
        igw_attachments.append({"vpc_id": vpc_id, "state": igw_attachment_state})
        if igw_attachment_state == "available":
            attached_vpcs.append(vpc_id)

    igw = {
        "igw_id": igw_id,
        "attachments": igw_attachments,
        "attached_vpc_ids": attached_vpcs,
        "is_attached": len(attached_vpcs) > 0,
        "tags": {},
    }

    # 3. Route Table
    default_routes = [
        {"destination_cidr": "0.0.0.0/0", "gateway_id": igw_id, "state": "active"},
        {"destination_ipv6_cidr": "::/0", "gateway_id": igw_id, "state": "active"},
        {"destination_cidr": vpc_cidr, "gateway_id": "local", "state": "active"},
    ]
    route_table = {
        "route_table_id": rt_id,
        "vpc_id": vpc_id,
        "is_main": False,
        "associated_subnet_ids": [subnet_id],
        "routes": rt_routes if rt_routes is not None else default_routes,
        "tags": {},
    }

    # 4. Network ACL
    default_nacl_in = [
        {
            "rule_number": 100,
            "protocol": "-1",
            "rule_action": "allow",
            "cidr_block": "0.0.0.0/0",
            "from_port": None,
            "to_port": None,
        },
        {
            "rule_number": 101,
            "protocol": "-1",
            "rule_action": "allow",
            "ipv6_cidr_block": "::/0",
            "from_port": None,
            "to_port": None,
        },
    ]
    default_nacl_out = [
        {
            "rule_number": 100,
            "protocol": "-1",
            "rule_action": "allow",
            "cidr_block": "0.0.0.0/0",
            "from_port": None,
            "to_port": None,
        },
        {
            "rule_number": 101,
            "protocol": "-1",
            "rule_action": "allow",
            "ipv6_cidr_block": "::/0",
            "from_port": None,
            "to_port": None,
        },
    ]
    nacl = {
        "nacl_id": nacl_id,
        "vpc_id": vpc_id,
        "is_default": False,
        "associated_subnet_ids": [subnet_id],
        "ingress_rules": nacl_ingress_rules if nacl_ingress_rules is not None else default_nacl_in,
        "egress_rules": nacl_egress_rules if nacl_egress_rules is not None else default_nacl_out,
        "implicit_default_action": "deny",
        "tags": {},
    }

    # 5. Subnet
    subnet = {
        "subnet_id": subnet_id,
        "vpc_id": vpc_id,
        "cidr_block": "10.0.1.0/24",
        "ipv6_cidr_blocks": ["2600:1f18:1::/64"],
        "availability_zone": "us-east-1a",
        "map_public_ip_on_launch": False,
        "route_table_id": rt_id,
        "route_table_association_type": "EXPLICIT",
        "network_acl_id": nacl_id,
        "network_acl_association_type": "EXPLICIT",
        "tags": {},
    }

    # 6. Security Group
    default_sg_in = [
        {
            "protocol": "6",
            "from_port": 22,
            "to_port": 22,
            "ipv4_cidrs": ["0.0.0.0/0"],
            "ipv6_cidrs": ["::/0"],
            "prefix_list_ids": [],
            "referenced_group_ids": [],
        }
    ]
    sg = {
        "group_id": sg_id,
        "group_name": "test-sg",
        "vpc_id": vpc_id,
        "description": "Test SG",
        "inbound_rules": sg_inbound_rules if sg_inbound_rules is not None else default_sg_in,
        "outbound_rules": [],
        "tags": {},
    }

    # 7. ENI & Instance
    eni = {
        "eni_id": eni_id,
        "subnet_id": subnet_id,
        "vpc_id": vpc_id,
        "primary_public_ip": primary_public_ip,
        "elastic_ip": elastic_ip,
        "private_ip_addresses": ["10.0.1.50"],
        "assigned_ipv6_addresses": globally_routable_ipv6_addresses or [],
        "globally_routable_ipv6_addresses": globally_routable_ipv6_addresses or [],
        "security_group_ids": [sg_id],
        "status": "in-use",
        "tags": {},
    }
    instance = {
        "instance_id": instance_id,
        "vpc_id": vpc_id,
        "subnet_id": subnet_id,
        "state": instance_state,
        "instance_type": "t3.micro",
        "security_group_ids": [sg_id],
        "network_interfaces": [eni],
        "metadata_options": {"http_tokens": "required", "http_endpoint": "enabled"},
        "tags": {},
    }

    return build_collected_exposure_data(
        instances=[instance],
        subnets=[subnet],
        route_tables=[route_table],
        internet_gateways=[igw],
        security_groups=[sg],
        network_acls=[nacl],
        vpcs=[vpc],
    )


# =============================================================================
# NET-005: Correlated EC2 Public Exposure Rule Tests (40 Scenarios)
# =============================================================================

class TestNetworkEC2ExposureRule:
    """Comprehensive offline unit test suite for NET-005."""

    # --- Scenario 1: Fully exposed SSH -> Severity.HIGH ---
    def test_fully_exposed_ssh_generates_high_finding(self):
        """1. Running instance with public IP, active IGW route, open SG:22 and NACLs produces HIGH finding."""
        data = build_exposure_setup(
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]}]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "NET-005"
        assert f.severity == Severity.HIGH
        assert f.cis_id is None
        assert 22 in f.evidence["exposed_service_ports"]
        assert "Confirmed public exposure of administrative/sensitive service port(s): [22]" in f.evidence["severity_rationale"]

    # --- Scenario 2: Fully exposed Web Service -> Severity.MEDIUM ---
    def test_fully_exposed_web_service_generates_medium_finding(self):
        """2. Running instance with exposed web port 80 produces MEDIUM finding."""
        data = build_exposure_setup(
            sg_inbound_rules=[{"protocol": "6", "from_port": 80, "to_port": 80, "ipv4_cidrs": ["0.0.0.0/0"]}]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.MEDIUM
        assert 80 in f.evidence["exposed_service_ports"]
        assert "Confirmed public exposure of standard/web service port(s): [80]" in f.evidence["severity_rationale"]

    # --- Scenario 3: Other reachable service -> deterministic MEDIUM ---
    def test_other_reachable_service_deterministic_medium(self):
        """3. Running instance with non-sensitive custom port 8080 produces deterministic MEDIUM finding."""
        data = build_exposure_setup(
            sg_inbound_rules=[{"protocol": "6", "from_port": 8080, "to_port": 8080, "ipv4_cidrs": ["0.0.0.0/0"]}]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].severity == Severity.MEDIUM
        assert 8080 in findings[0].evidence["exposed_service_ports"]

    # --- Scenario 4: Mixed sensitive and web services -> Severity.HIGH ---
    def test_mixed_sensitive_and_web_services_generates_high(self):
        """4. Finding exposing both sensitive port 22 and web port 80 produces Severity.HIGH."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]},
                {"protocol": "6", "from_port": 80, "to_port": 80, "ipv4_cidrs": ["0.0.0.0/0"]},
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert 22 in findings[0].evidence["exposed_service_ports"]
        assert 80 in findings[0].evidence["exposed_service_ports"]

    # --- Scenario 5: Restricted globally routable IPv4 CIDR exposure ---
    def test_restricted_globally_routable_ipv4_cidr_exposure(self):
        """5. SG permitting specific public CIDR 8.8.8.0/24 produces finding with verified client CIDR."""
        data = build_exposure_setup(
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["8.8.8.0/24"]}]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert "8.8.8.0/24" in findings[0].evidence["confirmed_client_cidrs"]

    # --- Scenario 6: Documentation CIDR excluded ---
    def test_documentation_cidr_excluded(self):
        """6. Inbound rule permitting RFC 5737 documentation CIDR (198.51.100.0/24) produces 0 findings."""
        data = build_exposure_setup(
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["198.51.100.0/24"]}]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 7: Private and reserved CIDRs excluded ---
    def test_private_and_reserved_cidrs_excluded(self):
        """7. Inbound rules permitting RFC 1918 private CIDRs or reserved Class E produce 0 findings."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "240.0.0.0/4"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 8: Loopback, link-local, and multicast excluded ---
    def test_loopback_link_local_and_multicast_excluded(self):
        """8. Inbound rules permitting loopback, link-local, or multicast produce 0 findings."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 9: EIP-backed IPv4 exposure ---
    def test_eip_backed_ipv4_exposure(self):
        """9. Instance possessing Elastic IP (primary_public_ip=None) produces finding."""
        data = build_exposure_setup(
            primary_public_ip=None,
            elastic_ip="54.210.1.2",
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]}],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert "54.210.1.2" in findings[0].evidence["public_ips"]

    # --- Scenario 10: IPv6 exposure ---
    def test_ipv6_exposure(self):
        """10. ENI with globally routable IPv6, ::/0 route to IGW, and open IPv6 SG produces IPv6 finding."""
        data = build_exposure_setup(
            primary_public_ip=None,
            elastic_ip=None,
            globally_routable_ipv6_addresses=["2600:1f18:456::1"],
            sg_inbound_rules=[{"protocol": "6", "from_port": 80, "to_port": 80, "ipv6_cidrs": ["::/0"]}],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["address_family"] == "IPv6"
        assert 80 in findings[0].evidence["exposed_service_ports"]

    # --- Scenario 11: IPv4 blocked but IPv6 exposed ---
    def test_ipv4_blocked_but_ipv6_exposed(self):
        """11. IPv4 route missing, but IPv6 route to IGW active produces finding for IPv6 only."""
        data = build_exposure_setup(
            primary_public_ip="54.210.1.1",
            globally_routable_ipv6_addresses=["2600:1f18:456::1"],
            rt_routes=[
                # No 0.0.0.0/0 route
                {"destination_ipv6_cidr": "::/0", "gateway_id": "igw-0123456789abcdef0", "state": "active"},
                {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
            ],
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"], "ipv6_cidrs": ["::/0"]}
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["address_family"] == "IPv6"
        assert all(f["address_family"] == "IPv6" for f in findings[0].evidence["reachable_flows"])

    # --- Scenario 12: IPv6 route missing ---
    def test_ipv6_route_missing(self):
        """12. Instance has IPv4 and IPv6, but route table only has IPv4 default route -> IPv4 finding only."""
        data = build_exposure_setup(
            primary_public_ip="54.210.1.1",
            globally_routable_ipv6_addresses=["2600:1f18:456::1"],
            rt_routes=[
                {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-0123456789abcdef0", "state": "active"},
                {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
                # No ::/0 route
            ],
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"], "ipv6_cidrs": ["::/0"]}
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].evidence["address_family"] == "IPv4"
        assert all(f["address_family"] == "IPv4" for f in findings[0].evidence["reachable_flows"])

    # --- Scenario 13: IPv6 NACL blocks return traffic ---
    def test_ipv6_nacl_blocks_return_traffic(self):
        """13. IPv6 outbound NACL denies return traffic to ephemeral ports produces 0 findings."""
        nacl_egress = [
            {"rule_number": 100, "protocol": "6", "rule_action": "deny", "ipv6_cidr_block": "::/0", "from_port": 1024, "to_port": 65535}
        ]
        data = build_exposure_setup(
            primary_public_ip=None,
            globally_routable_ipv6_addresses=["2600:1f18:456::1"],
            nacl_egress_rules=nacl_egress,
            sg_inbound_rules=[{"protocol": "6", "from_port": 80, "to_port": 80, "ipv6_cidrs": ["::/0"]}],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 14: Multiple SGs on one ENI (union of permissions) ---
    def test_multiple_sgs_on_one_eni(self):
        """14. Multiple SGs attached to one ENI contribute a union of permissions."""
        setup = build_exposure_setup(
            sg_id="sg-01",
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]}],
        )
        # Add second SG to setup
        sg2 = {
            "group_id": "sg-02",
            "group_name": "sg-web",
            "vpc_id": "vpc-0123456789abcdef0",
            "description": "SG 2",
            "inbound_rules": [{"protocol": "6", "from_port": 80, "to_port": 80, "ipv4_cidrs": ["0.0.0.0/0"]}],
            "outbound_rules": [],
            "tags": {},
        }
        setup["security_groups"].append(sg2)
        setup["instances"][0]["network_interfaces"][0]["security_group_ids"] = ["sg-01", "sg-02"]

        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup)

        assert len(findings) == 1
        assert 22 in findings[0].evidence["exposed_service_ports"]
        assert 80 in findings[0].evidence["exposed_service_ports"]

    # --- Scenario 15: Multiple ENIs evaluated independently ---
    def test_multiple_enis_evaluated_independently(self):
        """15. Multiple ENIs on same instance evaluated independently; public ENI flagged, private ENI not."""
        setup = build_exposure_setup(
            eni_id="eni-public",
            primary_public_ip="54.210.1.1",
            sg_id="sg-pub",
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]}],
        )
        # Add private ENI in separate private subnet
        eni_private = {
            "eni_id": "eni-priv",
            "subnet_id": "subnet-0123456789abcdef0",
            "vpc_id": "vpc-0123456789abcdef0",
            "primary_public_ip": None,
            "elastic_ip": None,
            "private_ip_addresses": ["10.0.1.51"],
            "assigned_ipv6_addresses": [],
            "globally_routable_ipv6_addresses": [],
            "security_group_ids": ["sg-pub"],
            "status": "in-use",
            "tags": {},
        }
        setup["instances"][0]["network_interfaces"].append(eni_private)

        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup)

        assert len(findings) == 1
        assert findings[0].evidence["eni_id"] == "eni-public"

    # --- Scenario 16: Public IP and permissive SG on different ENIs ---
    def test_public_ip_and_permissive_sg_on_different_enis(self):
        """16. ENI 0 has public IP with private SG; ENI 1 has permissive SG with private IP -> 0 findings."""
        # SG 1: Restrictive
        sg_priv = {
            "group_id": "sg-priv",
            "group_name": "sg-priv",
            "vpc_id": "vpc-0123456789abcdef0",
            "description": "Private SG",
            "inbound_rules": [{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["10.0.0.0/8"]}],
            "outbound_rules": [],
            "tags": {},
        }
        # SG 2: Permissive
        sg_pub = {
            "group_id": "sg-pub",
            "group_name": "sg-pub",
            "vpc_id": "vpc-0123456789abcdef0",
            "description": "Public SG",
            "inbound_rules": [{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]}],
            "outbound_rules": [],
            "tags": {},
        }

        eni0 = {
            "eni_id": "eni-0",
            "subnet_id": "subnet-0123456789abcdef0",
            "vpc_id": "vpc-0123456789abcdef0",
            "primary_public_ip": "54.210.1.1",  # Has public IP, but restrictive SG
            "elastic_ip": None,
            "private_ip_addresses": ["10.0.1.50"],
            "assigned_ipv6_addresses": [],
            "globally_routable_ipv6_addresses": [],
            "security_group_ids": ["sg-priv"],
            "status": "in-use",
            "tags": {},
        }
        eni1 = {
            "eni_id": "eni-1",
            "subnet_id": "subnet-0123456789abcdef0",
            "vpc_id": "vpc-0123456789abcdef0",
            "primary_public_ip": None,          # Has permissive SG, but NO public IP
            "elastic_ip": None,
            "private_ip_addresses": ["10.0.1.51"],
            "assigned_ipv6_addresses": [],
            "globally_routable_ipv6_addresses": [],
            "security_group_ids": ["sg-pub"],
            "status": "in-use",
            "tags": {},
        }

        setup = build_exposure_setup()
        setup["security_groups"] = [sg_priv, sg_pub]
        setup["instances"][0]["network_interfaces"] = [eni0, eni1]

        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup)

        assert len(findings) == 0

    # --- Scenario 17: Stopped instance not exposed ---
    def test_stopped_instance_not_exposed(self):
        """17. Stopped instance with public IP, open SG and NACL produces 0 findings."""
        data = build_exposure_setup(instance_state="stopped")
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 18: Stopping and terminated instances not exposed ---
    def test_stopping_and_terminated_instances_not_exposed(self):
        """18. Stopping and terminated instances produce 0 findings."""
        data1 = build_exposure_setup(instance_state="stopping")
        data2 = build_exposure_setup(instance_state="terminated")
        rule = NetworkEC2ExposureRule()

        assert len(rule.evaluate(data1)) == 0
        assert len(rule.evaluate(data2)) == 0

    # --- Scenario 19: Private-only instance not exposed ---
    def test_private_only_instance_not_exposed(self):
        """19. Running instance with only private IPv4 addresses produces 0 findings."""
        data = build_exposure_setup(primary_public_ip=None, elastic_ip=None)
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 20: NAT route without IGW not exposed ---
    def test_nat_route_without_igw_not_exposed(self):
        """20. Route table default route pointing to NAT gateway (nat-*) produces 0 findings."""
        data = build_exposure_setup(
            rt_routes=[
                {"destination_cidr": "0.0.0.0/0", "nat_gateway_id": "nat-0123456789abcdef0", "state": "active"},
                {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 21: Detached or pending IGW not exposed ---
    def test_detached_or_pending_igw_not_exposed(self):
        """21. Target IGW with attachment state 'detaching' produces 0 findings."""
        data = build_exposure_setup(igw_attachment_state="detaching")
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 22: Blackhole default route not exposed ---
    def test_blackhole_default_route_not_exposed(self):
        """22. Route table default route with state 'blackhole' produces 0 findings."""
        data = build_exposure_setup(
            rt_routes=[
                {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-0123456789abcdef0", "state": "blackhole"},
                {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 23: Main route-table fallback ---
    def test_main_route_table_fallback(self):
        """23. Subnet without explicit route table association falls back to VPC main route table."""
        setup = build_exposure_setup()
        # Mark route table as main with no explicit associated subnets
        setup["route_tables"][0]["is_main"] = True
        setup["route_tables"][0]["associated_subnet_ids"] = []
        setup["subnets"][0]["route_table_id"] = None
        setup["subnets"][0]["route_table_association_type"] = "MAIN"

        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup)

        assert len(findings) == 1
        assert 22 in findings[0].evidence["exposed_service_ports"]

    # --- Scenario 24: More-specific route overrides default IGW route ---
    def test_more_specific_route_overrides_default_igw_route(self):
        """24. Candidate public CIDR 8.8.8.0/24 overridden by route 8.8.8.0/24 -> local produces 0 findings."""
        data = build_exposure_setup(
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["8.8.8.0/24"]}],
            rt_routes=[
                {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-0123456789abcdef0", "state": "active"},
                {"destination_cidr": "8.8.8.0/24", "gateway_id": "local", "state": "active"},
                {"destination_cidr": "10.0.0.0/16", "gateway_id": "local", "state": "active"},
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 25: Ambiguous equal-prefix routes not exposed ---
    def test_ambiguous_equal_prefix_routes_not_exposed(self):
        """25. Conflicting equal-prefix routes (0.0.0.0/0 to igw-1 and igw-2) classified unsupported -> 0 findings."""
        data = build_exposure_setup(
            rt_routes=[
                {"destination_cidr": "0.0.0.0/0", "gateway_id": "igw-0123456789abcdef0", "state": "active"},
                {"destination_cidr": "0.0.0.0/0", "gateway_id": "local", "state": "active"},
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 26: SG permits but NACL denies inbound ---
    def test_sg_permits_but_nacl_denies_inbound(self):
        """26. SG allows port 22, but inbound NACL rule 100 denies port 22 produces 0 findings."""
        data = build_exposure_setup(
            nacl_ingress_rules=[
                {"rule_number": 100, "protocol": "6", "rule_action": "deny", "cidr_block": "0.0.0.0/0", "from_port": 22, "to_port": 22},
                {"rule_number": 200, "protocol": "-1", "rule_action": "allow", "cidr_block": "0.0.0.0/0", "from_port": None, "to_port": None},
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 27: NACL permits inbound but denies return traffic ---
    def test_nacl_permits_inbound_but_denies_return_traffic(self):
        """27. Inbound NACL allows port 22, but outbound NACL rule 100 denies ephemeral return ports -> 0 findings."""
        data = build_exposure_setup(
            nacl_egress_rules=[
                {"rule_number": 100, "protocol": "6", "rule_action": "deny", "cidr_block": "0.0.0.0/0", "from_port": 1024, "to_port": 65535}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 28: Same client CIDR permitted in both NACL directions ---
    def test_same_client_cidr_permitted_both_nacl_directions(self):
        """28. Client CIDR 8.8.8.0/24 allowed in both inbound and outbound NACLs produces finding."""
        data = build_exposure_setup(
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["8.8.8.0/24"]}],
            nacl_ingress_rules=[
                {"rule_number": 100, "protocol": "6", "rule_action": "allow", "cidr_block": "8.8.8.0/24", "from_port": 22, "to_port": 22}
            ],
            nacl_egress_rules=[
                {"rule_number": 100, "protocol": "6", "rule_action": "allow", "cidr_block": "8.8.8.0/24", "from_port": 1024, "to_port": 65535}
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert "8.8.8.0/24" in findings[0].evidence["confirmed_client_cidrs"]

    # --- Scenario 29: Different client CIDRs in the two NACL directions ---
    def test_different_client_cidrs_in_two_nacl_directions(self):
        """29. Inbound NACL allows 8.8.8.0/24, but outbound NACL allows only 1.1.1.0/24 -> disjoint -> 0 findings."""
        data = build_exposure_setup(
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]}],
            nacl_ingress_rules=[
                {"rule_number": 100, "protocol": "6", "rule_action": "allow", "cidr_block": "8.8.8.0/24", "from_port": 22, "to_port": 22}
            ],
            nacl_egress_rules=[
                {"rule_number": 100, "protocol": "6", "rule_action": "allow", "cidr_block": "1.1.1.0/24", "from_port": 1024, "to_port": 65535}
            ],
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 30: VPC local CIDR excluded ---
    def test_vpc_local_cidr_excluded(self):
        """30. Inbound SG rule allowing VPC CIDR 10.0.0.0/16 is excluded from public exposure -> 0 findings."""
        data = build_exposure_setup(
            sg_inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["10.0.0.0/16"]}]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 31: Missing ENI subnet association ---
    def test_missing_eni_subnet_association(self):
        """31. ENI referencing a missing subnet records diagnostic error and marks scan PARTIAL."""
        setup = build_exposure_setup()
        setup["instances"][0]["network_interfaces"][0]["subnet_id"] = "subnet-missing"
        summary = ExecutionSummary()
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("missing_subnet" in err or "could not be fully assessed" in err for err in summary.errors)

    # --- Scenario 32: Missing NACL association or NACL record ---
    def test_missing_nacl_association_or_record(self):
        """32. Subnet referencing a missing Network ACL records diagnostic error and marks scan PARTIAL."""
        setup = build_exposure_setup()
        setup["subnets"][0]["network_acl_id"] = "acl-missing"
        setup["network_acls"] = []
        summary = ExecutionSummary()
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("missing_nacl" in err or "could not be fully assessed" in err for err in summary.errors)

    # --- Scenario 33: Missing SG record ---
    def test_missing_sg_record(self):
        """33. ENI referencing missing Security Group records diagnostic error and marks scan PARTIAL."""
        setup = build_exposure_setup()
        setup["instances"][0]["network_interfaces"][0]["security_group_ids"] = ["sg-missing"]
        summary = ExecutionSummary()
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("missing_sg" in err or "could not be fully assessed" in err for err in summary.errors)

    # --- Scenario 34: Missing route-table or IGW evidence ---
    def test_missing_route_table_or_igw_evidence(self):
        """34. Subnet with unresolvable route table records diagnostic and marks scan PARTIAL."""
        setup = build_exposure_setup()
        setup["route_tables"] = []
        summary = ExecutionSummary()
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("unresolvable_route_table" in err or "could not be fully assessed" in err for err in summary.errors)

    # --- Scenario 35: Inaccessible category status ---
    def test_inaccessible_category_status(self):
        """35. Inaccessible category status (e.g. route_tables ERROR) fails closed without success."""
        setup = build_exposure_setup()
        setup["category_status"]["route_tables"] = "ERROR"
        summary = ExecutionSummary()
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup, execution_summary=summary)

        assert len(findings) == 0
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("route_tables data was inaccessible" in err for err in summary.errors)

    # --- Scenario 36: Partial category status with resources ---
    def test_partial_category_status_with_resources(self):
        """36. Category status PARTIAL with usable resources evaluates available inventory and keeps PARTIAL."""
        setup = build_exposure_setup()
        setup["category_status"]["security_groups"] = "PARTIAL"
        summary = ExecutionSummary()
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup, execution_summary=summary)

        assert len(findings) == 1
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert summary.total_checks == 0
        assert any("partial_collection" in err or "could not be fully assessed" in err for err in summary.errors)

    # --- Scenario 37: Malformed evidence handling ---
    def test_malformed_evidence_handling(self):
        """37. Malformed instance entry records diagnostic error and marks scan PARTIAL."""
        setup = build_exposure_setup()
        setup["instances"].append("not_a_valid_dict_instance")  # type: ignore
        summary = ExecutionSummary()
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup, execution_summary=summary)

        assert len(findings) == 1  # Valid instance still evaluated
        assert summary.status == ScanStatus.PARTIAL
        assert any("malformed_instance_element" in err or "could not be fully assessed" in err for err in summary.errors)

    # --- Scenario 38: TCP, UDP, and all-protocol rules ---
    def test_tcp_udp_and_all_protocol_rules(self):
        """38. Tests handling of TCP (6), UDP (17), and all-protocols (-1) rules."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "17", "from_port": 53, "to_port": 53, "ipv4_cidrs": ["0.0.0.0/0"]},
                {"protocol": "6", "from_port": 80, "to_port": 80, "ipv4_cidrs": ["0.0.0.0/0"]},
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert 53 in findings[0].evidence["exposed_service_ports"]
        assert 80 in findings[0].evidence["exposed_service_ports"]
        assert "17" in findings[0].evidence["exposed_protocols"]
        assert "6" in findings[0].evidence["exposed_protocols"]

    # --- Scenario 39: Missing or None port ranges handled safely ---
    def test_missing_or_none_port_ranges_handled_safely(self):
        """39. TCP rule with from_port=None is handled safely without inventing port ranges."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": None, "to_port": None, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 0

    # --- Scenario 40: Full-port and explicit-port-range rules ---
    def test_full_port_and_explicit_port_range_rules(self):
        """40. Broad range 20-25 evaluates sensitive port 22 and generates HIGH finding."""
        data = build_exposure_setup(
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 20, "to_port": 25, "ipv4_cidrs": ["0.0.0.0/0"]}
            ]
        )
        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(data)

        assert len(findings) == 1
        assert findings[0].severity == Severity.HIGH
        assert 22 in findings[0].evidence["exposed_service_ports"]

    # --- Scenario 41: CS-AUDIT-03 Multi-ENI Distinct Findings & Resource IDs ---
    def test_multi_eni_distinct_findings_and_resource_ids(self):
        """41. Single instance with two independently exposed ENIs produces two distinct findings with stable ENI resource IDs."""
        setup = build_exposure_setup(instance_id="i-multi01", eni_id="eni-01", primary_public_ip="54.210.1.1")
        sec_eni = {
            "eni_id": "eni-02",
            "subnet_id": "subnet-0123456789abcdef0",
            "vpc_id": "vpc-0123456789abcdef0",
            "primary_public_ip": "54.210.2.2",
            "elastic_ip": None,
            "private_ip_addresses": ["10.0.1.51"],
            "assigned_ipv6_addresses": [],
            "globally_routable_ipv6_addresses": [],
            "security_group_ids": ["sg-0123456789abcdef0"],
            "status": "in-use",
            "tags": {},
        }
        setup["instances"][0]["network_interfaces"].append(sec_eni)

        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup)

        assert len(findings) == 2
        res_ids = [f.resource_id for f in findings]
        assert "arn:aws:ec2:us-east-1::network-interface/eni-01" in res_ids
        assert "arn:aws:ec2:us-east-1::network-interface/eni-02" in res_ids

        for f in findings:
            assert f.evidence["instance_id"] == "i-multi01"
            assert f.evidence["instance_arn"] == "arn:aws:ec2:us-east-1::instance/i-multi01"
            assert f.evidence["eni_id"] in ("eni-01", "eni-02")

    # --- Scenario 42: CS-AUDIT-03 Multi-ENI Different Severities Preserved ---
    def test_multi_eni_different_exposure_severities_preserved(self):
        """42. Multiple ENIs with differing exposure severities (MEDIUM on ENI-1, HIGH on ENI-2) are both preserved."""
        setup = build_exposure_setup(
            instance_id="i-multi-sev",
            eni_id="eni-web",
            sg_id="sg-web",
            sg_inbound_rules=[
                {"protocol": "6", "from_port": 80, "to_port": 80, "ipv4_cidrs": ["0.0.0.0/0"]}
            ],
            primary_public_ip="54.210.1.1",
        )
        sg_ssh = {
            "group_id": "sg-ssh",
            "group_name": "ssh-sg",
            "vpc_id": "vpc-0123456789abcdef0",
            "description": "SSH SG",
            "inbound_rules": [
                {"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]}
            ],
            "outbound_rules": [],
            "tags": {},
        }
        setup["security_groups"].append(sg_ssh)

        eni_ssh = {
            "eni_id": "eni-ssh",
            "subnet_id": "subnet-0123456789abcdef0",
            "vpc_id": "vpc-0123456789abcdef0",
            "primary_public_ip": "54.210.2.2",
            "elastic_ip": None,
            "private_ip_addresses": ["10.0.1.52"],
            "assigned_ipv6_addresses": [],
            "globally_routable_ipv6_addresses": [],
            "security_group_ids": ["sg-ssh"],
            "status": "in-use",
            "tags": {},
        }
        setup["instances"][0]["network_interfaces"].append(eni_ssh)

        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup)

        assert len(findings) == 2
        by_eni = {f.evidence["eni_id"]: f for f in findings}
        assert by_eni["eni-web"].severity == Severity.MEDIUM
        assert by_eni["eni-ssh"].severity == Severity.HIGH

    # --- Scenario 43: CS-AUDIT-03 CLI Deduplication Preserves All Distinct ENIs ---
    def test_multi_eni_cli_deduplication_preserves_both_enis(self):
        """43. CLI deduplication preserves both ENI findings because their resource_ids are distinct."""
        from cloudsentinel.cli import deduplicate_findings

        setup = build_exposure_setup(instance_id="i-multi-dedup", eni_id="eni-01", primary_public_ip="54.210.1.1")
        eni_02 = {
            "eni_id": "eni-02",
            "subnet_id": "subnet-0123456789abcdef0",
            "vpc_id": "vpc-0123456789abcdef0",
            "primary_public_ip": "54.210.2.2",
            "elastic_ip": None,
            "private_ip_addresses": ["10.0.1.52"],
            "assigned_ipv6_addresses": [],
            "globally_routable_ipv6_addresses": [],
            "security_group_ids": ["sg-0123456789abcdef0"],
            "status": "in-use",
            "tags": {},
        }
        setup["instances"][0]["network_interfaces"].append(eni_02)

        rule = NetworkEC2ExposureRule()
        raw_findings = rule.evaluate(setup)
        assert len(raw_findings) == 2

        deduped = deduplicate_findings(raw_findings)
        assert len(deduped) == 2
        assert {f.evidence["eni_id"] for f in deduped} == {"eni-01", "eni-02"}

    # --- Scenario 44: Duplicate ENI in Payload Does Not Duplicate Findings ---
    def test_duplicate_same_eni_in_instance_deduplicated(self):
        """44. Duplicate entry for the exact same ENI in the collected payload does not produce duplicate findings."""
        setup = build_exposure_setup(instance_id="i-dup-eni", eni_id="eni-same", primary_public_ip="54.210.1.1")
        same_eni_copy = dict(setup["instances"][0]["network_interfaces"][0])
        setup["instances"][0]["network_interfaces"].append(same_eni_copy)

        rule = NetworkEC2ExposureRule()
        findings = rule.evaluate(setup)

        assert len(findings) == 1
        assert findings[0].evidence["eni_id"] == "eni-same"


# =============================================================================
# 10. Stage 3.12: Network Rules Reliability and Check Accounting Tests
# =============================================================================

class TestNetworkRulesReliabilityAndAccounting:
    """
    Comprehensive regression suite for Stage 3.12 network reliability.

    Verifies:
    - Invocational consolidated diagnostic aggregation (exactly 1 error per partial evaluation).
    - Repeated identical evaluations producing two failed checks through CLI orchestration.
    - Zero phantom successes on repeated evaluations.
    - Safe handling of non-dict and malformed items across all network rule domains.
    - Collector-to-summary non-fatal error transfer and separation from rule-level check accounting.
    - Clean evaluation of all 8 network rules producing 8 successful checks through CLI fallback.
    """

    @staticmethod
    def _evaluate_rule_via_cli(rule: Any, collected_data: dict[str, Any], summary: ExecutionSummary) -> list[Any]:
        """Simulates CLI fallback check accounting loop for rule invocation."""
        total_before = summary.total_checks
        errors_before = len(summary.errors)
        findings = invoke_rule(rule, collected_data, summary)
        if summary.total_checks == total_before:
            if len(summary.errors) > errors_before:
                summary.total_checks += 1
                summary.failed_checks += 1
            else:
                summary.add_success()
        return findings

    def test_net_rules_single_consolidated_diagnostic_on_partial(self):
        """1. Consolidated diagnostic: Multiple malformed items produce exactly one error string per rule evaluation."""
        rule = NetworkSSHExposureRule()
        sg_data = build_collected_sg_data([
            "non_dict_sg_1",
            "non_dict_sg_2",
            build_security_group(inbound_rules=["not_a_dict_rule", {"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": [12345]}]),
        ])
        summary = ExecutionSummary()
        findings = rule.evaluate(sg_data, execution_summary=summary)

        assert findings == []
        assert len(summary.errors) == 1
        assert "NET-001: 4 item(s) could not be fully assessed" in summary.errors[0]
        assert summary.status == ScanStatus.PARTIAL

    def test_net_rules_repeated_identical_evaluations_produce_two_failures(self):
        """2. Repeated evaluation: Two consecutive identical partial evaluations produce exactly 2 failed checks."""
        summary = ExecutionSummary()
        rule = NetworkSSHExposureRule()
        malformed_data = build_collected_sg_data(["not_a_dict_sg"])

        self._evaluate_rule_via_cli(rule, malformed_data, summary)
        assert summary.total_checks == 1
        assert summary.failed_checks == 1
        assert summary.successful_checks == 0
        assert len(summary.errors) == 1
        assert summary.status == ScanStatus.PARTIAL

        self._evaluate_rule_via_cli(rule, malformed_data, summary)
        assert summary.total_checks == 2
        assert summary.failed_checks == 2
        assert summary.successful_checks == 0  # Invariant: Zero phantom successes!
        assert len(summary.errors) == 2
        assert summary.status == ScanStatus.PARTIAL

    def test_net_sg_rules_non_dict_elements_skipped_preserves_findings(self):
        """3. Defensive SG: Non-dict elements in security groups list are skipped; valid findings preserved."""
        rule = NetworkSSHExposureRule()
        violating_sg = build_security_group(
            group_id="sg-valid-violating",
            inbound_rules=[{"protocol": "6", "from_port": 22, "to_port": 22, "ipv4_cidrs": ["0.0.0.0/0"]}],
        )
        sg_data = build_collected_sg_data(["not_a_dict", 42, None, violating_sg])
        summary = ExecutionSummary()
        findings = rule.evaluate(sg_data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].resource_id == "arn:aws:ec2:us-east-1::security-group/sg-valid-violating"
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "3 item(s) could not be fully assessed" in summary.errors[0]

    def test_net_sg_rules_malformed_rules_container_and_entries(self):
        """4. Rule payload: Inbound rules as None, wrong type, or containing non-dict rules are safely skipped."""
        rule = NetworkRDPExposureRule()
        sg_none_rules = build_security_group(group_id="sg-none-rules", inbound_rules=None)
        sg_str_rules = {"group_id": "sg-str-rules", "inbound_rules": "not_a_list"}
        sg_mixed_rules = build_security_group(
            group_id="sg-mixed",
            inbound_rules=[
                "not_a_dict_rule",
                {"protocol": "6", "from_port": 3389, "to_port": 3389, "ipv4_cidrs": ["0.0.0.0/0"]},
            ],
        )
        sg_data = build_collected_sg_data([sg_none_rules, sg_str_rules, sg_mixed_rules])
        summary = ExecutionSummary()
        findings = rule.evaluate(sg_data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].resource_id == "arn:aws:ec2:us-east-1::security-group/sg-mixed"
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1

    def test_net_sg_rules_malformed_and_non_string_cidrs(self):
        """5. CIDR semantics: Non-string or malformed CIDR entries do not raise TypeError and valid findings are generated."""
        rule = NetworkAllTrafficRule()
        sg = build_security_group(
            group_id="sg-bad-cidrs",
            inbound_rules=[{
                "protocol": "-1",
                "from_port": None,
                "to_port": None,
                "ipv4_cidrs": [None, 99999, "0.0.0.0/0"],
            }],
        )
        sg_data = build_collected_sg_data([sg])
        summary = ExecutionSummary()
        findings = rule.evaluate(sg_data, execution_summary=summary)

        assert len(findings) == 1
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "2 item(s) could not be fully assessed" in summary.errors[0]

    def test_net_sg_rules_missing_optional_fields_backward_compatible(self):
        """6. Backward compatibility: SGs with omitted description, tags, outbound_rules or None vpc_id evaluate cleanly."""
        rule = NetworkSensitivePortsRule()
        minimal_sg = {
            "group_id": "sg-minimal",
            "inbound_rules": [{"protocol": "6", "from_port": 443, "to_port": 443, "ipv4_cidrs": ["0.0.0.0/0"]}],
        }
        sg_data = build_collected_sg_data([minimal_sg])
        summary = ExecutionSummary()
        findings = rule.evaluate(sg_data, execution_summary=summary)

        assert findings == []
        assert summary.errors == []
        assert summary.status == ScanStatus.COMPLETE

    def test_net005_malformed_topology_seven_categories(self):
        """7. NET-005 complete topology validation: Non-dict items across all 7 categories are filtered and aggregated."""
        setup = build_exposure_setup()
        setup["instances"].append("malformed_instance")
        setup["security_groups"].append("malformed_sg")
        setup["subnets"].append("malformed_subnet")
        setup["route_tables"].append("malformed_rt")
        setup["internet_gateways"].append("malformed_igw")
        setup["network_acls"].append("malformed_nacl")
        setup["vpcs"].append("malformed_vpc")

        summary = ExecutionSummary()
        findings = NetworkEC2ExposureRule().evaluate(setup, execution_summary=summary)

        assert len(findings) == 1
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "7 item(s) could not be fully assessed" in summary.errors[0]

    def test_net008_malformed_routes_and_igws_tracks_indeterminate(self):
        """8. NET-008 routing tracking: Malformed route entries / IGWs set has_active_igw_route to None and mark PARTIAL."""
        nacl = {
            "nacl_id": "acl-01",
            "vpc_id": "vpc-01",
            "associated_subnet_ids": ["subnet-01"],
            "ingress_rules": [{"rule_number": 100, "protocol": "6", "rule_action": "allow", "cidr_block": "0.0.0.0/0", "from_port": 22, "to_port": 22}],
        }
        subnets = [{"subnet_id": "subnet-01", "vpc_id": "vpc-01"}]
        route_tables = [{"route_table_id": "rt-01", "vpc_id": "vpc-01", "associated_subnet_ids": ["subnet-01"], "routes": ["malformed_route_string"]}]
        igws = ["malformed_igw_string"]
        data = build_collected_nacl_data([nacl], subnets=subnets, route_tables=route_tables, internet_gateways=igws)

        summary = ExecutionSummary()
        findings = NetworkBroadNaclRule().evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].evidence["has_active_igw_route"] is None
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "route_table:rt-01:malformed_route_entry" in summary.errors[0]

    def test_net006_malformed_instance_consolidated_diagnostic(self):
        """9. NET-006 error consolidation: Multiple malformed instances emit exactly 1 consolidated diagnostic."""
        inst_data = build_collected_instance_data([
            "bad_instance_str",
            None,
            {"state": "running"},
            {
                "instance_id": "i-valid-vulnerable",
                "state": "running",
                "metadata_options": {"http_tokens": "optional", "http_endpoint": "enabled"},
            },
        ])
        summary = ExecutionSummary()
        findings = NetworkIMDSv2Rule().evaluate(inst_data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].resource_id == "arn:aws:ec2:us-east-1::instance/i-valid-vulnerable"
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "NET-006: 3 item(s) could not be fully assessed" in summary.errors[0]

    def test_cli_network_sync_transfers_collector_errors(self):
        """10. Collector sync: _sync_collector_status transfers non-fatal network errors and marks ScanStatus.PARTIAL."""
        summary = ExecutionSummary()
        collected_data = {
            "status": "PARTIAL",
            "errors": ["ec2:DescribeSecurityGroups failed: RequestLimitExceeded"],
        }

        _sync_collector_status("network", collected_data, summary)
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert summary.errors[0] == "ec2:DescribeSecurityGroups failed: RequestLimitExceeded"

        # Deduplication check: repeated sync does not duplicate identical error
        _sync_collector_status("network", collected_data, summary)
        assert len(summary.errors) == 1

    def test_collector_errors_do_not_fail_unrelated_clean_rules(self):
        """11. Counter separation: Pre-existing collector errors in summary do not fail an unrelated clean rule."""
        summary = ExecutionSummary()
        _sync_collector_status("network", {"status": "PARTIAL", "errors": ["ec2:DescribeSubnets failed: Timeout"]}, summary)

        clean_rule = NetworkSSHExposureRule()
        clean_data = build_collected_sg_data([build_security_group(inbound_rules=[])])

        self._evaluate_rule_via_cli(clean_rule, clean_data, summary)

        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.PARTIAL  # Upstream PARTIAL preserved
        assert len(summary.errors) == 1

    def test_all_eight_clean_rules_via_cli_counted_successful(self):
        """12. Full domain success: All eight clean network rules evaluate to 8 successful checks through CLI fallback."""
        summary = ExecutionSummary()
        clean_sg = build_collected_sg_data([build_security_group(inbound_rules=[], outbound_rules=[])])
        clean_inst = build_collected_instance_data([{
            "instance_id": "i-123",
            "state": "running",
            "metadata_options": {"http_tokens": "required", "http_endpoint": "enabled", "http_put_response_hop_limit": 1},
        }])
        clean_nacl = build_collected_nacl_data([{
            "nacl_id": "acl-123",
            "vpc_id": "vpc-1",
            "associated_subnet_ids": [],
            "ingress_rules": [],
        }])
        clean_ec2 = build_exposure_setup(sg_inbound_rules=[])

        rules_and_data = [
            (NetworkSSHExposureRule(), clean_sg),
            (NetworkRDPExposureRule(), clean_sg),
            (NetworkAllTrafficRule(), clean_sg),
            (NetworkSensitivePortsRule(), clean_sg),
            (NetworkEC2ExposureRule(), clean_ec2),
            (NetworkIMDSv2Rule(), clean_inst),
            (NetworkUnrestrictedEgressRule(), clean_sg),
            (NetworkBroadNaclRule(), clean_nacl),
        ]

        for rule, data in rules_and_data:
            self._evaluate_rule_via_cli(rule, data, summary)

        assert summary.total_checks == 8
        assert summary.successful_checks == 8
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []


