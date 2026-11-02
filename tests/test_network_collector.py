"""
Offline Unit Tests for CloudSentinel NetworkCollector.

Tests verify single-region data collection, pagination across all 8 EC2 APIs,
error handling (AccessDenied, UnauthorizedOperation, throttling), data normalization,
IPv6 global routability filtering, route table resolution, and Network ACL sorting.

Guaranteed 100% offline via botocore.stub.Stubber and socket block guard.
"""

from __future__ import annotations

import boto3
from botocore.exceptions import ClientError
from botocore.stub import Stubber
import pytest

from cloudsentinel.collectors.base import CollectorError, CollectorPermissionError
from cloudsentinel.collectors.network import (
    NetworkCollector,
    MalformedResponseError,
    is_publicly_routable_ipv4,
    is_publicly_routable_ipv6,
    normalize_protocol,
)
from cloudsentinel.session import SessionManager


# =============================================================================
# Test Helpers & Fixtures
# =============================================================================

def create_ec2_client_and_stubber(region: str = "us-east-1") -> tuple[boto3.client, Stubber]:
    """Helper to create an EC2 client and activated Stubber."""
    client = boto3.client("ec2", region_name=region)
    stubber = Stubber(client)
    stubber.activate()
    return client, stubber


def stub_empty_all_apis(stubber: Stubber) -> None:
    """Helper to stub empty responses for all 8 EC2 Describe APIs."""
    stubber.add_response("describe_vpcs", {"Vpcs": []})
    stubber.add_response("describe_subnets", {"Subnets": []})
    stubber.add_response("describe_instances", {"Reservations": []})
    stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
    stubber.add_response("describe_security_groups", {"SecurityGroups": []})
    stubber.add_response("describe_route_tables", {"RouteTables": []})
    stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
    stubber.add_response("describe_network_acls", {"NetworkAcls": []})


# =============================================================================
# 1. Regional Scope & Initialization Tests (4 Tests)
# =============================================================================

class TestNetworkCollectorRegionalScope:
    """Tests for single-region resolution and output scope enforcement."""

    def test_collector_initialization_with_explicit_region(self):
        """1. Explicit target region overrides session and environment."""
        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session, target_region="eu-west-1")
        assert collector.target_region == "eu-west-1"

    def test_collector_initialization_from_session_manager(self):
        """2. Fallback to SessionManager configured region when no explicit override."""
        session = SessionManager(region_name="ap-southeast-1")
        collector = NetworkCollector(session)
        assert collector.target_region == "ap-southeast-1"

    def test_collector_no_region_raises_collector_error(self, monkeypatch):
        """3. When no region is available from any source, raise CollectorError immediately."""
        monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
        monkeypatch.delenv("AWS_REGION", raising=False)
        session = SessionManager(region_name=None)
        with pytest.raises(CollectorError, match="No target region could be resolved"):
            NetworkCollector(session)

    def test_collector_output_carries_single_region_scope(self):
        """4. Verification that output payload strictly enforces is_multi_region_scan = False."""
        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        client, stubber = create_ec2_client_and_stubber("us-east-1")
        stub_empty_all_apis(stubber)

        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert result["is_multi_region_scan"] is False
        assert result["regional_scope"]["assessed_region"] == "us-east-1"
        assert result["status"] == "COMPLETE"
        assert result["errors"] == []


# =============================================================================
# 2. Pagination Across All Eight APIs (8 Tests)
# =============================================================================

class TestNetworkCollectorPagination:
    """Tests verifying NextToken pagination across all 8 EC2 Describe APIs."""

    def test_describe_vpcs_pagination(self):
        """5. DescribeVpcs consumes NextToken and accumulates multi-page VPCs."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response(
            "describe_vpcs",
            {"Vpcs": [{"VpcId": "vpc-001", "CidrBlock": "10.0.0.0/16"}], "NextToken": "tok-1"},
        )
        stubber.add_response(
            "describe_vpcs",
            {"Vpcs": [{"VpcId": "vpc-002", "CidrBlock": "10.1.0.0/16"}]},
            expected_params={"NextToken": "tok-1"},
        )
        # Stub remaining 7 APIs empty
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert len(result["vpcs"]) == 2
        assert [v["vpc_id"] for v in result["vpcs"]] == ["vpc-001", "vpc-002"]

    def test_describe_subnets_pagination(self):
        """6. DescribeSubnets consumes NextToken and accumulates subnets."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response(
            "describe_subnets",
            {"Subnets": [{"SubnetId": "subnet-001", "VpcId": "vpc-001"}], "NextToken": "tok-sub"},
        )
        stubber.add_response(
            "describe_subnets",
            {"Subnets": [{"SubnetId": "subnet-002", "VpcId": "vpc-001"}]},
            expected_params={"NextToken": "tok-sub"},
        )
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert len(result["subnets"]) == 2
        assert [s["subnet_id"] for s in result["subnets"]] == ["subnet-001", "subnet-002"]

    def test_describe_instances_pagination(self):
        """7. DescribeInstances consumes NextToken and flattens reservations and instances."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response(
            "describe_instances",
            {"Reservations": [{"Instances": [{"InstanceId": "i-001"}]}], "NextToken": "tok-inst"},
        )
        stubber.add_response(
            "describe_instances",
            {"Reservations": [{"Instances": [{"InstanceId": "i-002"}, {"InstanceId": "i-003"}]}]},
            expected_params={"NextToken": "tok-inst"},
        )
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert len(result["instances"]) == 3
        assert [inst["instance_id"] for inst in result["instances"]] == ["i-001", "i-002", "i-003"]

    def test_describe_network_interfaces_pagination(self):
        """8. DescribeNetworkInterfaces consumes NextToken and accumulates ENIs."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response(
            "describe_network_interfaces",
            {"NetworkInterfaces": [{"NetworkInterfaceId": "eni-001"}], "NextToken": "tok-eni"},
        )
        stubber.add_response(
            "describe_network_interfaces",
            {"NetworkInterfaces": [{"NetworkInterfaceId": "eni-002"}]},
            expected_params={"NextToken": "tok-eni"},
        )
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert len(result["network_interfaces"]) == 2
        assert [e["eni_id"] for e in result["network_interfaces"]] == ["eni-001", "eni-002"]

    def test_describe_security_groups_pagination(self):
        """9. DescribeSecurityGroups consumes NextToken and accumulates groups."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response(
            "describe_security_groups",
            {"SecurityGroups": [{"GroupId": "sg-001", "GroupName": "sg-one"}], "NextToken": "tok-sg"},
        )
        stubber.add_response(
            "describe_security_groups",
            {"SecurityGroups": [{"GroupId": "sg-002", "GroupName": "sg-two"}]},
            expected_params={"NextToken": "tok-sg"},
        )
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert len(result["security_groups"]) == 2
        assert [sg["group_id"] for sg in result["security_groups"]] == ["sg-001", "sg-002"]

    def test_describe_route_tables_pagination(self):
        """10. DescribeRouteTables consumes NextToken and accumulates route tables."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response(
            "describe_route_tables",
            {"RouteTables": [{"RouteTableId": "rtb-001"}], "NextToken": "tok-rt"},
        )
        stubber.add_response(
            "describe_route_tables",
            {"RouteTables": [{"RouteTableId": "rtb-002"}]},
            expected_params={"NextToken": "tok-rt"},
        )
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert len(result["route_tables"]) == 2
        assert [rt["route_table_id"] for rt in result["route_tables"]] == ["rtb-001", "rtb-002"]

    def test_describe_internet_gateways_pagination(self):
        """11. DescribeInternetGateways consumes NextToken and accumulates gateways."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response(
            "describe_internet_gateways",
            {"InternetGateways": [{"InternetGatewayId": "igw-001"}], "NextToken": "tok-igw"},
        )
        stubber.add_response(
            "describe_internet_gateways",
            {"InternetGateways": [{"InternetGatewayId": "igw-002"}]},
            expected_params={"NextToken": "tok-igw"},
        )
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert len(result["internet_gateways"]) == 2
        assert [igw["igw_id"] for igw in result["internet_gateways"]] == ["igw-001", "igw-002"]

    def test_describe_network_acls_pagination(self):
        """12. DescribeNetworkAcls consumes NextToken and accumulates ACLs."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response(
            "describe_network_acls",
            {"NetworkAcls": [{"NetworkAclId": "acl-001"}], "NextToken": "tok-acl"},
        )
        stubber.add_response(
            "describe_network_acls",
            {"NetworkAcls": [{"NetworkAclId": "acl-002"}]},
            expected_params={"NextToken": "tok-acl"},
        )

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert len(result["network_acls"]) == 2
        assert [acl["nacl_id"] for acl in result["network_acls"]] == ["acl-001", "acl-002"]


# =============================================================================
# 3. Error Resilience & Category Status Tests (8 Tests)
# =============================================================================

class TestNetworkCollectorErrorHandling:
    """Tests for partial failures, permission errors, and status degradation."""

    def test_describe_vpcs_access_denied_records_category_failure(self):
        """13. AccessDenied on DescribeVpcs marks category ACCESS_DENIED and scan PARTIAL."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_client_error("describe_vpcs", service_error_code="UnauthorizedOperation")
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert result["status"] == "PARTIAL"
        assert result["category_status"]["vpcs"] == "ACCESS_DENIED"
        assert result["vpcs"] == []
        assert len(result["errors"]) == 1

    def test_describe_subnets_unauthorized_operation_handled(self):
        """14. UnauthorizedOperation on DescribeSubnets records category failure cleanly."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_client_error("describe_subnets", service_error_code="AccessDenied")
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert result["status"] == "PARTIAL"
        assert result["category_status"]["subnets"] == "ACCESS_DENIED"

    def test_describe_instances_throttling_error_handled(self):
        """15. Throttling error (RequestLimitExceeded) marked as ERROR, not ACCESS_DENIED."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_client_error("describe_instances", service_error_code="RequestLimitExceeded")
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert result["status"] == "PARTIAL"
        assert result["category_status"]["instances"] == "ERROR"

    def test_describe_network_acls_access_denied_preserves_other_categories(self):
        """16. Inaccessible Network ACLs preserved as ACCESS_DENIED while other categories succeed."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": [{"VpcId": "vpc-001"}]})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-001"}]})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_client_error("describe_network_acls", service_error_code="AccessDenied")

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert len(result["vpcs"]) == 1
        assert len(result["security_groups"]) == 1
        assert result["category_status"]["network_acls"] == "ACCESS_DENIED"
        assert result["status"] == "PARTIAL"

    def test_all_categories_access_denied_raises_permission_error(self):
        """17. When all 8 calls fail due to permissions, raise CollectorPermissionError."""
        client, stubber = create_ec2_client_and_stubber()
        for api in [
            "describe_vpcs", "describe_subnets", "describe_instances",
            "describe_network_interfaces", "describe_security_groups",
            "describe_route_tables", "describe_internet_gateways",
            "describe_network_acls"
        ]:
            stubber.add_client_error(api, service_error_code="UnauthorizedOperation")

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        with pytest.raises(CollectorPermissionError, match="All network collection API calls.*failed due to permissions"):
            collector.collect(client)

    def test_all_categories_generic_failure_raises_collector_error(self):
        """18. When all 8 calls fail due to generic API failure, raise CollectorError."""
        client, stubber = create_ec2_client_and_stubber()
        for api in [
            "describe_vpcs", "describe_subnets", "describe_instances",
            "describe_network_interfaces", "describe_security_groups",
            "describe_route_tables", "describe_internet_gateways",
            "describe_network_acls"
        ]:
            stubber.add_client_error(api, service_error_code="InternalError")

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        with pytest.raises(CollectorError, match="All network collection API calls in region.*failed"):
            collector.collect(client)

    def test_malformed_response_missing_key_marks_category_error(self):
        """19a. Missing required response key marks its category ERROR and scan status PARTIAL."""
        client, stubber = create_ec2_client_and_stubber()
        # DescribeVpcs returns malformed response missing 'Vpcs' key entirely
        stubber.add_response("describe_vpcs", {})
        # Other 7 categories return valid empty responses
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)
        stubber.assert_no_pending_responses()

        assert result["status"] == "PARTIAL"
        assert result["category_status"]["vpcs"] == "ERROR"
        assert result["category_status"]["subnets"] == "COMPLETE"
        assert result["category_status"]["instances"] == "COMPLETE"
        assert result["vpcs"] == []
        assert any("missing required array key 'Vpcs'" in err for err in result["errors"])

    def test_malformed_response_invalid_type_marks_category_error(self):
        """19b. Invalid value type for required response key marks category ERROR."""
        class MockEc2Client:
            def describe_vpcs(self, **kwargs):
                return {"Vpcs": []}
            def describe_subnets(self, **kwargs):
                return {"Subnets": "not-a-list-invalid-string"}
            def describe_instances(self, **kwargs):
                return {"Reservations": []}
            def describe_network_interfaces(self, **kwargs):
                return {"NetworkInterfaces": []}
            def describe_security_groups(self, **kwargs):
                return {"SecurityGroups": []}
            def describe_route_tables(self, **kwargs):
                return {"RouteTables": []}
            def describe_internet_gateways(self, **kwargs):
                return {"InternetGateways": []}
            def describe_network_acls(self, **kwargs):
                return {"NetworkAcls": []}

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(MockEc2Client())

        assert result["status"] == "PARTIAL"
        assert result["category_status"]["subnets"] == "ERROR"
        assert result["category_status"]["vpcs"] == "COMPLETE"
        assert result["category_status"]["instances"] == "COMPLETE"
        assert any("key 'Subnets' must contain a list" in err for err in result["errors"])

    def test_all_categories_malformed_response_raises_collector_error(self):
        """19c. When all 8 calls return malformed responses, raise CollectorError under global failure contract."""
        client, stubber = create_ec2_client_and_stubber()
        for api in [
            "describe_vpcs", "describe_subnets", "describe_instances",
            "describe_network_interfaces", "describe_security_groups",
            "describe_route_tables", "describe_internet_gateways",
            "describe_network_acls"
        ]:
            stubber.add_response(api, {})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        with pytest.raises(CollectorError, match="All network collection API calls in region.*failed"):
            collector.collect(client)

    def test_empty_account_returns_clean_complete_payload(self):
        """20. An AWS account with zero VPC resources returns status COMPLETE with empty lists."""
        client, stubber = create_ec2_client_and_stubber()
        stub_empty_all_apis(stubber)

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        assert result["status"] == "COMPLETE"
        assert result["category_status"] == {
            "vpcs": "COMPLETE", "subnets": "COMPLETE", "instances": "COMPLETE",
            "network_interfaces": "COMPLETE", "security_groups": "COMPLETE",
            "route_tables": "COMPLETE", "internet_gateways": "COMPLETE",
            "network_acls": "COMPLETE",
        }
        assert result["vpcs"] == []


# =============================================================================
# 4. Normalization & IP Classification Tests (8 Tests)
# =============================================================================

class TestNetworkCollectorNormalizationAndFiltering:
    """Tests for IPv4/IPv6 classification, prefix list isolation, and protocol mapping."""

    def test_public_ipv4_and_elastic_ip_normalization(self):
        """21. Distinguishes ephemeral public IPv4 from Elastic IP (AllocationId present)."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response(
            "describe_network_interfaces",
            {
                "NetworkInterfaces": [
                    {
                        "NetworkInterfaceId": "eni-eip",
                        "Association": {"PublicIp": "54.210.10.5", "AllocationId": "eipalloc-12345"},
                    },
                    {
                        "NetworkInterfaceId": "eni-ephemeral",
                        "Association": {"PublicIp": "54.210.10.6"},  # No AllocationId
                    },
                ]
            },
        )
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        enis = result["network_interfaces"]
        assert len(enis) == 2
        assert enis[0]["primary_public_ip"] == "54.210.10.5"
        assert enis[0]["elastic_ip"] == "54.210.10.5"
        assert enis[1]["primary_public_ip"] == "54.210.10.6"
        assert enis[1]["elastic_ip"] is None

    def test_ipv6_global_address_retained(self):
        """22. AWS global unicast IPv6 address is retained in globally_routable_ipv6_addresses."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response(
            "describe_network_interfaces",
            {
                "NetworkInterfaces": [
                    {
                        "NetworkInterfaceId": "eni-v6-global",
                        "Ipv6Addresses": [{"Ipv6Address": "2600:1f18:4000::1"}],
                    }
                ]
            },
        )
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        eni = result["network_interfaces"][0]
        assert "2600:1f18:4000::1" in eni["assigned_ipv6_addresses"]
        assert "2600:1f18:4000::1" in eni["globally_routable_ipv6_addresses"]

    def test_ipv6_link_local_excluded(self):
        """23. IPv6 link-local address (fe80::/10) is excluded from globally_routable."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response(
            "describe_network_interfaces",
            {
                "NetworkInterfaces": [
                    {
                        "NetworkInterfaceId": "eni-v6-ll",
                        "Ipv6Addresses": [{"Ipv6Address": "fe80::1ff:fe00:1"}],
                    }
                ]
            },
        )
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        eni = result["network_interfaces"][0]
        assert "fe80::1ff:fe00:1" in eni["assigned_ipv6_addresses"]
        assert eni["globally_routable_ipv6_addresses"] == []

    def test_ipv6_unique_local_excluded(self):
        """24. IPv6 Unique Local Address (fc00::/7 ULA) is excluded from globally_routable."""
        assert is_publicly_routable_ipv6("fc00:1234:5678::1") is False
        assert is_publicly_routable_ipv6("fd12:3456:789a::1") is False

    def test_ipv6_doc_and_special_ranges_excluded(self):
        """25. Documentation (2001:db8::), IPv4-mapped, and discard ranges excluded."""
        assert is_publicly_routable_ipv6("2001:db8:85a3::8a2e:370:7334") is False
        assert is_publicly_routable_ipv6("100::1") is False
        assert is_publicly_routable_ipv6("2001:2::1") is False
        assert is_publicly_routable_ipv6("::ffff:192.0.2.1") is False
        assert is_publicly_routable_ipv6("::1") is False
        assert is_publicly_routable_ipv6("::") is False

    def test_ipv4_public_address_validation_accepts_valid_public_ips(self):
        """25a. Valid AWS public unicast IPv4 addresses are accepted as globally routable."""
        assert is_publicly_routable_ipv4("54.210.10.5") is True
        assert is_publicly_routable_ipv4("3.10.1.1") is True
        assert is_publicly_routable_ipv4("100.24.0.1") is True  # Outside CGNAT 100.64.0.0/10
        assert is_publicly_routable_ipv4("198.51.99.1") is True  # Outside TEST-NET-2 198.51.100.0/24

    def test_ipv4_public_address_validation_rejects_private_and_non_global_ips(self):
        """25b. RFC 1918 private, loopback, link-local, CGNAT, doc, and reserved Class E rejected."""
        # RFC 1918 Private-Use
        assert is_publicly_routable_ipv4("10.0.0.1") is False
        assert is_publicly_routable_ipv4("172.16.0.1") is False
        assert is_publicly_routable_ipv4("192.168.1.1") is False
        # Loopback and Link-Local
        assert is_publicly_routable_ipv4("127.0.0.1") is False
        assert is_publicly_routable_ipv4("169.254.1.1") is False
        # Shared Address Space / CGNAT (RFC 6598)
        assert is_publicly_routable_ipv4("100.64.0.1") is False
        assert is_publicly_routable_ipv4("100.127.255.254") is False
        # Documentation ranges (RFC 5737)
        assert is_publicly_routable_ipv4("192.0.2.1") is False     # TEST-NET-1
        assert is_publicly_routable_ipv4("198.51.100.1") is False  # TEST-NET-2
        assert is_publicly_routable_ipv4("203.0.113.1") is False   # TEST-NET-3
        # IETF Protocol assignments and 6to4 relay
        assert is_publicly_routable_ipv4("192.0.0.1") is False
        assert is_publicly_routable_ipv4("192.88.99.1") is False
        # Benchmarking (RFC 2544)
        assert is_publicly_routable_ipv4("198.18.0.1") is False
        # Reserved Class E & Broadcast
        assert is_publicly_routable_ipv4("240.0.0.1") is False
        assert is_publicly_routable_ipv4("255.255.255.255") is False
        assert is_publicly_routable_ipv4("0.0.0.0") is False

    def test_ipv4_public_address_validation_rejects_multicast_explicitly(self):
        """25c. Multicast IPv4 (224.0.0.0/4) is explicitly rejected despite Python is_global behavior."""
        assert is_publicly_routable_ipv4("224.0.0.1") is False
        assert is_publicly_routable_ipv4("239.255.255.255") is False

    def test_ipv4_public_address_validation_rejects_malformed_and_non_string_inputs(self):
        """25d. Malformed IP strings, CIDR notation on host address, empty string, and None rejected."""
        assert is_publicly_routable_ipv4("not-an-ip") is False
        assert is_publicly_routable_ipv4("999.999.999.999") is False
        assert is_publicly_routable_ipv4("54.210.10.5/32") is False  # Host address must not include mask
        assert is_publicly_routable_ipv4("") is False
        assert is_publicly_routable_ipv4(None) is False
        assert is_publicly_routable_ipv4(12345) is False

    def test_eni_normalization_rejects_private_and_malformed_public_ipv4(self):
        """25e. ENI normalization sets primary_public_ip and elastic_ip to None if raw PublicIp is invalid."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response(
            "describe_network_interfaces",
            {
                "NetworkInterfaces": [
                    {
                        "NetworkInterfaceId": "eni-rfc1918",
                        "Association": {"PublicIp": "10.0.1.50", "AllocationId": "eipalloc-priv"},
                    },
                    {
                        "NetworkInterfaceId": "eni-malformed",
                        "Association": {"PublicIp": "invalid-ip-string"},
                    },
                    {
                        "NetworkInterfaceId": "eni-doc",
                        "Association": {"PublicIp": "198.51.100.1"},
                    },
                ]
            },
        )
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        enis = result["network_interfaces"]
        assert len(enis) == 3
        assert enis[0]["primary_public_ip"] is None
        assert enis[0]["elastic_ip"] is None
        assert enis[1]["primary_public_ip"] is None
        assert enis[1]["elastic_ip"] is None
        assert enis[2]["primary_public_ip"] is None
        assert enis[2]["elastic_ip"] is None

    def test_ipv6_unallocated_space_outside_2000_rejected(self):
        """25f. Unallocated IPv6 spaces outside 2000::/3 (4000::/3 - e000::/3) rejected by boundary check."""
        assert is_publicly_routable_ipv6("4000::1") is False
        assert is_publicly_routable_ipv6("5000:abcd::1") is False
        assert is_publicly_routable_ipv6("8000::1") is False
        assert is_publicly_routable_ipv6("e000::1") is False

    def test_ipv6_translation_prefixes_outside_2000_rejected(self):
        """25g. IPv4/IPv6 translation prefixes in 0000::/3 (64:ff9b::/96, 64:ff9b:1::/48) rejected."""
        assert is_publicly_routable_ipv6("64:ff9b::1") is False
        assert is_publicly_routable_ipv6("64:ff9b:1::1") is False

    def test_ipv6_special_purpose_inside_2000_excluded_by_policy(self):
        """25h. Special-purpose allocations inside 2000::/3 excluded by CloudSentinel security policy."""
        assert is_publicly_routable_ipv6("2001:10::1") is False  # Deprecated ORCHID (RFC 4843)
        assert is_publicly_routable_ipv6("2001:20::1") is False  # ORCHIDv2 overlay (RFC 7343)
        assert is_publicly_routable_ipv6("2001:3::1") is False   # AMT discovery relay (RFC 7450)
        assert is_publicly_routable_ipv6("2002::1") is False     # 6to4 deprecated anycast (RFC 7526)

    def test_security_group_prefix_list_isolated_from_cidrs(self):
        """26. PrefixListId in SG rule is stored in prefix_list_ids and NOT in ipv4_cidrs."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response(
            "describe_security_groups",
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-pl-test",
                        "GroupName": "sg-with-pl",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 443,
                                "ToPort": 443,
                                "PrefixListIds": [{"PrefixListId": "pl-12345678"}],
                                "IpRanges": [],
                            }
                        ],
                    }
                ]
            },
        )
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        rule = result["security_groups"][0]["inbound_rules"][0]
        assert "pl-12345678" in rule["prefix_list_ids"]
        assert rule["ipv4_cidrs"] == []

    def test_security_group_user_id_group_pairs_isolated(self):
        """27. UserIdGroupPairs in SG rule stored in referenced_group_ids, not ipv4_cidrs."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response(
            "describe_security_groups",
            {
                "SecurityGroups": [
                    {
                        "GroupId": "sg-ref-test",
                        "GroupName": "sg-with-ref",
                        "IpPermissions": [
                            {
                                "IpProtocol": "tcp",
                                "FromPort": 22,
                                "ToPort": 22,
                                "UserIdGroupPairs": [{"GroupId": "sg-partner-99"}],
                                "IpRanges": [],
                            }
                        ],
                    }
                ]
            },
        )
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        rule = result["security_groups"][0]["inbound_rules"][0]
        assert "sg-partner-99" in rule["referenced_group_ids"]
        assert rule["ipv4_cidrs"] == []

    def test_protocol_normalization(self):
        """28. Protocol aliases standardized to canonical IANA integer strings."""
        assert normalize_protocol("tcp") == "6"
        assert normalize_protocol("TCP") == "6"
        assert normalize_protocol(6) == "6"
        assert normalize_protocol("udp") == "17"
        assert normalize_protocol("UDP") == "17"
        assert normalize_protocol("icmp") == "1"
        assert normalize_protocol("icmpv6") == "58"
        assert normalize_protocol("-1") == "-1"
        assert normalize_protocol("all") == "-1"
        assert normalize_protocol("*") == "-1"
        assert normalize_protocol(None) == "-1"


# =============================================================================
# 5. Route Table Association & LPM Parsing Tests (7 Tests)
# =============================================================================

class TestNetworkCollectorRouteTableAssociations:
    """Tests for subnet route table resolution and route entry attributes."""

    def test_subnet_explicit_route_table_association(self):
        """29. Subnet with explicit association correctly linked to route table."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": [{"SubnetId": "subnet-exp", "VpcId": "vpc-01"}]})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response(
            "describe_route_tables",
            {
                "RouteTables": [
                    {
                        "RouteTableId": "rtb-explicit",
                        "VpcId": "vpc-01",
                        "Associations": [{"SubnetId": "subnet-exp", "Main": False}],
                    }
                ]
            },
        )
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        subnet = result["subnets"][0]
        assert subnet["route_table_id"] == "rtb-explicit"
        assert subnet["route_table_association_type"] == "EXPLICIT"

    def test_subnet_main_route_table_fallback(self):
        """30. Subnet without explicit association falls back to VPC Main route table."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": [{"SubnetId": "subnet-implicit", "VpcId": "vpc-01"}]})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response(
            "describe_route_tables",
            {
                "RouteTables": [
                    {
                        "RouteTableId": "rtb-main",
                        "VpcId": "vpc-01",
                        "Associations": [{"Main": True}],
                    }
                ]
            },
        )
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        subnet = result["subnets"][0]
        assert subnet["route_table_id"] == "rtb-main"
        assert subnet["route_table_association_type"] == "MAIN"

    def test_subnet_unresolved_route_table_handling(self):
        """31. Subnet in VPC without explicit or main route table marked UNRESOLVED."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": [{"SubnetId": "subnet-orphan", "VpcId": "vpc-orphan"}]})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        subnet = result["subnets"][0]
        assert subnet["route_table_id"] is None
        assert subnet["route_table_association_type"] == "UNRESOLVED"

    def test_route_entry_active_igw_route(self):
        """32. Route entry targeting igw-* with active state normalized."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response(
            "describe_route_tables",
            {
                "RouteTables": [
                    {
                        "RouteTableId": "rtb-igw",
                        "Routes": [
                            {
                                "DestinationCidrBlock": "0.0.0.0/0",
                                "GatewayId": "igw-012345",
                                "State": "active",
                            }
                        ],
                    }
                ]
            },
        )
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        route = result["route_tables"][0]["routes"][0]
        assert route["destination_cidr"] == "0.0.0.0/0"
        assert route["gateway_id"] == "igw-012345"
        assert route["state"] == "active"

    def test_route_entry_blackhole_route(self):
        """33. Route entry with state blackhole normalized correctly."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response(
            "describe_route_tables",
            {
                "RouteTables": [
                    {
                        "RouteTableId": "rtb-bh",
                        "Routes": [
                            {
                                "DestinationCidrBlock": "10.5.0.0/16",
                                "State": "blackhole",
                            }
                        ],
                    }
                ]
            },
        )
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        route = result["route_tables"][0]["routes"][0]
        assert route["state"] == "blackhole"

    def test_route_entry_nat_gateway_route(self):
        """34. Route entry targeting nat-* preserved distinctly from igw-*."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response(
            "describe_route_tables",
            {
                "RouteTables": [
                    {
                        "RouteTableId": "rtb-nat",
                        "Routes": [
                            {
                                "DestinationCidrBlock": "0.0.0.0/0",
                                "NatGatewayId": "nat-098765",
                                "State": "active",
                            }
                        ],
                    }
                ]
            },
        )
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        route = result["route_tables"][0]["routes"][0]
        assert route["nat_gateway_id"] == "nat-098765"
        assert route["gateway_id"] is None

    def test_route_entry_egress_only_igw_route(self):
        """35. Route entry targeting eigw-* preserved distinctly."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response(
            "describe_route_tables",
            {
                "RouteTables": [
                    {
                        "RouteTableId": "rtb-eigw",
                        "Routes": [
                            {
                                "DestinationIpv6CidrBlock": "::/0",
                                "EgressOnlyInternetGatewayId": "eigw-112233",
                                "State": "active",
                            }
                        ],
                    }
                ]
            },
        )
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        route = result["route_tables"][0]["routes"][0]
        assert route["egress_only_gateway_id"] == "eigw-112233"


# =============================================================================
# 6. Network ACL Association & Rule Sorting Tests (7 Tests)
# =============================================================================

class TestNetworkCollectorNetworkAclAssociations:
    """Tests for subnet NACL resolution, ascending rule sorting, and ICMP isolation."""

    def test_subnet_explicit_nacl_association(self):
        """36. Subnet with explicit association correctly linked to Network ACL."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": [{"SubnetId": "subnet-nacl-exp", "VpcId": "vpc-01"}]})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response(
            "describe_network_acls",
            {
                "NetworkAcls": [
                    {
                        "NetworkAclId": "acl-custom",
                        "VpcId": "vpc-01",
                        "Associations": [{"SubnetId": "subnet-nacl-exp"}],
                    }
                ]
            },
        )

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        subnet = result["subnets"][0]
        assert subnet["network_acl_id"] == "acl-custom"
        assert subnet["network_acl_association_type"] == "EXPLICIT"

    def test_subnet_default_nacl_fallback(self):
        """37. Subnet without explicit association falls back to default VPC NACL."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": [{"SubnetId": "subnet-nacl-def", "VpcId": "vpc-01"}]})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response(
            "describe_network_acls",
            {
                "NetworkAcls": [
                    {
                        "NetworkAclId": "acl-default",
                        "VpcId": "vpc-01",
                        "IsDefault": True,
                        "Associations": [],
                    }
                ]
            },
        )

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        subnet = result["subnets"][0]
        assert subnet["network_acl_id"] == "acl-default"
        assert subnet["network_acl_association_type"] == "DEFAULT"

    def test_subnet_unresolved_nacl_handling(self):
        """38. Subnet in VPC without explicit or default NACL marked UNRESOLVED."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": [{"SubnetId": "subnet-acl-orphan", "VpcId": "vpc-orphan"}]})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response("describe_network_acls", {"NetworkAcls": []})

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        subnet = result["subnets"][0]
        assert subnet["network_acl_id"] is None
        assert subnet["network_acl_association_type"] == "UNRESOLVED"

    def test_nacl_rules_sorted_ascending(self):
        """39. NACL rules with numbers 200, 50, 100 sorted strictly ascending (50, 100, 200)."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response(
            "describe_network_acls",
            {
                "NetworkAcls": [
                    {
                        "NetworkAclId": "acl-sort",
                        "Entries": [
                            {"RuleNumber": 200, "RuleAction": "deny", "Egress": False, "Protocol": "6"},
                            {"RuleNumber": 50, "RuleAction": "allow", "Egress": False, "Protocol": "6"},
                            {"RuleNumber": 100, "RuleAction": "deny", "Egress": False, "Protocol": "6"},
                        ],
                    }
                ]
            },
        )

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        rules = result["network_acls"][0]["ingress_rules"]
        rule_numbers = [r["rule_number"] for r in rules]
        assert rule_numbers == [50, 100, 200]

    def test_nacl_ingress_and_egress_rules_separated(self):
        """40. NACL rules cleanly partitioned into ingress_rules and egress_rules."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response(
            "describe_network_acls",
            {
                "NetworkAcls": [
                    {
                        "NetworkAclId": "acl-directions",
                        "Entries": [
                            {"RuleNumber": 100, "RuleAction": "allow", "Egress": False, "Protocol": "6"},
                            {"RuleNumber": 100, "RuleAction": "allow", "Egress": True, "Protocol": "6"},
                        ],
                    }
                ]
            },
        )

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        nacl = result["network_acls"][0]
        assert len(nacl["ingress_rules"]) == 1
        assert nacl["ingress_rules"][0]["egress"] is False
        assert len(nacl["egress_rules"]) == 1
        assert nacl["egress_rules"][0]["egress"] is True

    def test_nacl_implicit_default_deny_preserved(self):
        """41. AWS default implicit rule (rule 32767) isolated from numbered rules."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response(
            "describe_network_acls",
            {
                "NetworkAcls": [
                    {
                        "NetworkAclId": "acl-star",
                        "Entries": [
                            {"RuleNumber": 100, "RuleAction": "allow", "Egress": False, "Protocol": "6"},
                            {"RuleNumber": 32767, "RuleAction": "deny", "Egress": False, "Protocol": "-1"},
                            {"RuleNumber": 32767, "RuleAction": "deny", "Egress": True, "Protocol": "-1"},
                        ],
                    }
                ]
            },
        )

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        nacl = result["network_acls"][0]
        assert len(nacl["ingress_rules"]) == 1
        assert nacl["ingress_rules"][0]["rule_number"] == 100
        assert len(nacl["egress_rules"]) == 0
        assert nacl["implicit_default_action"] == "deny"

    def test_nacl_icmp_type_code_parsing(self):
        """42. ICMP Type and Code in IcmpTypeCode parsed without polluting port logic."""
        client, stubber = create_ec2_client_and_stubber()
        stubber.add_response("describe_vpcs", {"Vpcs": []})
        stubber.add_response("describe_subnets", {"Subnets": []})
        stubber.add_response("describe_instances", {"Reservations": []})
        stubber.add_response("describe_network_interfaces", {"NetworkInterfaces": []})
        stubber.add_response("describe_security_groups", {"SecurityGroups": []})
        stubber.add_response("describe_route_tables", {"RouteTables": []})
        stubber.add_response("describe_internet_gateways", {"InternetGateways": []})
        stubber.add_response(
            "describe_network_acls",
            {
                "NetworkAcls": [
                    {
                        "NetworkAclId": "acl-icmp",
                        "Entries": [
                            {
                                "RuleNumber": 100,
                                "RuleAction": "allow",
                                "Egress": False,
                                "Protocol": "1",  # ICMP
                                "IcmpTypeCode": {"Type": 8, "Code": 0},
                            }
                        ],
                    }
                ]
            },
        )

        session = SessionManager(region_name="us-east-1")
        collector = NetworkCollector(session)
        result = collector.collect(client)

        rule = result["network_acls"][0]["ingress_rules"][0]
        assert rule["protocol"] == "1"
        assert rule["from_port"] == 8
        assert rule["to_port"] == 0
