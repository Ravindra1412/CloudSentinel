"""
Unit tests for CloudSentinel CloudTrailCollector using botocore.stub.Stubber.

Covers 35 offline test scenarios:
Part 1: Core Scenarios (14 Tests)
Part 2: Regional Discovery & Multi-Region Gating (7 Tests)
Part 3: Advanced Selectors, KMS & Session (7 Tests)
Part 4: STS Caller Identity & Root ARN Validation (7 Tests)

All tests execute completely offline under the autouse socket network guard.
"""

from datetime import datetime, timezone
from typing import Any
import boto3
from botocore.stub import Stubber
import pytest

from cloudsentinel.collectors.base import CollectorError, CollectorPermissionError
from cloudsentinel.collectors.cloudtrail import CloudTrailCollector
from cloudsentinel.session import SessionManager


def make_sts_stub(account_id: str = "123456789012", arn: str = "arn:aws:iam::123456789012:user/alice"):
    client = boto3.client("sts", region_name="us-east-1")
    stubber = Stubber(client)
    stubber.add_response(
        "get_caller_identity",
        {
            "UserId": "AIDAEXAMPLE",
            "Account": account_id,
            "Arn": arn,
        },
    )
    stubber.activate()
    return client, stubber


def make_ec2_stub(regions: list[str] | None = None, fail_code: str | None = None):
    client = boto3.client("ec2", region_name="us-east-1")
    stubber = Stubber(client)
    if fail_code:
        stubber.add_client_error("describe_regions", service_error_code=fail_code, expected_params={"AllRegions": False})
    else:
        reg_list = regions if regions is not None else ["us-east-1"]
        stubber.add_response(
            "describe_regions",
            {
                "Regions": [
                    {"RegionName": r, "Endpoint": f"ec2.{r}.amazonaws.com", "OptInStatus": "opt-in-not-required"}
                    for r in reg_list
                ]
            },
            expected_params={"AllRegions": False},
        )
    stubber.activate()
    return client, stubber


def make_ct_stub(region: str = "us-east-1"):
    client = boto3.client("cloudtrail", region_name=region)
    stubber = Stubber(client)
    stubber.activate()
    return client, stubber


def make_kms_stub(region: str = "us-east-1"):
    client = boto3.client("kms", region_name=region)
    stubber = Stubber(client)
    stubber.activate()
    return client, stubber


class TestCloudTrailCollectorCore:
    """Part 1: Core Scenarios (14 Tests)"""

    def test_no_trails_found(self):
        """1. DescribeTrails returns empty trailList across all regions."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stubber = make_ct_stub("us-east-1")

        ct_stubber.add_response(
            "describe_trails",
            {"trailList": []},
            expected_params={"includeShadowTrails": True},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        assert data["account_id"] == "123456789012"
        assert data["account_arn"] == "arn:aws:iam::123456789012:root"
        assert data["regional_discovery"]["status"] == "COMPLETE"
        assert data["trails"] == []
        assert data["collection_errors"] == []

    def test_one_compliant_multi_region_trail(self):
        """2. Single compliant multi-Region trail with active logging in all regions and full management events."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1", "eu-west-1"])

        ct_client_us, ct_stub_us = make_ct_stub("us-east-1")
        ct_client_eu, ct_stub_eu = make_ct_stub("eu-west-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/security-trail"
        raw_trail = {
            "Name": "security-trail",
            "TrailARN": trail_arn,
            "HomeRegion": "us-east-1",
            "IsMultiRegionTrail": True,
            "IncludeGlobalServiceEvents": True,
            "LogFileValidationEnabled": True,
            "IsOrganizationTrail": False,
            "S3BucketName": "audit-bucket",
        }

        # Regional describe_trails
        ct_stub_us.add_response(
            "describe_trails",
            {"trailList": [raw_trail]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub_eu.add_response(
            "describe_trails",
            {"trailList": [raw_trail]},
            expected_params={"includeShadowTrails": True},
        )

        # GetTrailStatus in both regions
        ct_stub_us.add_response(
            "get_trail_status",
            {"IsLogging": True, "LatestDeliveryTime": datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)},
            expected_params={"Name": trail_arn},
        )
        ct_stub_eu.add_response(
            "get_trail_status",
            {"IsLogging": True, "LatestDeliveryTime": datetime(2026, 11, 1, 12, 0, tzinfo=timezone.utc)},
            expected_params={"Name": trail_arn},
        )

        # GetEventSelectors in HomeRegion
        ct_stub_us.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [
                    {"ReadWriteType": "All", "IncludeManagementEvents": True, "ExcludeManagementEventSources": []}
                ],
                "AdvancedEventSelectors": [],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client_us, "eu-west-1": ct_client_eu},
        )

        assert len(data["trails"]) == 1
        trail = data["trails"][0]
        assert trail["is_multi_region"] is True
        assert trail["status"]["is_logging"] is True
        assert trail["regional_status"]["us-east-1"]["is_logging"] is True
        assert trail["regional_status"]["eu-west-1"]["is_logging"] is True
        assert trail["event_selectors"]["read_write_type"] == "All"
        assert trail["event_selectors"]["includes_management_events"] is True

    def test_single_region_trail(self):
        """3. Single-Region trail queries GetTrailStatus only in HomeRegion."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1", "eu-west-1"])

        ct_client_us, ct_stub_us = make_ct_stub("us-east-1")
        ct_client_eu, ct_stub_eu = make_ct_stub("eu-west-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/local-trail"
        raw_trail = {
            "Name": "local-trail",
            "TrailARN": trail_arn,
            "HomeRegion": "us-east-1",
            "IsMultiRegionTrail": False,
            "IncludeGlobalServiceEvents": False,
            "LogFileValidationEnabled": True,
        }

        ct_stub_us.add_response(
            "describe_trails",
            {"trailList": [raw_trail]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub_eu.add_response(
            "describe_trails",
            {"trailList": []},
            expected_params={"includeShadowTrails": True},
        )

        # Single-region trail: only us-east-1 GetTrailStatus is called
        ct_stub_us.add_response(
            "get_trail_status",
            {"IsLogging": True},
            expected_params={"Name": trail_arn},
        )
        ct_stub_us.add_response(
            "get_event_selectors",
            {"TrailARN": trail_arn, "EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]},
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client_us, "eu-west-1": ct_client_eu},
        )

        assert len(data["trails"]) == 1
        trail = data["trails"][0]
        assert trail["is_multi_region"] is False
        assert "us-east-1" in trail["regional_status"]
        assert "eu-west-1" not in trail["regional_status"]

    def test_global_service_events_disabled(self):
        """4. IncludeGlobalServiceEvents=False captured factually in trail configuration."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/no-global"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "no-global", "TrailARN": trail_arn, "HomeRegion": "us-east-1", "IncludeGlobalServiceEvents": False}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        assert data["trails"][0]["include_global_service_events"] is False

    def test_log_file_validation_disabled(self):
        """5. LogFileValidationEnabled=False captured factually."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/no-validation"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "no-validation", "TrailARN": trail_arn, "HomeRegion": "us-east-1", "LogFileValidationEnabled": False}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        assert data["trails"][0]["log_file_validation_enabled"] is False

    def test_logging_stopped(self):
        """6. GetTrailStatus returns IsLogging=False with stop timestamp."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/stopped-trail"
        stop_time = datetime(2026, 11, 1, 9, 30, tzinfo=timezone.utc)
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "stopped-trail", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response(
            "get_trail_status",
            {"IsLogging": False, "StopLoggingTime": stop_time},
            expected_params={"Name": trail_arn},
        )
        ct_stub.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        status = data["trails"][0]["status"]
        assert status["is_logging"] is False
        assert status["stop_logging_time"] is not None

    def test_multi_region_shadow_trail_deduplication(self):
        """7. Shadow replicas of a multi-Region trail across multiple regions collapse into 1 canonical trail."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1", "us-west-2"])

        ct_client_east, ct_stub_east = make_ct_stub("us-east-1")
        ct_client_west, ct_stub_west = make_ct_stub("us-west-2")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/canonical-trail"
        raw_trail = {"Name": "canonical-trail", "TrailARN": trail_arn, "HomeRegion": "us-east-1", "IsMultiRegionTrail": True}

        ct_stub_east.add_response("describe_trails", {"trailList": [raw_trail]}, expected_params={"includeShadowTrails": True})
        ct_stub_west.add_response("describe_trails", {"trailList": [raw_trail]}, expected_params={"includeShadowTrails": True})

        ct_stub_east.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub_west.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub_east.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client_east, "us-west-2": ct_client_west},
        )

        assert len(data["trails"]) == 1
        assert data["trails"][0]["trail_arn"] == trail_arn

    def test_describe_trails_all_denied_raises_permission_error(self):
        """8. If all regional describe_trails calls are denied, raises CollectorPermissionError."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        ct_stub.add_client_error("describe_trails", service_error_code="AccessDenied", expected_params={"includeShadowTrails": True})

        with pytest.raises(CollectorPermissionError, match="All regional CloudTrail discovery calls were denied"):
            collector.collect(
                sts_client=sts_client,
                ec2_client=ec2_client,
                regional_clients={"us-east-1": ct_client},
            )

    def test_describe_trails_all_error_raises_collector_error(self):
        """9. If all regional describe_trails calls fail with generic errors, raises CollectorError."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        ct_stub.add_client_error("describe_trails", service_error_code="InternalServerError", expected_params={"includeShadowTrails": True})

        with pytest.raises(CollectorError, match="All regional CloudTrail discovery calls failed"):
            collector.collect(
                sts_client=sts_client,
                ec2_client=ec2_client,
                regional_clients={"us-east-1": ct_client},
            )

    def test_get_trail_status_access_denied_handled_gracefully(self):
        """10. AccessDenied on GetTrailStatus marks status ACCESS_DENIED and preserves trail without crashing."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/denied-status"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "denied-status", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_client_error("get_trail_status", service_error_code="AccessDenied", expected_params={"Name": trail_arn})
        ct_stub.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        trail_status = data["trails"][0]["status"]
        assert trail_status["status"] == "ACCESS_DENIED"
        assert trail_status["is_logging"] is None
        assert "AccessDenied" in str(trail_status["error"])

    def test_get_event_selectors_access_denied_handled_gracefully(self):
        """11. AccessDenied on GetEventSelectors marks selectors ACCESS_DENIED and preserves raw structures."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/denied-selectors"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "denied-selectors", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_client_error("get_event_selectors", service_error_code="AccessDenied", expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["status"] == "ACCESS_DENIED"
        assert "AccessDenied" in str(selectors["error"])

    def test_inaccessible_status_distinguishable_from_confirmed_stopped_logging(self):
        """Verify confirmed stopped logging (is_logging=False) is strictly distinguishable from inaccessible status (is_logging=None)."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        arn_stopped = "arn:aws:cloudtrail:us-east-1:123456789012:trail/stopped"
        arn_denied = "arn:aws:cloudtrail:us-east-1:123456789012:trail/denied"
        arn_error = "arn:aws:cloudtrail:us-east-1:123456789012:trail/error"

        ct_stub.add_response(
            "describe_trails",
            {
                "trailList": [
                    {"Name": "stopped", "TrailARN": arn_stopped, "HomeRegion": "us-east-1"},
                    {"Name": "denied", "TrailARN": arn_denied, "HomeRegion": "us-east-1"},
                    {"Name": "error", "TrailARN": arn_error, "HomeRegion": "us-east-1"},
                ]
            },
            expected_params={"includeShadowTrails": True},
        )

        # 1. Stopped trail: status ASSESSED, is_logging False
        ct_stub.add_response("get_trail_status", {"IsLogging": False}, expected_params={"Name": arn_stopped})
        ct_stub.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": arn_stopped})

        # 2. Denied trail: status ACCESS_DENIED, is_logging None
        ct_stub.add_client_error("get_trail_status", service_error_code="AccessDenied", expected_params={"Name": arn_denied})
        ct_stub.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": arn_denied})

        # 3. Error trail: status ERROR, is_logging None
        ct_stub.add_client_error("get_trail_status", service_error_code="InternalServiceError", expected_params={"Name": arn_error})
        ct_stub.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": arn_error})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        trails = {t["name"]: t for t in data["trails"]}

        # Confirmed stopped:
        assert trails["stopped"]["status"]["status"] == "ASSESSED"
        assert trails["stopped"]["status"]["is_logging"] is False

        # Inaccessible due to AccessDenied:
        assert trails["denied"]["status"]["status"] == "ACCESS_DENIED"
        assert trails["denied"]["status"]["is_logging"] is None
        assert trails["denied"]["status"]["is_logging"] is not False

        # Inaccessible due to InternalServiceError:
        assert trails["error"]["status"]["status"] == "ERROR"
        assert trails["error"]["status"]["is_logging"] is None
        assert trails["error"]["status"]["is_logging"] is not False

    def test_regional_failure_home_region_client(self):
        """12. Regional failure connecting to HomeRegion client does not crash collector."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/conn-fail"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "conn-fail", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        # Simulate connection error on get_trail_status
        ct_stub.add_client_error("get_trail_status", service_error_code="EndpointConnectionError", expected_params={"Name": trail_arn})
        ct_stub.add_client_error("get_event_selectors", service_error_code="EndpointConnectionError", expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        assert data["trails"][0]["status"]["status"] == "ERROR"
        assert data["trails"][0]["event_selectors"]["status"] == "ERROR"

    def test_organization_trail_detection(self):
        """13. IsOrganizationTrail=True captured and reported."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/org-trail"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "org-trail", "TrailARN": trail_arn, "HomeRegion": "us-east-1", "IsOrganizationTrail": True}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        assert data["trails"][0]["is_organization_trail"] is True

    def test_malformed_response_handling(self):
        """14. Missing optional keys in trail dict handled safely with default None/False values."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        # Extremely sparse trail dictionary
        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/sparse"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"TrailARN": trail_arn}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {}, expected_params={"Name": trail_arn})
        ct_stub.add_response("get_event_selectors", {}, expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        trail = data["trails"][0]
        assert trail["name"] == "Unknown"
        assert trail["is_multi_region"] is False
        assert trail["include_global_service_events"] is False
        assert trail["kms_key_id"] is None
        assert trail["kms_key_details"]["status"] == "NOT_CONFIGURED"


class TestCloudTrailCollectorRegionalDiscovery:
    """Part 2: Regional Discovery & Multi-Region Gating (7 Tests)"""

    def test_ec2_describe_regions_multi_region_discovery(self):
        """15. Enumerates enabled regions and calls DescribeTrails across each."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1", "eu-west-1", "ap-southeast-1"])

        ct_east, stub_east = make_ct_stub("us-east-1")
        ct_eu, stub_eu = make_ct_stub("eu-west-1")
        ct_ap, stub_ap = make_ct_stub("ap-southeast-1")

        stub_east.add_response("describe_trails", {"trailList": []}, expected_params={"includeShadowTrails": True})
        stub_eu.add_response("describe_trails", {"trailList": []}, expected_params={"includeShadowTrails": True})
        stub_ap.add_response("describe_trails", {"trailList": []}, expected_params={"includeShadowTrails": True})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_east, "eu-west-1": ct_eu, "ap-southeast-1": ct_ap},
        )

        discovery = data["regional_discovery"]
        assert discovery["status"] == "COMPLETE"
        assert discovery["discovery_method"] == "ec2:DescribeRegions"
        assert set(discovery["attempted_regions"]) == {"us-east-1", "eu-west-1", "ap-southeast-1"}
        assert set(discovery["successful_regions"]) == {"us-east-1", "eu-west-1", "ap-southeast-1"}
        assert discovery["failed_regions"] == {}

    def test_partial_regional_discovery_marks_partial(self):
        """16. Partial regional failure in DescribeTrails marks discovery status PARTIAL."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1", "eu-west-1"])

        ct_east, stub_east = make_ct_stub("us-east-1")
        ct_eu, stub_eu = make_ct_stub("eu-west-1")

        stub_east.add_response("describe_trails", {"trailList": []}, expected_params={"includeShadowTrails": True})
        stub_eu.add_client_error("describe_trails", service_error_code="AccessDenied", expected_params={"includeShadowTrails": True})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_east, "eu-west-1": ct_eu},
        )

        discovery = data["regional_discovery"]
        assert discovery["status"] == "PARTIAL"
        assert "eu-west-1" in discovery["failed_regions"]
        assert "us-east-1" in discovery["successful_regions"]

    def test_ec2_describe_regions_failure_fallback(self):
        """17. ec2:DescribeRegions failure falls back to session region and marks PARTIAL."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(fail_code="UnauthorizedOperation")

        ct_east, stub_east = make_ct_stub("us-east-1")
        stub_east.add_response("describe_trails", {"trailList": []}, expected_params={"includeShadowTrails": True})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_east},
        )

        discovery = data["regional_discovery"]
        assert discovery["status"] == "PARTIAL"
        assert discovery["discovery_method"] == "session_fallback"
        assert discovery["attempted_regions"] == ["us-east-1"]

    def test_partial_region_discovery_prevents_ct001_compliance(self):
        """18. Fallback region trail appears compliant, but collector exposes PARTIAL discovery status."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(fail_code="AccessDenied")

        ct_east, stub_east = make_ct_stub("us-east-1")
        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/fallback-trail"
        raw_trail = {
            "Name": "fallback-trail",
            "TrailARN": trail_arn,
            "HomeRegion": "us-east-1",
            "IsMultiRegionTrail": True,
            "IncludeGlobalServiceEvents": True,
            "LogFileValidationEnabled": True,
        }

        stub_east.add_response("describe_trails", {"trailList": [raw_trail]}, expected_params={"includeShadowTrails": True})
        stub_east.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        stub_east.add_response(
            "get_event_selectors",
            {"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]},
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_east},
        )

        # Collector accurately preserves factual data and flags PARTIAL discovery
        assert data["regional_discovery"]["status"] == "PARTIAL"
        assert data["regional_discovery"]["discovery_method"] == "session_fallback"
        assert len(data["trails"]) == 1
        assert data["trails"][0]["status"]["is_logging"] is True

    def test_no_trails_found_with_partial_discovery_is_indeterminate(self):
        """19. Incomplete discovery and zero trails found in fallback region preserves PARTIAL discovery."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(fail_code="AccessDenied")

        ct_east, stub_east = make_ct_stub("us-east-1")
        stub_east.add_response("describe_trails", {"trailList": []}, expected_params={"includeShadowTrails": True})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_east},
        )

        assert data["regional_discovery"]["status"] == "PARTIAL"
        assert data["trails"] == []

    def test_multi_region_trail_status_inspected_across_all_enabled_regions(self):
        """20. Multi-region trail queries GetTrailStatus in every enabled region."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1", "eu-central-1"])

        ct_us, stub_us = make_ct_stub("us-east-1")
        ct_eu, stub_eu = make_ct_stub("eu-central-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/multi-reg"
        raw_trail = {"Name": "multi-reg", "TrailARN": trail_arn, "HomeRegion": "us-east-1", "IsMultiRegionTrail": True}

        stub_us.add_response("describe_trails", {"trailList": [raw_trail]}, expected_params={"includeShadowTrails": True})
        stub_eu.add_response("describe_trails", {"trailList": [raw_trail]}, expected_params={"includeShadowTrails": True})

        stub_us.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        stub_eu.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        stub_us.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_us, "eu-central-1": ct_eu},
        )

        reg_status = data["trails"][0]["regional_status"]
        assert "us-east-1" in reg_status and reg_status["us-east-1"]["status"] == "ASSESSED"
        assert "eu-central-1" in reg_status and reg_status["eu-central-1"]["status"] == "ASSESSED"

    def test_multi_region_trail_status_partial_region_failure_marks_indeterminate(self):
        """21. Multi-region trail status succeeds in us-east-1 but denied in eu-central-1."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1", "eu-central-1"])

        ct_us, stub_us = make_ct_stub("us-east-1")
        ct_eu, stub_eu = make_ct_stub("eu-central-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/partial-status"
        raw_trail = {"Name": "partial-status", "TrailARN": trail_arn, "HomeRegion": "us-east-1", "IsMultiRegionTrail": True}

        stub_us.add_response("describe_trails", {"trailList": [raw_trail]}, expected_params={"includeShadowTrails": True})
        stub_eu.add_response("describe_trails", {"trailList": [raw_trail]}, expected_params={"includeShadowTrails": True})

        stub_us.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        stub_eu.add_client_error("get_trail_status", service_error_code="AccessDenied", expected_params={"Name": trail_arn})
        stub_us.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": trail_arn})

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_us, "eu-central-1": ct_eu},
        )

        reg_status = data["trails"][0]["regional_status"]
        assert reg_status["us-east-1"]["status"] == "ASSESSED"
        assert reg_status["us-east-1"]["is_logging"] is True
        assert reg_status["eu-central-1"]["status"] == "ACCESS_DENIED"
        assert reg_status["eu-central-1"]["is_logging"] is None


class TestCloudTrailCollectorAdvancedSelectorsAndKMS:
    """Part 3: Advanced Selectors, KMS & Session (7 Tests)"""

    def test_advanced_selectors_valid_equals_coverage(self):
        """22. Advanced selectors with eventCategory Equals Management and omitted readOnly normalizes to All."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/adv-all"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "adv-all", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [],
                "AdvancedEventSelectors": [
                    {
                        "Name": "ManagementSelector",
                        "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]}],
                    }
                ],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["selector_type"] == "advanced"
        assert selectors["read_write_type"] == "All"
        assert selectors["includes_management_events"] is True
        assert selectors["is_indeterminate"] is False

    def test_advanced_selectors_complementary_read_write_coverage(self):
        """23. Separate selectors for readOnly true and readOnly false combine via OR to All."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/adv-split"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "adv-split", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [],
                "AdvancedEventSelectors": [
                    {
                        "Name": "ReadSelector",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "readOnly", "Equals": ["true"]},
                        ],
                    },
                    {
                        "Name": "WriteSelector",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "readOnly", "Equals": ["false"]},
                        ],
                    },
                ],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["read_write_type"] == "All"
        assert selectors["is_indeterminate"] is False

    def test_advanced_selectors_unsupported_positive_event_source_equals(self):
        """24. Positive eventSource Equals is unsupported on management trail events and returns INDETERMINATE."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/adv-unsupported"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "adv-unsupported", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [],
                "AdvancedEventSelectors": [
                    {
                        "Name": "InvalidEventSource",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "eventSource", "Equals": ["s3.amazonaws.com"]},
                        ],
                    }
                ],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["is_indeterminate"] is True
        assert selectors["read_write_type"] == "INDETERMINATE"

    def test_advanced_selectors_mixed_management_and_data_selectors_evaluates_all(self):
        """Verify valid Management selector + valid Data selector with resources.type evaluates to All (not indeterminate)."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/mixed-mgmt-data"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "mixed-mgmt-data", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [],
                "AdvancedEventSelectors": [
                    {
                        "Name": "ManagementSelector",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                        ],
                    },
                    {
                        "Name": "S3DataSelector",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Data"]},
                            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                        ],
                    },
                ],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["selector_type"] == "advanced"
        assert selectors["read_write_type"] == "All"
        assert selectors["includes_management_events"] is True
        assert selectors["is_indeterminate"] is False
        assert len(selectors["raw_advanced_selectors"]) == 2

    def test_advanced_selectors_mixed_management_readonly_and_data_selectors(self):
        """Verify incomplete Management selector (readOnly=true) + valid Data selector remains ReadOnly."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/mixed-ro-data"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "mixed-ro-data", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [],
                "AdvancedEventSelectors": [
                    {
                        "Name": "ManagementReadSelector",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "readOnly", "Equals": ["true"]},
                        ],
                    },
                    {
                        "Name": "S3DataSelector",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Data"]},
                            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                        ],
                    },
                ],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["selector_type"] == "advanced"
        assert selectors["read_write_type"] == "ReadOnly"
        assert selectors["includes_management_events"] is True
        assert selectors["is_indeterminate"] is False

    def test_advanced_selectors_mixed_malformed_management_and_data_selectors(self):
        """Verify malformed/unsupported Management selector + Data selector remains INDETERMINATE."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/mixed-malformed"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "mixed-malformed", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [],
                "AdvancedEventSelectors": [
                    {
                        "Name": "InvalidManagementSelector",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "eventSource", "Equals": ["s3.amazonaws.com"]},
                        ],
                    },
                    {
                        "Name": "S3DataSelector",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Data"]},
                            {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                        ],
                    },
                ],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["read_write_type"] == "INDETERMINATE"
        assert selectors["is_indeterminate"] is True
        assert len(selectors["raw_advanced_selectors"]) == 2

    def test_advanced_selectors_data_selector_only_preserves_raw_and_excludes_management(self):
        """Verify trail with only Data event selectors preserves raw config and reports no management coverage."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/data-only"
        raw_data_selector = {
            "Name": "S3ObjectDataEvents",
            "FieldSelectors": [
                {"Field": "eventCategory", "Equals": ["Data"]},
                {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
            ],
        }
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "data-only", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [],
                "AdvancedEventSelectors": [raw_data_selector],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["selector_type"] == "advanced"
        assert selectors["read_write_type"] == "None"
        assert selectors["includes_management_events"] is False
        assert selectors["is_indeterminate"] is False
        assert selectors["raw_advanced_selectors"] == [raw_data_selector]

    def test_advanced_selectors_negative_event_source_exclusion_non_compliant(self):
        """25. Negative eventSource NotEquals restriction marks has_excluded_sources=True."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/adv-excluded"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "adv-excluded", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [],
                "AdvancedEventSelectors": [
                    {
                        "Name": "ExcludedKMS",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]},
                        ],
                    }
                ],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["has_excluded_sources"] is True
        assert "kms.amazonaws.com" in selectors["excluded_sources"]

    def test_advanced_selectors_unprovable_returns_indeterminate(self):
        """26. Ambiguous custom field selectors mark is_indeterminate=True and read_write_type=INDETERMINATE."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub()
        ec2_client, _ = make_ec2_stub(["us-east-1"])
        ct_client, ct_stub = make_ct_stub("us-east-1")

        trail_arn = "arn:aws:cloudtrail:us-east-1:123456789012:trail/adv-custom"
        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "adv-custom", "TrailARN": trail_arn, "HomeRegion": "us-east-1"}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response(
            "get_event_selectors",
            {
                "TrailARN": trail_arn,
                "EventSelectors": [],
                "AdvancedEventSelectors": [
                    {
                        "Name": "CustomFilter",
                        "FieldSelectors": [
                            {"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "eventName", "StartsWith": ["Create"]},
                        ],
                    }
                ],
            },
            expected_params={"TrailName": trail_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-east-1": ct_client},
        )

        selectors = data["trails"][0]["event_selectors"]
        assert selectors["is_indeterminate"] is True
        assert selectors["read_write_type"] == "INDETERMINATE"

    def test_kms_partition_independent_arn_parsing(self):
        """27. Extracts region from GovCloud KMS alias ARN and targets key region for DescribeKey."""
        session_mgr = SessionManager(region_name="us-gov-east-1")
        collector = CloudTrailCollector(session_mgr)

        sts_client, _ = make_sts_stub(arn="arn:aws-us-gov:iam::123456789012:user/admin")
        ec2_client, _ = make_ec2_stub(["us-gov-east-1"])
        ct_client, ct_stub = make_ct_stub("us-gov-east-1")

        kms_arn = "arn:aws-us-gov:kms:us-gov-west-1:123456789012:alias/audit-key"
        trail_arn = "arn:aws-us-gov:cloudtrail:us-gov-east-1:123456789012:trail/kms-trail"

        ct_stub.add_response(
            "describe_trails",
            {"trailList": [{"Name": "kms-trail", "TrailARN": trail_arn, "HomeRegion": "us-gov-east-1", "KmsKeyId": kms_arn}]},
            expected_params={"includeShadowTrails": True},
        )
        ct_stub.add_response("get_trail_status", {"IsLogging": True}, expected_params={"Name": trail_arn})
        ct_stub.add_response("get_event_selectors", {"EventSelectors": []}, expected_params={"TrailName": trail_arn})

        kms_client, kms_stub = make_kms_stub("us-gov-west-1")
        kms_stub.add_response(
            "describe_key",
            {
                "KeyMetadata": {
                    "KeyId": "gov-key-id",
                    "Arn": "arn:aws-us-gov:kms:us-gov-west-1:123456789012:key/gov-key-id",
                    "KeyState": "Enabled",
                    "KeyManager": "CUSTOMER",
                }
            },
            expected_params={"KeyId": kms_arn},
        )

        data = collector.collect(
            sts_client=sts_client,
            ec2_client=ec2_client,
            regional_clients={"us-gov-east-1": ct_client},
            kms_clients={"us-gov-west-1": kms_client},
        )

        kms_details = data["trails"][0]["kms_key_details"]
        assert kms_details["status"] == "ASSESSED"
        assert kms_details["key_region"] == "us-gov-west-1"
        assert kms_details["key_state"] == "Enabled"
        assert kms_details["key_manager"] == "CUSTOMER"

    def test_session_manager_get_client_dual_pattern(self):
        """28. SessionManager.get_client supports backward-compatible and regional override patterns."""
        session_mgr = SessionManager(region_name="us-east-1")

        default_client = session_mgr.get_client("cloudtrail")
        assert default_client.meta.region_name == "us-east-1"

        regional_client = session_mgr.get_client("cloudtrail", region_name="eu-west-1")
        assert regional_client.meta.region_name == "eu-west-1"


class TestCloudTrailCollectorSTSCallerIdentity:
    """Part 4: STS Caller Identity & Root ARN Validation (7 Tests)"""

    def test_root_arn_standard_iam_user(self):
        """29. Standard commercial IAM user caller ARN resolves to canonical root ARN."""
        session_mgr = SessionManager()
        collector = CloudTrailCollector(session_mgr)
        sts_client, _ = make_sts_stub(account_id="123456789012", arn="arn:aws:iam::123456789012:user/alice")

        root_arn = collector._get_account_root_arn(sts_client=sts_client)
        assert root_arn == "arn:aws:iam::123456789012:root"

    def test_root_arn_sts_assumed_role(self):
        """30. STS assumed-role caller ARN resolves to canonical root ARN."""
        session_mgr = SessionManager()
        collector = CloudTrailCollector(session_mgr)
        sts_client, _ = make_sts_stub(
            account_id="123456789012",
            arn="arn:aws:sts::123456789012:assumed-role/SecAudit/session1",
        )

        root_arn = collector._get_account_root_arn(sts_client=sts_client)
        assert root_arn == "arn:aws:iam::123456789012:root"

    def test_root_arn_govcloud_partition(self):
        """31. GovCloud caller ARN resolves to canonical GovCloud root ARN."""
        session_mgr = SessionManager()
        collector = CloudTrailCollector(session_mgr)
        sts_client, _ = make_sts_stub(
            account_id="123456789012",
            arn="arn:aws-us-gov:iam::123456789012:user/admin",
        )

        root_arn = collector._get_account_root_arn(sts_client=sts_client)
        assert root_arn == "arn:aws-us-gov:iam::123456789012:root"

    def test_root_arn_china_partition(self):
        """32. China caller ARN resolves to canonical China root ARN."""
        session_mgr = SessionManager()
        collector = CloudTrailCollector(session_mgr)
        sts_client, _ = make_sts_stub(
            account_id="123456789012",
            arn="arn:aws-cn:iam::123456789012:user/admin",
        )

        root_arn = collector._get_account_root_arn(sts_client=sts_client)
        assert root_arn == "arn:aws-cn:iam::123456789012:root"

    def test_root_arn_malformed_caller_arn_raises_error(self):
        """33. Malformed caller ARN raises CollectorError without silent fallback."""
        session_mgr = SessionManager()
        collector = CloudTrailCollector(session_mgr)
        sts_client, _ = make_sts_stub(
            account_id="123456789012",
            arn="malformed-string-without-arn-format",
        )

        with pytest.raises(CollectorError, match="does not start with 'arn:'"):
            collector._get_account_root_arn(sts_client=sts_client)

    def test_root_arn_invalid_account_id_raises_error(self):
        """34. Account ID with invalid length (<12 digits) raises CollectorError."""
        session_mgr = SessionManager()
        collector = CloudTrailCollector(session_mgr)
        sts_client, _ = make_sts_stub(
            account_id="12345",
            arn="arn:aws:iam::12345:user/admin",
        )

        with pytest.raises(CollectorError, match="must be exactly 12 numeric digits"):
            collector._get_account_root_arn(sts_client=sts_client)

    def test_root_arn_account_id_mismatch_raises_error(self):
        """35. Mismatch between caller ARN account and STS Account field raises CollectorError."""
        session_mgr = SessionManager()
        collector = CloudTrailCollector(session_mgr)
        sts_client, _ = make_sts_stub(
            account_id="123456789012",
            arn="arn:aws:iam::999999999999:user/admin",
        )

        with pytest.raises(CollectorError, match="STS caller identity mismatch"):
            collector._get_account_root_arn(sts_client=sts_client)
