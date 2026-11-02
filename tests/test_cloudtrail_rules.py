"""
Unit tests for CloudSentinel AWS CloudTrail Security Rules (CT-001, CT-002, CT-003, CT-004).

Verifies:
- CT-001 (CIS 3.1): Three-state trail qualification (QUALIFIED, DISQUALIFIED, INDETERMINATE)
  and all 9 account aggregation scenarios.
- CT-002 (CIS 3.2): Trail log-file integrity validation across active and stopped trails.
- CT-003 (CIS 3.4): CloudWatch Logs integration and diagnostic delivery error reporting.
- CT-004 (CIS 3.7): Customer-Managed KMS Key encryption and neutral unassessed limitation handling.
- ExecutionSummary scan status tracking and partial completeness reporting.
"""

from __future__ import annotations

import pytest

from cloudsentinel.models.finding import Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.cloudtrail.cloudtrail_multi_region import (
    CloudTrailMultiRegionRule,
    TrailQualificationState,
)
from cloudsentinel.rules.cloudtrail.cloudtrail_log_validation import (
    CloudTrailLogValidationRule,
)
from cloudsentinel.rules.cloudtrail.cloudtrail_cloudwatch import (
    CloudTrailCloudWatchRule,
)
from cloudsentinel.cli import (
    EXIT_PARTIAL_SCAN,
    EXIT_SECURITY_FINDINGS,
    EXIT_SUCCESS,
    main,
)
from cloudsentinel.rules.cloudtrail.cloudtrail_kms_encryption import (
    CloudTrailKMSEncryptionRule,
)
from cloudsentinel.session import CallerIdentity, SessionManager


# =============================================================================
# Helper Fixtures & Data Builders
# =============================================================================

def build_trail_data(
    name: str = "test-trail",
    trail_arn: str = "arn:aws:cloudtrail:us-east-1:123456789012:trail/test-trail",
    home_region: str = "us-east-1",
    is_multi_region: bool = True,
    is_logging: bool | None = True,
    regional_status_map: dict[str, dict] | None = None,
    selector_type: str = "basic",
    read_write_type: str = "All",
    includes_management_events: bool = True,
    has_excluded_sources: bool = False,
    excluded_sources: list[str] | None = None,
    is_indeterminate_selectors: bool = False,
    log_file_validation_enabled: bool = True,
    cloudwatch_logs_log_group_arn: str | None = "arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
    cloudwatch_logs_role_arn: str | None = "arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
    latest_cloudwatch_delivery_error: str | None = None,
    kms_key_id: str | None = "arn:aws:kms:us-east-1:123456789012:key/test-cmk-id",
    kms_status: str = "ASSESSED",
    kms_key_manager: str | None = "CUSTOMER",
    kms_key_state: str | None = "Enabled",
    kms_error: str | None = None,
) -> dict:
    """Construct a canonical trail dictionary matching CloudTrailCollector output schema."""
    if regional_status_map is None:
        regional_status_map = {
            "us-east-1": {
                "inspected_region": "us-east-1",
                "status": "ASSESSED" if is_logging is not None else "ACCESS_DENIED",
                "is_logging": is_logging,
                "latest_delivery_time": "2026-10-31T12:00:00Z",
                "latest_delivery_error": None,
                "latest_digest_delivery_time": "2026-10-31T12:00:00Z",
                "latest_digest_delivery_error": None,
                "latest_cloudwatch_delivery_time": "2026-10-31T12:00:00Z",
                "latest_cloudwatch_delivery_error": latest_cloudwatch_delivery_error,
                "start_logging_time": "2026-10-01T00:00:00Z",
                "stop_logging_time": None if is_logging else "2026-10-30T00:00:00Z",
                "error": None,
            }
        }

    return {
        "name": name,
        "trail_arn": trail_arn,
        "home_region": home_region,
        "is_multi_region": is_multi_region,
        "include_global_service_events": True,
        "is_organization_trail": False,
        "log_file_validation_enabled": log_file_validation_enabled,
        "s3_bucket_name": "test-cloudtrail-bucket",
        "s3_key_prefix": None,
        "sns_topic_name": None,
        "sns_topic_arn": None,
        "cloudwatch_logs_log_group_arn": cloudwatch_logs_log_group_arn,
        "cloudwatch_logs_role_arn": cloudwatch_logs_role_arn,
        "kms_key_id": kms_key_id,
        "kms_key_details": {
            "status": kms_status,
            "key_arn": kms_key_id,
            "key_region": home_region,
            "key_state": kms_key_state,
            "key_manager": kms_key_manager,
            "error": kms_error,
        },
        "status": regional_status_map.get(home_region, {
            "inspected_region": home_region,
            "status": "ASSESSED" if is_logging is not None else "ACCESS_DENIED",
            "is_logging": is_logging,
            "latest_cloudwatch_delivery_error": latest_cloudwatch_delivery_error,
        }),
        "regional_status": regional_status_map,
        "event_selectors": {
            "status": "ASSESSED",
            "selector_type": selector_type,
            "read_write_type": read_write_type,
            "includes_management_events": includes_management_events,
            "has_excluded_sources": has_excluded_sources,
            "excluded_sources": excluded_sources or [],
            "is_indeterminate": is_indeterminate_selectors,
            "raw_basic_selectors": [],
            "raw_advanced_selectors": [],
            "error": None,
        },
    }


def build_collected_data(
    trails: list[dict] | None = None,
    discovery_status: str = "COMPLETE",
    attempted_regions: list[str] | None = None,
    successful_regions: list[str] | None = None,
    failed_regions: dict[str, str] | None = None,
    account_id: str = "123456789012",
    account_arn: str = "arn:aws:iam::123456789012:root",
) -> dict:
    """Construct top-level collected data matching CloudTrailCollector output schema."""
    if attempted_regions is None:
        attempted_regions = ["us-east-1", "eu-west-1"]
    if successful_regions is None:
        successful_regions = list(attempted_regions) if discovery_status == "COMPLETE" else [attempted_regions[0]]
    if failed_regions is None:
        failed_regions = {} if discovery_status == "COMPLETE" else {"eu-west-1": "AccessDenied"}

    return {
        "account_id": account_id,
        "account_arn": account_arn,
        "regional_discovery": {
            "status": discovery_status,
            "attempted_regions": attempted_regions,
            "successful_regions": successful_regions,
            "failed_regions": failed_regions,
            "discovery_method": "ec2_describe_regions",
        },
        "trails": trails if trails is not None else [],
        "collection_errors": [],
    }


# =============================================================================
# CT-001: Individual Trail Qualification Tests
# =============================================================================

class TestCT001TrailQualification:
    """Evaluates the three-state individual candidate trail qualification model."""

    def test_candidate_single_region_trail_is_disqualified(self):
        """Single-Region trail is DISQUALIFIED (CIS 3.1 mandates multi-Region)."""
        rule = CloudTrailMultiRegionRule()
        trail = build_trail_data(is_multi_region=False)
        regional_discovery = {"status": "COMPLETE", "attempted_regions": ["us-east-1", "eu-west-1"]}

        state, reason, details = rule._classify_trail(trail, regional_discovery)
        assert state == TrailQualificationState.DISQUALIFIED
        assert "single-Region only" in reason
        assert details["is_multi_region"] is False

    def test_candidate_confirmed_stopped_logging_is_disqualified(self):
        """Confirmed stopped logging (IsLogging=False) DISQUALIFIES the candidate."""
        rule = CloudTrailMultiRegionRule()
        reg_status = {
            "us-east-1": {"status": "ASSESSED", "is_logging": False},
            "eu-west-1": {"status": "ASSESSED", "is_logging": True},
        }
        trail = build_trail_data(is_multi_region=True, regional_status_map=reg_status)
        regional_discovery = {"status": "COMPLETE", "attempted_regions": ["us-east-1", "eu-west-1"]}

        state, reason, details = rule._classify_trail(trail, regional_discovery)
        assert state == TrailQualificationState.DISQUALIFIED
        assert "IsLogging=False" in reason
        assert details["stopped_region"] == "us-east-1"

    def test_candidate_incomplete_management_coverage_readonly_is_disqualified(self):
        """ReadOnly management events DISQUALIFIES candidate (CIS 3.1 requires Read and Write)."""
        rule = CloudTrailMultiRegionRule()
        trail = build_trail_data(is_multi_region=True, read_write_type="ReadOnly")
        regional_discovery = {"status": "COMPLETE", "attempted_regions": ["us-east-1"]}

        state, reason, _ = rule._classify_trail(trail, regional_discovery)
        assert state == TrailQualificationState.DISQUALIFIED
        assert "restricted to 'ReadOnly'" in reason

    def test_candidate_incomplete_management_coverage_writeonly_is_disqualified(self):
        """WriteOnly management events DISQUALIFIES candidate."""
        rule = CloudTrailMultiRegionRule()
        trail = build_trail_data(is_multi_region=True, read_write_type="WriteOnly")
        regional_discovery = {"status": "COMPLETE", "attempted_regions": ["us-east-1"]}

        state, reason, _ = rule._classify_trail(trail, regional_discovery)
        assert state == TrailQualificationState.DISQUALIFIED
        assert "restricted to 'WriteOnly'" in reason

    def test_candidate_excluded_event_sources_is_disqualified(self):
        """Excluded management event sources (e.g. kms.amazonaws.com) DISQUALIFIES candidate."""
        rule = CloudTrailMultiRegionRule()
        trail = build_trail_data(
            is_multi_region=True,
            has_excluded_sources=True,
            excluded_sources=["kms.amazonaws.com"],
        )
        regional_discovery = {"status": "COMPLETE", "attempted_regions": ["us-east-1"]}

        state, reason, details = rule._classify_trail(trail, regional_discovery)
        assert state == TrailQualificationState.DISQUALIFIED
        assert "excludes event sources" in reason
        assert "kms.amazonaws.com" in details["excluded_sources"]

    def test_candidate_fully_compliant_complete_discovery_is_qualified(self):
        """Candidate satisfying all criteria with COMPLETE discovery is QUALIFIED."""
        rule = CloudTrailMultiRegionRule()
        reg_status = {
            "us-east-1": {"status": "ASSESSED", "is_logging": True},
            "eu-west-1": {"status": "ASSESSED", "is_logging": True},
        }
        trail = build_trail_data(
            is_multi_region=True,
            read_write_type="All",
            has_excluded_sources=False,
            regional_status_map=reg_status,
        )
        regional_discovery = {
            "status": "COMPLETE",
            "attempted_regions": ["us-east-1", "eu-west-1"],
        }

        state, reason, _ = rule._classify_trail(trail, regional_discovery)
        assert state == TrailQualificationState.QUALIFIED
        assert "Conclusively qualified" in reason

    def test_candidate_healthy_in_inspected_regions_partial_discovery_is_indeterminate(self):
        """Candidate healthy in inspected regions is INDETERMINATE when discovery is PARTIAL."""
        rule = CloudTrailMultiRegionRule()
        reg_status = {
            "us-east-1": {"status": "ASSESSED", "is_logging": True},
        }
        trail = build_trail_data(
            is_multi_region=True,
            read_write_type="All",
            has_excluded_sources=False,
            regional_status_map=reg_status,
        )
        regional_discovery = {
            "status": "PARTIAL",
            "attempted_regions": ["us-east-1", "eu-west-1"],
            "successful_regions": ["us-east-1"],
            "failed_regions": {"eu-west-1": "AccessDenied"},
        }

        state, reason, _ = rule._classify_trail(trail, regional_discovery)
        assert state == TrailQualificationState.INDETERMINATE
        assert "Regional discovery is PARTIAL" in reason

    def test_candidate_access_denied_regional_status_is_indeterminate(self):
        """AccessDenied on GetTrailStatus marks candidate INDETERMINATE, never stopped."""
        rule = CloudTrailMultiRegionRule()
        reg_status = {
            "us-east-1": {"status": "ASSESSED", "is_logging": True},
            "eu-west-1": {"status": "ACCESS_DENIED", "is_logging": None, "error": "[AccessDenied] Denied"},
        }
        trail = build_trail_data(is_multi_region=True, regional_status_map=reg_status)
        regional_discovery = {
            "status": "COMPLETE",
            "attempted_regions": ["us-east-1", "eu-west-1"],
        }

        state, reason, _ = rule._classify_trail(trail, regional_discovery)
        assert state == TrailQualificationState.INDETERMINATE
        assert "permission or client errors" in reason

    def test_candidate_indeterminate_selectors_is_indeterminate(self):
        """Ambiguous or unparseable event selectors mark candidate INDETERMINATE."""
        rule = CloudTrailMultiRegionRule()
        reg_status = {
            "us-east-1": {"status": "ASSESSED", "is_logging": True},
        }
        trail = build_trail_data(
            is_multi_region=True,
            is_indeterminate_selectors=True,
            regional_status_map=reg_status,
        )
        regional_discovery = {
            "status": "COMPLETE",
            "attempted_regions": ["us-east-1"],
        }

        state, reason, _ = rule._classify_trail(trail, regional_discovery)
        assert state == TrailQualificationState.INDETERMINATE
        assert "Event selectors could not be conclusively validated" in reason


# =============================================================================
# CT-001: All Nine Account-Level Aggregation Scenarios
# =============================================================================

class TestCloudTrailMultiRegionRuleAggregation:
    """Verifies all nine approved CT-001 account-level aggregation scenarios."""

    def test_aggregation_only_single_region_trails_is_non_compliant(self):
        """
        Scenario 1: Regional discovery is COMPLETE. The account contains only
        single-Region trails (e.g. us-east-1 and us-west-2).
        Expected: All candidates DISQUALIFIED. Account result: NON_COMPLIANT (1 HIGH finding).
        """
        rule = CloudTrailMultiRegionRule()
        trail_1 = build_trail_data(
            name="single-trail-1",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/single-trail-1",
            home_region="us-east-1",
            is_multi_region=False,
        )
        trail_2 = build_trail_data(
            name="single-trail-2",
            trail_arn="arn:aws:cloudtrail:eu-west-1:123456789012:trail/single-trail-2",
            home_region="eu-west-1",
            is_multi_region=False,
        )
        data = build_collected_data(
            trails=[trail_1, trail_2],
            discovery_status="COMPLETE",
            attempted_regions=["us-east-1", "eu-west-1"],
        )

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-001"
        assert finding.severity == Severity.HIGH
        assert finding.cis_id == "CIS 3.1"
        assert finding.resource_id == "arn:aws:iam::123456789012:root"
        assert finding.evidence["account_status"] == "NON_COMPLIANT"
        assert finding.evidence["multi_region_trails_count"] == 0
        assert "only single-Region trails exist" in finding.evidence["details"]

    def test_aggregation_no_trails_complete_discovery_is_non_compliant(self):
        """
        Scenario 2: Regional discovery is COMPLETE. Zero trails exist in the account.
        Expected: Account result: NON_COMPLIANT (1 HIGH finding).
        """
        rule = CloudTrailMultiRegionRule()
        data = build_collected_data(
            trails=[],
            discovery_status="COMPLETE",
            attempted_regions=["us-east-1", "eu-west-1"],
        )

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-001"
        assert finding.severity == Severity.HIGH
        assert finding.evidence["account_status"] == "NON_COMPLIANT"
        assert finding.evidence["total_trails_discovered"] == 0
        assert "zero CloudTrail trails exist" in finding.evidence["details"]

    def test_aggregation_two_trails_one_stopped_one_qualified_is_compliant(self):
        """
        Scenario 3: Complete discovery. Trail A is stopped in eu-west-1 (DISQUALIFIED).
        Trail B is fully qualified with active logging in all regions (QUALIFIED).
        Expected: Account result: COMPLIANT (0 findings).
        """
        rule = CloudTrailMultiRegionRule()
        trail_a = build_trail_data(
            name="trail-a-stopped",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-a-stopped",
            is_multi_region=True,
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": True},
                "eu-west-1": {"status": "ASSESSED", "is_logging": False},
            },
        )
        trail_b = build_trail_data(
            name="trail-b-qualified",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-b-qualified",
            is_multi_region=True,
            read_write_type="All",
            has_excluded_sources=False,
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": True},
                "eu-west-1": {"status": "ASSESSED", "is_logging": True},
            },
        )
        data = build_collected_data(
            trails=[trail_a, trail_b],
            discovery_status="COMPLETE",
            attempted_regions=["us-east-1", "eu-west-1"],
        )

        findings = rule.evaluate(data)
        assert findings == []

    def test_aggregation_two_trails_one_incomplete_selectors_one_qualified_is_compliant(self):
        """
        Scenario 4: Complete discovery. Trail A has excluded sources (DISQUALIFIED).
        Trail B is fully qualified (QUALIFIED).
        Expected: Account result: COMPLIANT (0 findings).
        """
        rule = CloudTrailMultiRegionRule()
        trail_a = build_trail_data(
            name="trail-a-excluded-sources",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-a-excluded-sources",
            is_multi_region=True,
            has_excluded_sources=True,
            excluded_sources=["kms.amazonaws.com"],
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": True},
                "eu-west-1": {"status": "ASSESSED", "is_logging": True},
            },
        )
        trail_b = build_trail_data(
            name="trail-b-qualified",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-b-qualified",
            is_multi_region=True,
            read_write_type="All",
            has_excluded_sources=False,
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": True},
                "eu-west-1": {"status": "ASSESSED", "is_logging": True},
            },
        )
        data = build_collected_data(
            trails=[trail_a, trail_b],
            discovery_status="COMPLETE",
            attempted_regions=["us-east-1", "eu-west-1"],
        )

        findings = rule.evaluate(data)
        assert findings == []

    def test_aggregation_all_candidates_disqualified_is_non_compliant(self):
        """
        Scenario 5: Complete discovery. Trail A is stopped (DISQUALIFIED).
        Trail B has WriteOnly selectors (DISQUALIFIED).
        Expected: Account result: NON_COMPLIANT (1 HIGH finding).
        """
        rule = CloudTrailMultiRegionRule()
        trail_a = build_trail_data(
            name="trail-a-stopped",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-a-stopped",
            is_multi_region=True,
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": False},
                "eu-west-1": {"status": "ASSESSED", "is_logging": True},
            },
        )
        trail_b = build_trail_data(
            name="trail-b-writeonly",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-b-writeonly",
            is_multi_region=True,
            read_write_type="WriteOnly",
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": True},
                "eu-west-1": {"status": "ASSESSED", "is_logging": True},
            },
        )
        data = build_collected_data(
            trails=[trail_a, trail_b],
            discovery_status="COMPLETE",
            attempted_regions=["us-east-1", "eu-west-1"],
        )

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-001"
        assert finding.severity == Severity.HIGH
        assert finding.evidence["account_status"] == "NON_COMPLIANT"
        assert finding.evidence["disqualified_trails_count"] == 2
        assert finding.evidence["qualified_trails_count"] == 0

    def test_aggregation_partial_discovery_no_qualifying_trail_is_indeterminate(self):
        """
        Scenario 6: Regional discovery is PARTIAL. Zero trails found in inspected regions.
        Expected: Never infer account absence from partial discovery; result is INDETERMINATE (1 MEDIUM finding).
        """
        rule = CloudTrailMultiRegionRule()
        data = build_collected_data(
            trails=[],
            discovery_status="PARTIAL",
            attempted_regions=["us-east-1", "eu-west-1"],
            successful_regions=["us-east-1"],
            failed_regions={"eu-west-1": "AccessDenied"},
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-001"
        assert finding.severity == Severity.MEDIUM
        assert finding.evidence["account_status"] == "INDETERMINATE"
        assert "Regional discovery is PARTIAL" in finding.evidence["assessment_limitation"]
        assert summary.status == ScanStatus.PARTIAL

    def test_aggregation_partial_discovery_disqualified_and_inaccessible_candidates_is_indeterminate(self):
        """
        Scenario 7: Regional discovery is PARTIAL. Trail A is DISQUALIFIED (stopped).
        Trail B returned AccessDenied on regional status (INDETERMINATE).
        Expected: Account result: INDETERMINATE (1 MEDIUM finding).
        """
        rule = CloudTrailMultiRegionRule()
        trail_a = build_trail_data(
            name="trail-a-stopped",
            is_multi_region=True,
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": False},
            },
        )
        trail_b = build_trail_data(
            name="trail-b-access-denied",
            is_multi_region=True,
            regional_status_map={
                "us-east-1": {"status": "ACCESS_DENIED", "is_logging": None, "error": "[AccessDenied] Denied"},
            },
        )
        data = build_collected_data(
            trails=[trail_a, trail_b],
            discovery_status="PARTIAL",
            attempted_regions=["us-east-1", "eu-west-1"],
            successful_regions=["us-east-1"],
            failed_regions={"eu-west-1": "AccessDenied"},
        )

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-001"
        assert finding.severity == Severity.MEDIUM
        assert finding.evidence["account_status"] == "INDETERMINATE"

    def test_aggregation_partial_discovery_with_qualifying_trail_is_indeterminate(self):
        """
        Scenario 8: Regional discovery is PARTIAL. Trail A is healthy in all inspected regions.
        Expected: Trail A's classification is INDETERMINATE (100% regional logging unproven).
        Account-level result: INDETERMINATE (1 MEDIUM finding).
        """
        rule = CloudTrailMultiRegionRule()
        trail_a = build_trail_data(
            name="trail-a-healthy-inspected",
            is_multi_region=True,
            read_write_type="All",
            has_excluded_sources=False,
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": True},
            },
        )
        data = build_collected_data(
            trails=[trail_a],
            discovery_status="PARTIAL",
            attempted_regions=["us-east-1", "eu-west-1"],
            successful_regions=["us-east-1"],
            failed_regions={"eu-west-1": "DescribeTrails AccessDenied"},
        )

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-001"
        assert finding.severity == Severity.MEDIUM
        assert finding.evidence["account_status"] == "INDETERMINATE"
        # Candidate classification must be INDETERMINATE, not QUALIFIED
        candidates = finding.evidence["evaluated_candidates"]
        assert len(candidates) == 1
        assert candidates[0]["state"] == "INDETERMINATE"

    def test_aggregation_partial_discovery_with_only_confirmed_disqualified_candidates_is_indeterminate(self):
        """
        Scenario 9: Regional discovery is PARTIAL (1 region failed discovery).
        Discovered Trail A is conclusively DISQUALIFIED (stopped logging).
        Expected: Account-level result is INDETERMINATE. Confirmed candidate failure
        does NOT prove absence of another qualifying trail in the uninspected regions!
        """
        rule = CloudTrailMultiRegionRule()
        trail_a = build_trail_data(
            name="trail-a-stopped",
            is_multi_region=True,
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": False},
            },
        )
        data = build_collected_data(
            trails=[trail_a],
            discovery_status="PARTIAL",
            attempted_regions=["us-east-1", "eu-west-1"],
            successful_regions=["us-east-1"],
            failed_regions={"eu-west-1": "RequestThrottled"},
        )

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-001"
        assert finding.severity == Severity.MEDIUM
        assert finding.evidence["account_status"] == "INDETERMINATE"
        assert finding.evidence["disqualified_trails_count"] == 1

    def test_aggregation_complete_discovery_with_indeterminate_candidate_is_indeterminate(self):
        """
        Edge case: Complete discovery, but candidate Trail A had AccessDenied on GetEventSelectors.
        Expected: Account is INDETERMINATE because Trail A cannot be conclusively evaluated.
        """
        rule = CloudTrailMultiRegionRule()
        trail_a = build_trail_data(
            name="trail-a-denied-selectors",
            is_multi_region=True,
            regional_status_map={
                "us-east-1": {"status": "ASSESSED", "is_logging": True},
                "eu-west-1": {"status": "ASSESSED", "is_logging": True},
            },
        )
        trail_a["event_selectors"]["status"] = "ACCESS_DENIED"
        trail_a["event_selectors"]["error"] = "[AccessDenied] User not authorized to GetEventSelectors"

        data = build_collected_data(
            trails=[trail_a],
            discovery_status="COMPLETE",
            attempted_regions=["us-east-1", "eu-west-1"],
        )

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.severity == Severity.MEDIUM
        assert finding.evidence["account_status"] == "INDETERMINATE"
        assert finding.evidence["indeterminate_trails_count"] == 1

    def test_ct001_missing_account_arn_falls_back_gracefully(self):
        """CT-001 generates fallback account root ARN if account_arn is omitted."""
        rule = CloudTrailMultiRegionRule()
        data = build_collected_data(trails=[], discovery_status="COMPLETE")
        data["account_arn"] = None
        data["account_id"] = "999888777666"

        findings = rule.evaluate(data)
        assert len(findings) == 1
        assert findings[0].resource_id == "arn:aws:iam::999888777666:root"

    def test_ct001_execution_summary_updates_on_compliant(self):
        """CT-001 records successful check on COMPLIANT account."""
        rule = CloudTrailMultiRegionRule()
        reg_status = {
            "us-east-1": {"status": "ASSESSED", "is_logging": True},
            "eu-west-1": {"status": "ASSESSED", "is_logging": True},
        }
        trail = build_trail_data(is_multi_region=True, regional_status_map=reg_status)
        data = build_collected_data(
            trails=[trail],
            discovery_status="COMPLETE",
            attempted_regions=["us-east-1", "eu-west-1"],
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.successful_checks == 1
        assert summary.status == ScanStatus.COMPLETE


# =============================================================================
# CT-002: CloudTrail Log File Validation Rule Tests
# =============================================================================

class TestCloudTrailLogValidationRule:
    """Tests for CT-002 (CIS 3.2): Log file validation enabled across all trails."""

    def test_ct002_fully_enabled_trail_is_compliant(self):
        """Trail with log_file_validation_enabled=True produces zero findings."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(log_file_validation_enabled=True)
        data = build_collected_data(trails=[trail], discovery_status="COMPLETE")

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.successful_checks == 1
        assert summary.status == ScanStatus.COMPLETE

    def test_ct002_disabled_log_validation_generates_medium_finding(self):
        """Trail with log_file_validation_enabled=False generates a MEDIUM finding with CIS 3.2."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(
            name="validation-disabled-trail",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/validation-disabled-trail",
            log_file_validation_enabled=False,
        )
        data = build_collected_data(trails=[trail], discovery_status="COMPLETE")

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-002"
        assert finding.title == "CloudTrail Log File Validation Disabled"
        assert finding.severity == Severity.MEDIUM
        assert finding.cis_id == "CIS 3.2"
        assert finding.resource_id == "arn:aws:cloudtrail:us-east-1:123456789012:trail/validation-disabled-trail"
        assert finding.evidence["log_file_validation_enabled"] is False
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_ct002_evaluates_stopped_trail(self):
        """Critical Invariant: Stopped trails (is_logging=False) are evaluated and flagged."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(
            name="stopped-trail-validation-disabled",
            is_logging=False,
            log_file_validation_enabled=False,
        )
        data = build_collected_data(trails=[trail], discovery_status="COMPLETE")

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-002"
        assert finding.evidence["is_logging"] is False

    def test_ct002_multiple_trails_independent_evaluation(self):
        """One compliant trail and one non-compliant trail produces exactly 1 finding."""
        rule = CloudTrailLogValidationRule()
        trail_1 = build_trail_data(name="trail-1-enabled", log_file_validation_enabled=True)
        trail_2 = build_trail_data(name="trail-2-disabled", log_file_validation_enabled=False)
        data = build_collected_data(trails=[trail_1, trail_2], discovery_status="COMPLETE")

        findings = rule.evaluate(data)
        assert len(findings) == 1
        assert findings[0].evidence["trail_name"] == "trail-2-disabled"

    def test_ct002_zero_trails_returns_empty_list(self):
        """Empty trail inventory produces zero CT-002 findings."""
        rule = CloudTrailLogValidationRule()
        data = build_collected_data(trails=[], discovery_status="COMPLETE")

        findings = rule.evaluate(data)
        assert findings == []

    # --- D-3 Requirements: Regional Discovery Propagation ---

    def test_ct002_complete_discovery_all_compliant(self):
        """Complete discovery with compliant trails records successful check and COMPLETE status."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(log_file_validation_enabled=True)
        data = build_collected_data(trails=[trail], discovery_status="COMPLETE")

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.successful_checks == 1
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_ct002_partial_discovery_all_compliant_produces_partial_status(self):
        """Partial discovery with all discovered trails compliant produces PARTIAL status and limitation."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(log_file_validation_enabled=True)
        data = build_collected_data(
            trails=[trail],
            discovery_status="PARTIAL",
            failed_regions={"eu-west-1": "AccessDenied"},
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.successful_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("Regional discovery status is PARTIAL" in err for err in summary.errors)
        assert any("coverage remains unassessed" in err for err in summary.errors)

    def test_ct002_failed_discovery_produces_partial_status(self):
        """Failed regional discovery produces PARTIAL status and limitation in ExecutionSummary."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(log_file_validation_enabled=True)
        data = build_collected_data(
            trails=[trail],
            discovery_status="FAILED",
            failed_regions={"us-east-1": "Error", "eu-west-1": "Error"},
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("Regional discovery status is FAILED" in err for err in summary.errors)

    def test_ct002_partial_discovery_with_non_compliant_trail_preserves_finding_and_reports_partial(self):
        """Partial discovery with a non-compliant discovered trail preserves finding and reports PARTIAL completeness."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(
            name="non-compliant-discovered-trail",
            log_file_validation_enabled=False,
        )
        data = build_collected_data(
            trails=[trail],
            discovery_status="PARTIAL",
            failed_regions={"eu-west-1": "AccessDenied"},
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        assert findings[0].rule_id == "CT-002"
        assert findings[0].evidence["trail_name"] == "non-compliant-discovered-trail"
        assert summary.status == ScanStatus.PARTIAL
        assert summary.failed_checks == 1
        assert any("Regional discovery status is PARTIAL" in err for err in summary.errors)

    def test_ct002_complete_discovery_with_non_compliant_trail_preserves_finding(self):
        """Complete discovery with a non-compliant trail preserves existing finding behavior."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(
            name="non-compliant-trail",
            log_file_validation_enabled=False,
        )
        data = build_collected_data(trails=[trail], discovery_status="COMPLETE")

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.COMPLETE


# =============================================================================
# CT-003: CloudTrail CloudWatch Logs Integration Rule Tests
# =============================================================================

class TestCloudTrailCloudWatchRule:
    """Tests for CT-003 (CIS 3.4): CloudWatch Logs integration across all trails."""

    def test_ct003_log_group_and_role_both_configured_is_compliant(self):
        """1. Log group and role both configured produces zero findings and successful check."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn="arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.successful_checks == 1
        assert summary.status == ScanStatus.COMPLETE

    def test_ct003_log_group_missing_role_configured_generates_finding(self):
        """2. Log group missing while role configured generates a finding distinguishing missing log group."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            name="missing-log-group-trail",
            cloudwatch_logs_log_group_arn=None,
            cloudwatch_logs_role_arn="arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-003"
        assert finding.cis_id == "CIS 3.4"
        assert finding.severity == Severity.LOW
        assert finding.evidence["missing_configuration"] == "LOG_GROUP"
        assert "Log Group Not Configured" in finding.title
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_ct003_log_group_configured_role_missing_generates_finding(self):
        """3. Log group configured while role missing generates a finding distinguishing missing delivery role."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            name="missing-role-trail",
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn=None,
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-003"
        assert finding.cis_id == "CIS 3.4"
        assert finding.severity == Severity.LOW
        assert finding.evidence["missing_configuration"] == "ROLE"
        assert "Delivery Role Not Configured" in finding.title
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_ct003_both_fields_missing_generates_finding(self):
        """4. Both log group and role missing generates a finding distinguishing both fields missing."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            name="both-missing-trail",
            cloudwatch_logs_log_group_arn=None,
            cloudwatch_logs_role_arn=None,
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-003"
        assert finding.cis_id == "CIS 3.4"
        assert finding.severity == Severity.LOW
        assert finding.evidence["missing_configuration"] == "BOTH"
        assert "Missing Log Group and Role" in finding.title
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_ct003_delivery_error_produces_diagnostic_limitation_and_partial_status(self):
        """
        5. Delivery error produces a diagnostic limitation and PARTIAL status,
        not a configuration finding by itself, and does not count as a successful check.
        """
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn="arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
            latest_cloudwatch_delivery_error="AccessDenied: The role does not have permission to put events",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        # CIS 3.4 configuration requirement is satisfied
        assert findings == []
        # Diagnostic delivery warning recorded in summary errors
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("operational delivery error" in err for err in summary.errors)

    def test_ct003_delivery_error_preserves_independent_configuration_findings(self):
        """
        Delivery error on configured trail produces PARTIAL status and limitation,
        while an independent configuration finding on an unconfigured trail is preserved.
        """
        rule = CloudTrailCloudWatchRule()
        trail_healthy_with_error = build_trail_data(
            name="trail-with-delivery-error",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-with-delivery-error",
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn="arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
            latest_cloudwatch_delivery_error="AccessDenied: The role does not have permission to put events",
        )
        trail_missing_config = build_trail_data(
            name="trail-missing-role",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-missing-role",
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn=None,
        )
        data = build_collected_data(trails=[trail_healthy_with_error, trail_missing_config])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        # 1. Independent configuration finding for missing role is preserved
        assert len(findings) == 1
        assert findings[0].resource_id == "arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-missing-role"
        assert findings[0].evidence["missing_configuration"] == "ROLE"

        # 2. No finding created solely for the delivery error
        assert not any(f.resource_id == trail_healthy_with_error["trail_arn"] for f in findings)

        # 3. Diagnostic limitation recorded in ExecutionSummary
        assert any("operational delivery error" in err for err in summary.errors)

        # 4. ExecutionSummary status is PARTIAL
        assert summary.status == ScanStatus.PARTIAL

        # 5. Check is not counted as successful (failed_checks is 1)
        assert summary.failed_checks == 1
        assert summary.successful_checks == 0

    def test_ct003_access_denied_operational_status_produces_partial_status(self):
        """6. ACCESS_DENIED operational status produces PARTIAL status and limitation."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn="arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
            regional_status_map={
                "us-east-1": {
                    "inspected_region": "us-east-1",
                    "status": "ACCESS_DENIED",
                    "is_logging": None,
                    "error": "[AccessDenied] Not authorized to GetTrailStatus",
                }
            },
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("could not be verified (ACCESS_DENIED)" in err for err in summary.errors)

    def test_ct003_error_operational_status_produces_partial_status(self):
        """7. ERROR operational status produces PARTIAL status and limitation."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn="arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
            regional_status_map={
                "us-east-1": {
                    "inspected_region": "us-east-1",
                    "status": "ERROR",
                    "is_logging": None,
                    "error": "Connection reset by peer",
                }
            },
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.successful_checks == 0
        assert any("could not be verified (ERROR)" in err for err in summary.errors)

    def test_ct003_configuration_findings_preserved_when_operational_status_incomplete(self):
        """8. Existing configuration findings remain preserved when operational status is incomplete."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            name="broken-trail",
            cloudwatch_logs_log_group_arn=None,
            cloudwatch_logs_role_arn=None,
            regional_status_map={
                "us-east-1": {
                    "inspected_region": "us-east-1",
                    "status": "ACCESS_DENIED",
                    "is_logging": None,
                    "error": "[AccessDenied] Denied",
                }
            },
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        # Finding is preserved
        assert len(findings) == 1
        assert findings[0].rule_id == "CT-003"
        assert findings[0].evidence["missing_configuration"] == "BOTH"
        # Summary captures both failure and operational limitation
        assert summary.status == ScanStatus.PARTIAL
        assert summary.failed_checks == 1
        assert any("could not be verified (ACCESS_DENIED)" in err for err in summary.errors)

    def test_ct003_evaluates_stopped_trail(self):
        """Critical Invariant: Stopped trails missing CloudWatch Logs are evaluated and flagged."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            name="stopped-trail-no-cloudwatch",
            is_logging=False,
            cloudwatch_logs_log_group_arn=None,
            cloudwatch_logs_role_arn=None,
        )
        data = build_collected_data(trails=[trail])

        findings = rule.evaluate(data)
        assert len(findings) == 1
        assert findings[0].evidence["is_logging"] is False

    def test_ct003_zero_trails_returns_empty_list(self):
        """Empty trail inventory produces zero CT-003 findings."""
        rule = CloudTrailCloudWatchRule()
        data = build_collected_data(trails=[])

        findings = rule.evaluate(data)
        assert findings == []


# =============================================================================
# ExecutionSummary Interaction Tests
# =============================================================================

class TestExecutionSummaryInteraction:
    """Verifies that ScanStatus.PARTIAL cannot be incorrectly overwritten back to COMPLETE."""

    def test_execution_summary_partial_status_cannot_be_overwritten_by_add_success(self):
        """If ExecutionSummary is already PARTIAL, evaluating a compliant rule does not reset it to COMPLETE."""
        summary = ExecutionSummary()
        summary.add_failure("Pre-existing upstream failure")
        assert summary.status == ScanStatus.PARTIAL

        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(log_file_validation_enabled=True)
        data = build_collected_data(trails=[trail], discovery_status="COMPLETE")

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        # Check was added, but status remains PARTIAL
        assert summary.successful_checks == 1
        assert summary.failed_checks == 1
        assert summary.status == ScanStatus.PARTIAL

    def test_execution_summary_lifecycle_and_transition_invariants(self):
        """
        Verifies complete status transition invariants:
        1. Starts COMPLETE with zero counters.
        2. add_success() increments total and successful, preserves COMPLETE.
        3. Switching to PARTIAL via limitation or failure is irreversible by add_success().
        4. Counters and errors list remain strictly accurate.
        """
        summary = ExecutionSummary()
        assert summary.status == ScanStatus.COMPLETE
        assert summary.total_checks == 0
        assert summary.successful_checks == 0
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.errors == []

        # Step 1: Successful check
        summary.add_success()
        assert summary.status == ScanStatus.COMPLETE
        assert summary.total_checks == 1
        assert summary.successful_checks == 1

        # Step 2: Failed check switches status to PARTIAL
        summary.add_failure("First failure")
        assert summary.status == ScanStatus.PARTIAL
        assert summary.total_checks == 2
        assert summary.successful_checks == 1
        assert summary.failed_checks == 1
        assert summary.errors == ["First failure"]

        # Step 3: Subsequent successful check CANNOT reset status to COMPLETE
        summary.add_success()
        assert summary.status == ScanStatus.PARTIAL
        assert summary.total_checks == 3
        assert summary.successful_checks == 2
        assert summary.failed_checks == 1

        # Step 4: Subsequent skipped check preserves PARTIAL and updates skipped counter
        summary.add_skipped("Unsupported platform")
        assert summary.status == ScanStatus.PARTIAL
        assert summary.total_checks == 4
        assert summary.successful_checks == 2
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 1
        assert summary.errors == ["First failure", "SKIPPED: Unsupported platform"]



# =============================================================================
# CT-004: CloudTrail KMS Customer-Managed Key Encryption Rule Tests
# =============================================================================

class TestCloudTrailKMSEncryptionRule:
    """Tests for CT-004 (CIS 3.7): KMS customer-managed key encryption across all trails."""

    def test_ct004_customer_managed_enabled_key_is_compliant(self):
        """Trail with enabled Customer-Managed KMS key produces zero findings."""
        rule = CloudTrailKMSEncryptionRule()
        trail = build_trail_data(
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/cmk-uuid",
            kms_status="ASSESSED",
            kms_key_manager="CUSTOMER",
            kms_key_state="Enabled",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.successful_checks == 1

    def test_ct004_no_kms_key_generates_medium_finding(self):
        """Trail without KMS key configured generates a MEDIUM finding with CIS 3.7."""
        rule = CloudTrailKMSEncryptionRule()
        trail = build_trail_data(
            name="unencrypted-trail",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/unencrypted-trail",
            kms_key_id=None,
            kms_status="NOT_CONFIGURED",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "CT-004"
        assert finding.title == "CloudTrail Not Encrypted with Customer-Managed KMS Key"
        assert finding.severity == Severity.MEDIUM
        assert finding.cis_id == "CIS 3.7"
        assert finding.resource_id == "arn:aws:cloudtrail:us-east-1:123456789012:trail/unencrypted-trail"
        assert finding.evidence["kms_key_id"] is None
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_ct004_evaluates_stopped_trail(self):
        """Critical Invariant: Stopped trails lacking KMS encryption are evaluated and flagged."""
        rule = CloudTrailKMSEncryptionRule()
        trail = build_trail_data(
            name="stopped-trail-unencrypted",
            is_logging=False,
            kms_key_id=None,
            kms_status="NOT_CONFIGURED",
        )
        data = build_collected_data(trails=[trail])

        findings = rule.evaluate(data)
        assert len(findings) == 1
        assert findings[0].evidence["is_logging"] is False

    def test_ct004_aws_managed_key_generates_medium_finding(self):
        """Trail using an AWS-managed KMS key generates a finding (CIS 3.7 mandates CMK)."""
        rule = CloudTrailKMSEncryptionRule()
        trail = build_trail_data(
            name="aws-managed-key-trail",
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/aws-managed-uuid",
            kms_status="ASSESSED",
            kms_key_manager="AWS",
            kms_key_state="Enabled",
        )
        data = build_collected_data(trails=[trail])

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.severity == Severity.MEDIUM
        assert "AWS-Managed Key" in finding.title
        assert finding.evidence["key_manager"] == "AWS"

    def test_ct004_disabled_kms_key_generates_medium_finding(self):
        """Customer-managed KMS key in Disabled state generates a finding."""
        rule = CloudTrailKMSEncryptionRule()
        trail = build_trail_data(
            name="disabled-key-trail",
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/cmk-uuid",
            kms_status="ASSESSED",
            kms_key_manager="CUSTOMER",
            kms_key_state="Disabled",
        )
        data = build_collected_data(trails=[trail])

        findings = rule.evaluate(data)
        assert len(findings) == 1
        finding = findings[0]
        assert "Not Enabled" in finding.title
        assert finding.evidence["key_state"] == "Disabled"

    def test_ct004_access_denied_treated_as_limitation_never_unencrypted(self):
        """
        Critical Invariant: kms:DescribeKey AccessDenied is treated as an unassessed limitation.
        Zero non-compliant findings produced; limitation recorded in summary.
        """
        rule = CloudTrailKMSEncryptionRule()
        trail = build_trail_data(
            name="access-denied-kms-trail",
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/restricted-key-id",
            kms_status="ACCESS_DENIED",
            kms_error="[AccessDeniedException] The ciphertext refers to a customer master key that does not exist",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        # Must NEVER report unencrypted
        assert findings == []
        # Must record limitation and mark scan PARTIAL
        assert summary.status == ScanStatus.PARTIAL
        assert any("ACCESS_DENIED" in err for err in summary.errors)
        assert any("Assuming encrypted" in err for err in summary.errors)

    def test_ct004_error_status_treated_as_limitation_never_unencrypted(self):
        """kms:DescribeKey generic Error is treated as limitation, not unencrypted."""
        rule = CloudTrailKMSEncryptionRule()
        trail = build_trail_data(
            name="error-kms-trail",
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/throttled-key-id",
            kms_status="ERROR",
            kms_error="Rate exceeded",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL

    def test_ct004_zero_trails_returns_empty_list(self):
        """Empty trail inventory produces zero CT-004 findings."""
        rule = CloudTrailKMSEncryptionRule()
        data = build_collected_data(trails=[])

        findings = rule.evaluate(data)
        assert findings == []


# =============================================================================
# Stage 3.8.2: CS-AUDIT-01 CloudTrail Execution Accounting Remediation Tests
# =============================================================================


class TestCloudTrailExecutionAccountingRemediation:
    """
    Dedicated regression test suite for CS-AUDIT-01 remediation.

    Verifies that security misconfiguration findings generated by CloudTrail rules
    (CT-002, CT-003, CT-004) do NOT corrupt ExecutionSummary by incrementing failed_checks
    or marking ScanStatus.PARTIAL. Security findings are expected evaluation results,
    not operational failures.
    """

    def test_ct002_non_compliant_trail_preserves_complete_status(self):
        """CT-002: Trail with disabled log validation generates finding while scan status remains COMPLETE."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(
            name="validation-disabled-trail",
            log_file_validation_enabled=False,
        )
        data = build_collected_data(trails=[trail], discovery_status="COMPLETE")

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].rule_id == "CT-002"
        assert summary.status == ScanStatus.COMPLETE
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.errors == []

    def test_ct003_non_compliant_trail_preserves_complete_status(self):
        """CT-003: Trail missing CloudWatch Logs integration generates finding while scan status remains COMPLETE."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            name="missing-cloudwatch-trail",
            cloudwatch_logs_log_group_arn=None,
            cloudwatch_logs_role_arn=None,
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].rule_id == "CT-003"
        assert summary.status == ScanStatus.COMPLETE
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.errors == []

    def test_ct004_non_compliant_trail_preserves_complete_status(self):
        """CT-004: Trail lacking customer-managed KMS key generates finding while scan status remains COMPLETE."""
        rule = CloudTrailKMSEncryptionRule()
        trail = build_trail_data(
            name="unencrypted-kms-trail",
            kms_key_id=None,
            kms_status="NOT_CONFIGURED",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].rule_id == "CT-004"
        assert summary.status == ScanStatus.COMPLETE
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.errors == []

    def test_ct002_incomplete_discovery_records_failure_and_partial_status(self):
        """CT-002: Incomplete regional discovery sets PARTIAL status and increments failed_checks."""
        rule = CloudTrailLogValidationRule()
        trail = build_trail_data(
            name="discovered-trail",
            log_file_validation_enabled=False,
        )
        data = build_collected_data(
            trails=[trail],
            discovery_status="PARTIAL",
            failed_regions={"eu-west-1": "AccessDenied"},
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert summary.status == ScanStatus.PARTIAL
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert any("Regional discovery status is PARTIAL" in err for err in summary.errors)

    def test_ct003_operational_delivery_error_records_failure_and_partial_status(self):
        """CT-003: Delivery error on configured trail sets PARTIAL status and increments failed_checks."""
        rule = CloudTrailCloudWatchRule()
        trail = build_trail_data(
            name="delivery-error-trail",
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn="arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
            latest_cloudwatch_delivery_error="AccessDenied: The role does not have permission",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert any("operational delivery error" in err for err in summary.errors)

    def test_ct004_kms_access_denied_records_failure_and_partial_status(self):
        """CT-004: KMS AccessDenied sets PARTIAL status, increments failed_checks, zero findings."""
        rule = CloudTrailKMSEncryptionRule()
        trail = build_trail_data(
            name="kms-denied-trail",
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/uuid",
            kms_status="ACCESS_DENIED",
            kms_error="AccessDeniedException",
        )
        data = build_collected_data(trails=[trail])

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert any("ACCESS_DENIED" in err for err in summary.errors)

    def test_cloudtrail_cli_scan_exit_code_zero_with_findings_default(self, monkeypatch, capsys):
        """CLI: CloudTrail scan with security findings exits 0 when --fail-on-findings is omitted."""
        mock_id = CallerIdentity(
            account_id="123456789012",
            arn="arn:aws:iam::123456789012:user/auditor",
            user_id="AIDAI123456789012",
        )
        trail = build_trail_data(
            name="non-compliant-trail",
            log_file_validation_enabled=False,
            cloudwatch_logs_log_group_arn=None,
            cloudwatch_logs_role_arn=None,
            kms_key_id=None,
            kms_status="NOT_CONFIGURED",
        )
        cloudtrail_data = build_collected_data(
            trails=[trail],
            discovery_status="COMPLETE",
            attempted_regions=["us-east-1"],
            successful_regions=["us-east-1"],
            failed_regions={},
        )

        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_id)
        monkeypatch.setattr("cloudsentinel.cli.CloudTrailCollector.collect", lambda self, **k: cloudtrail_data)

        ret = main(["scan", "--domain", "cloudtrail"])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()
        assert "Scan Status  : COMPLETE" in captured.out
        assert "DETAILED FINDINGS:" in captured.out
        assert "Failed: 0" in captured.out

    def test_cloudtrail_cli_scan_exit_code_one_with_fail_on_findings(self, monkeypatch, capsys):
        """CLI: CloudTrail scan with security findings exits 1 when --fail-on-findings is passed."""
        mock_id = CallerIdentity(
            account_id="123456789012",
            arn="arn:aws:iam::123456789012:user/auditor",
            user_id="AIDAI123456789012",
        )
        trail = build_trail_data(
            name="non-compliant-trail",
            log_file_validation_enabled=False,
            cloudwatch_logs_log_group_arn=None,
            cloudwatch_logs_role_arn=None,
            kms_key_id=None,
            kms_status="NOT_CONFIGURED",
        )
        cloudtrail_data = build_collected_data(
            trails=[trail],
            discovery_status="COMPLETE",
            attempted_regions=["us-east-1"],
            successful_regions=["us-east-1"],
            failed_regions={},
        )

        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_id)
        monkeypatch.setattr("cloudsentinel.cli.CloudTrailCollector.collect", lambda self, **k: cloudtrail_data)

        ret = main(["scan", "--domain", "cloudtrail", "--fail-on-findings"])
        assert ret == EXIT_SECURITY_FINDINGS
        captured = capsys.readouterr()
        assert "Scan Status  : COMPLETE" in captured.out
        assert "DETAILED FINDINGS:" in captured.out

    def test_cloudtrail_cli_scan_exit_code_two_on_operational_limitation(self, monkeypatch, capsys):
        """CLI: CloudTrail scan with operational/discovery failure exits 2 (PARTIAL)."""
        mock_id = CallerIdentity(
            account_id="123456789012",
            arn="arn:aws:iam::123456789012:user/auditor",
            user_id="AIDAI123456789012",
        )
        trail = build_trail_data(
            name="test-trail",
            log_file_validation_enabled=True,
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn="arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/cmk-uuid",
            kms_status="ASSESSED",
            kms_key_manager="CUSTOMER",
            kms_key_state="Enabled",
        )
        cloudtrail_data = build_collected_data(
            trails=[trail],
            discovery_status="PARTIAL",
            failed_regions={"eu-west-1": "AccessDenied"},
        )

        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_id)
        monkeypatch.setattr("cloudsentinel.cli.CloudTrailCollector.collect", lambda self, **k: cloudtrail_data)

        ret = main(["scan", "--domain", "cloudtrail"])
        assert ret == EXIT_PARTIAL_SCAN
        captured = capsys.readouterr()
        assert "Scan Status  : PARTIAL" in captured.out
        assert "SCAN WARNINGS / ERRORS:" in captured.out

    def test_ct002_multiple_trails_mixed_compliance_accounting(self):
        """CT-002: Mixed compliant and non-compliant trails evaluate cleanly with single check accounted."""
        rule = CloudTrailLogValidationRule()
        trail_compliant = build_trail_data(
            name="trail-compliant",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-compliant",
            log_file_validation_enabled=True,
        )
        trail_non_compliant = build_trail_data(
            name="trail-non-compliant",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-non-compliant",
            log_file_validation_enabled=False,
        )
        data = build_collected_data(
            trails=[trail_compliant, trail_non_compliant],
            discovery_status="COMPLETE",
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].rule_id == "CT-002"
        assert findings[0].resource_id == "arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-non-compliant"
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_ct002_multiple_non_compliant_trails_accounting(self):
        """CT-002: Multiple non-compliant trails generate multiple findings without double-incrementing counters."""
        rule = CloudTrailLogValidationRule()
        trail_nc1 = build_trail_data(
            name="trail-nc-1",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-nc-1",
            log_file_validation_enabled=False,
        )
        trail_nc2 = build_trail_data(
            name="trail-nc-2",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-nc-2",
            log_file_validation_enabled=False,
        )
        trail_nc3 = build_trail_data(
            name="trail-nc-3",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-nc-3",
            log_file_validation_enabled=False,
        )
        data = build_collected_data(
            trails=[trail_nc1, trail_nc2, trail_nc3],
            discovery_status="COMPLETE",
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 3
        assert {f.resource_id for f in findings} == {
            "arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-nc-1",
            "arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-nc-2",
            "arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-nc-3",
        }
        assert all(f.rule_id == "CT-002" for f in findings)
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_ct003_multiple_trails_mixed_compliance_accounting(self):
        """CT-003: Mixed compliant and non-compliant trails evaluate cleanly with single check accounted."""
        rule = CloudTrailCloudWatchRule()
        trail_compliant = build_trail_data(
            name="trail-cw-compliant",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-cw-compliant",
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn="arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
        )
        trail_non_compliant = build_trail_data(
            name="trail-cw-missing-role",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-cw-missing-role",
            cloudwatch_logs_log_group_arn="arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
            cloudwatch_logs_role_arn=None,
        )
        data = build_collected_data(
            trails=[trail_compliant, trail_non_compliant],
            discovery_status="COMPLETE",
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].rule_id == "CT-003"
        assert findings[0].resource_id == "arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-cw-missing-role"
        assert findings[0].evidence["missing_configuration"] == "ROLE"
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_ct004_multiple_trails_mixed_compliance_accounting(self):
        """CT-004: Mixed compliant and non-compliant trails evaluate cleanly with single check accounted."""
        rule = CloudTrailKMSEncryptionRule()
        trail_compliant = build_trail_data(
            name="trail-kms-compliant",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-kms-compliant",
            kms_key_id="arn:aws:kms:us-east-1:123456789012:key/cmk-uuid",
            kms_status="ASSESSED",
            kms_key_manager="CUSTOMER",
            kms_key_state="Enabled",
        )
        trail_non_compliant = build_trail_data(
            name="trail-kms-unencrypted",
            trail_arn="arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-kms-unencrypted",
            kms_key_id=None,
            kms_status="NOT_CONFIGURED",
        )
        data = build_collected_data(
            trails=[trail_compliant, trail_non_compliant],
            discovery_status="COMPLETE",
        )

        summary = ExecutionSummary()
        findings = rule.evaluate(data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].rule_id == "CT-004"
        assert findings[0].resource_id == "arn:aws:cloudtrail:us-east-1:123456789012:trail/trail-kms-unencrypted"
        assert findings[0].evidence["kms_key_id"] is None
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []
