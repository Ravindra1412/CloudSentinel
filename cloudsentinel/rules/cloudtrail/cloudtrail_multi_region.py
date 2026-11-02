"""
CT-001: AWS CloudTrail Multi-Region Assessment Rule (CIS AWS Foundations Benchmark v1.4.0 Control 3.1).

Evaluates whether AWS CloudTrail is configured with at least one multi-Region trail
actively recording both Read and Write management events across 100% of enabled regions.

Three-State Individual Trail Qualification:
- QUALIFIED: Conclusive proof across 100% of enabled regions:
    1. IsMultiRegionTrail == True.
    2. Complete Read & Write management-event coverage without exclusions.
    3. Regional discovery is COMPLETE.
    4. Active logging (IsLogging=True) confirmed in 100% of enabled regions.
    5. Zero regional status errors or permission denials.
- DISQUALIFIED: Conclusively fails CIS 3.1 regardless of discovery completeness:
    1. IsMultiRegionTrail == False (single-Region trail).
    2. Confirmed stopped logging (IsLogging=False) in any inspected region.
    3. Confirmed incomplete management-event coverage (e.g. ReadOnly, WriteOnly, or excluded sources).
- INDETERMINATE: Incomplete or inaccessible evidence without confirmed failure:
    1. Regional discovery is PARTIAL or FAILED (candidate appears healthy in inspected regions,
       but active logging in 100% of enabled regions is unproven).
    2. Any required regional status inspection returned ACCESS_DENIED, ERROR, or is_logging is None.
    3. Event selectors are ambiguous, unparseable, or could not be retrieved.

Account-Level Aggregation (9 Scenarios):
1. COMPLETE discovery + Only single-Region trails -> NON_COMPLIANT.
2. COMPLETE discovery + 0 trails found -> NON_COMPLIANT.
3. COMPLETE discovery + Trail A DISQUALIFIED (stopped) + Trail B QUALIFIED -> COMPLIANT.
4. COMPLETE discovery + Trail A DISQUALIFIED (excluded sources) + Trail B QUALIFIED -> COMPLIANT.
5. COMPLETE discovery + All candidate multi-Region trails DISQUALIFIED -> NON_COMPLIANT.
6. PARTIAL/FAILED discovery + 0 trails found -> INDETERMINATE (never infer absence).
7. PARTIAL/FAILED discovery + Trail A DISQUALIFIED + Trail B INDETERMINATE -> INDETERMINATE.
8. PARTIAL/FAILED discovery + Trail A healthy in inspected regions -> INDETERMINATE.
9. PARTIAL/FAILED discovery + All discovered candidates DISQUALIFIED -> INDETERMINATE.
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class TrailQualificationState(str, Enum):
    """Evaluation state of an individual candidate trail for CIS 3.1."""
    QUALIFIED = "QUALIFIED"
    DISQUALIFIED = "DISQUALIFIED"
    INDETERMINATE = "INDETERMINATE"


class CloudTrailMultiRegionRule(BaseRule):
    """
    Evaluates account-level CIS 3.1 compliance: at least one multi-Region CloudTrail
    with active Read and Write management logging across all enabled regions.
    """

    rule_id = "CT-001"
    title = "CloudTrail Not Enabled in All Regions with Active Read/Write Management Logging"
    service = "cloudtrail"
    severity = Severity.HIGH
    cis_id = "CIS 3.1"
    description = (
        "AWS CloudTrail is not configured with at least one multi-Region trail actively logging "
        "both Read and Write management events across all enabled AWS regions. Without multi-Region "
        "management logging, unauthorized actions or security incidents occurring in unmonitored "
        "regions will not be recorded in audit trails."
    )
    remediation = (
        "Ensure at least one multi-Region CloudTrail trail exists with active logging in all regions "
        "and management events configured for Read and Write without exclusion. Run: "
        "'aws cloudtrail update-trail --name <TRAIL_NAME> --is-multi-region-trail' and "
        "'aws cloudtrail start-logging --name <TRAIL_NAME>'"
    )

    def _classify_trail(
        self,
        trail: dict[str, Any],
        regional_discovery: dict[str, Any],
    ) -> tuple[TrailQualificationState, str, dict[str, Any]]:
        """
        Evaluate an individual candidate trail against CIS 3.1 qualification criteria.

        Args:
            trail: Canonical trail configuration dictionary.
            regional_discovery: Regional discovery status metadata.

        Returns:
            Tuple of (QualificationState, classification reason, diagnostic details dict).
        """
        trail_name = trail.get("name", "Unknown")
        trail_arn = trail.get("trail_arn", "Unknown")
        is_multi_region = bool(trail.get("is_multi_region", False))
        regional_status = trail.get("regional_status") or {}
        event_selectors = trail.get("event_selectors") or {}

        discovery_status = regional_discovery.get("status", "COMPLETE")
        attempted_regions = regional_discovery.get("attempted_regions") or []

        details: dict[str, Any] = {
            "name": trail_name,
            "trail_arn": trail_arn,
            "home_region": trail.get("home_region"),
            "is_multi_region": is_multi_region,
            "selector_type": event_selectors.get("selector_type"),
            "read_write_type": event_selectors.get("read_write_type"),
            "has_excluded_sources": event_selectors.get("has_excluded_sources"),
        }

        # --- Check 1: Confirmed Disqualification Criteria ---

        # 1A. Single-Region trail: cannot satisfy multi-Region requirement
        if not is_multi_region:
            reason = "Trail is single-Region only; CIS 3.1 requires a multi-Region trail."
            details["disqualification_reason"] = reason
            return TrailQualificationState.DISQUALIFIED, reason, details

        # 1B. Confirmed stopped logging in any inspected region
        # Note: Inaccessible regions (status ACCESS_DENIED or ERROR) have is_logging=None,
        # which does NOT match is_logging is False.
        for reg, st in regional_status.items():
            if st.get("status") == "ASSESSED" and st.get("is_logging") is False:
                reason = f"Confirmed stopped logging (IsLogging=False) in region '{reg}'."
                details["disqualification_reason"] = reason
                details["stopped_region"] = reg
                return TrailQualificationState.DISQUALIFIED, reason, details

        # 1C. Confirmed incomplete management-event coverage
        # Evaluated when selectors are assessed without ambiguity/indeterminate flags
        if event_selectors.get("status") == "ASSESSED" and not event_selectors.get("is_indeterminate", False):
            if not event_selectors.get("includes_management_events", False):
                reason = "Event selectors do not include management events."
                details["disqualification_reason"] = reason
                return TrailQualificationState.DISQUALIFIED, reason, details

            rw_type = event_selectors.get("read_write_type")
            if rw_type in ("ReadOnly", "WriteOnly", "None"):
                reason = f"Management event coverage is restricted to '{rw_type}'; CIS 3.1 requires both Read and Write."
                details["disqualification_reason"] = reason
                return TrailQualificationState.DISQUALIFIED, reason, details

            if event_selectors.get("has_excluded_sources", False):
                excluded = event_selectors.get("excluded_sources", [])
                reason = f"Management event coverage excludes event sources: {excluded}; CIS 3.1 requires full management logging without exclusion."
                details["disqualification_reason"] = reason
                details["excluded_sources"] = excluded
                return TrailQualificationState.DISQUALIFIED, reason, details

        # --- Check 2: Conclusive Qualification Criteria ---
        # A candidate is QUALIFIED if and only if:
        # 1. Multi-region == True
        # 2. Selectors assessed as Read/Write All without exclusion and not indeterminate
        # 3. Regional discovery was COMPLETE
        # 4. Active logging confirmed in 100% of enabled regions
        # 5. Zero regional status errors or permission denials
        selectors_valid = (
            event_selectors.get("status") == "ASSESSED"
            and not event_selectors.get("is_indeterminate", False)
            and event_selectors.get("includes_management_events", False)
            and event_selectors.get("read_write_type") == "All"
            and not event_selectors.get("has_excluded_sources", False)
        )

        discovery_complete = (discovery_status == "COMPLETE" and len(attempted_regions) > 0)

        # Check regional logging coverage across attempted regions
        all_regions_assessed_and_logging = True
        if not attempted_regions:
            all_regions_assessed_and_logging = False
        else:
            for reg in attempted_regions:
                reg_st = regional_status.get(reg)
                if not reg_st or reg_st.get("status") != "ASSESSED" or reg_st.get("is_logging") is not True:
                    all_regions_assessed_and_logging = False
                    break

        if selectors_valid and discovery_complete and all_regions_assessed_and_logging:
            reason = "Conclusively qualified: multi-Region trail with confirmed active Read/Write management logging across all enabled regions."
            return TrailQualificationState.QUALIFIED, reason, details

        # --- Check 3: Indeterminate Criteria ---
        # Candidate cannot qualify, but no confirmed failure occurred
        if not discovery_complete:
            reason = f"Regional discovery is {discovery_status}; active logging in 100% of enabled regions cannot be conclusively verified."
        elif event_selectors.get("status") in ("ACCESS_DENIED", "ERROR") or event_selectors.get("is_indeterminate", False):
            reason = (
                f"Event selectors could not be conclusively validated: "
                f"status='{event_selectors.get('status')}', is_indeterminate={event_selectors.get('is_indeterminate')}."
            )
        elif not all_regions_assessed_and_logging:
            inaccessible_regions = [
                reg for reg, st in regional_status.items()
                if st.get("status") in ("ACCESS_DENIED", "ERROR") or st.get("is_logging") is None
            ]
            if inaccessible_regions:
                reason = f"Regional status inspection encountered permission or client errors in regions: {inaccessible_regions}."
            else:
                reason = "Active logging could not be verified in all enabled regions."
        else:
            reason = "Trail qualification could not be established conclusively."

        details["indeterminate_reason"] = reason
        return TrailQualificationState.INDETERMINATE, reason, details

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate account-level CIS 3.1 compliance across canonical trails and discovery metadata.

        Args:
            collected_data: Dict returned by CloudTrailCollector containing:
                - 'account_id': 12-digit AWS account ID
                - 'account_arn': Canonical root ARN (arn:<partition>:iam::<account_id>:root)
                - 'regional_discovery': Regional discovery metadata and completeness
                - 'trails': Canonical list of collected trail dictionaries
            execution_summary: Optional ExecutionSummary tracking check execution stats and partial status.

        Returns:
            List of Finding objects:
            - Empty list [] if account is COMPLIANT.
            - [Finding] with Severity.HIGH if account is NON_COMPLIANT.
            - [Finding] with Severity.MEDIUM if account is INDETERMINATE (and updates execution_summary).
        """
        account_id = collected_data.get("account_id", "unknown")
        account_arn = collected_data.get("account_arn") or f"arn:aws:iam::{account_id}:root"
        regional_discovery = collected_data.get("regional_discovery") or {}
        discovery_status = regional_discovery.get("status", "COMPLETE")
        trails = collected_data.get("trails") or []

        # 1. Classify each candidate trail
        candidate_evaluations: list[dict[str, Any]] = []
        qualified_candidates: list[dict[str, Any]] = []
        disqualified_candidates: list[dict[str, Any]] = []
        indeterminate_candidates: list[dict[str, Any]] = []

        for trail in trails:
            state, reason, details = self._classify_trail(trail, regional_discovery)
            eval_record = {
                "name": details.get("name"),
                "trail_arn": details.get("trail_arn"),
                "home_region": details.get("home_region"),
                "is_multi_region": details.get("is_multi_region"),
                "state": state.value,
                "reason": reason,
                "details": details,
            }
            candidate_evaluations.append(eval_record)

            if state == TrailQualificationState.QUALIFIED:
                qualified_candidates.append(eval_record)
            elif state == TrailQualificationState.DISQUALIFIED:
                disqualified_candidates.append(eval_record)
            else:
                indeterminate_candidates.append(eval_record)

        multi_region_trails = [
            c for c in candidate_evaluations if c.get("is_multi_region", False)
        ]

        # 2. Account-Level Aggregation Logic

        # --- Rule A: At least one QUALIFIED candidate satisfies the account requirement ---
        # Because candidate qualification strictly requires COMPLETE discovery,
        # having a QUALIFIED candidate implies COMPLETE discovery.
        if qualified_candidates:
            if execution_summary is not None:
                execution_summary.add_success()
            return []

        # --- Rule B: Regional discovery is COMPLETE, but 0 candidates QUALIFIED ---
        if discovery_status == "COMPLETE":
            # If any candidate is INDETERMINATE (e.g. AccessDenied on selectors during complete discovery),
            # we cannot prove non-compliance: the account result is INDETERMINATE.
            if indeterminate_candidates:
                limitation_msg = (
                    "Complete regional discovery was performed, but one or more candidate trails could not "
                    "be conclusively verified due to permission or API limitations."
                )
                if execution_summary is not None:
                    execution_summary.add_failure(f"CT-001: {limitation_msg}")

                return [
                    self.build_finding(
                        resource_id=account_arn,
                        title_override="CloudTrail Multi-Region Assessment Indeterminate Due to Inaccessible Trail Evidence",
                        severity_override=Severity.MEDIUM,
                        description_override=(
                            "CloudTrail multi-Region posture is indeterminate. Although regional discovery was complete, "
                            "inaccessible configuration or permissions prevented determining whether an existing trail qualifies."
                        ),
                        evidence={
                            "account_status": "INDETERMINATE",
                            "regional_discovery": regional_discovery,
                            "total_trails_discovered": len(trails),
                            "multi_region_trails_count": len(multi_region_trails),
                            "qualified_trails_count": len(qualified_candidates),
                            "disqualified_trails_count": len(disqualified_candidates),
                            "indeterminate_trails_count": len(indeterminate_candidates),
                            "evaluated_candidates": candidate_evaluations,
                            "assessment_limitation": limitation_msg,
                        },
                        remediation_override=(
                            "Ensure the audit identity has sufficient permissions ('cloudtrail:GetTrailStatus', "
                            "'cloudtrail:GetEventSelectors') to assess all candidate trails."
                        ),
                    )
                ]

            # Complete discovery + 0 qualified + 0 indeterminate -> NON_COMPLIANT
            if not trails:
                details_msg = "Complete regional discovery confirmed that zero CloudTrail trails exist account-wide."
            elif not multi_region_trails:
                details_msg = (
                    "Complete regional discovery confirmed that only single-Region trails exist in the account. "
                    "CIS 3.1 requires at least one multi-Region trail."
                )
            else:
                details_msg = (
                    f"Complete regional discovery confirmed that all {len(multi_region_trails)} multi-Region "
                    "candidate trail(s) fail CIS 3.1 requirements (logging stopped or incomplete management event selectors)."
                )

            return [
                self.build_finding(
                    resource_id=account_arn,
                    title_override="CloudTrail Not Enabled in All Regions with Active Read/Write Management Logging",
                    severity_override=Severity.HIGH,
                    evidence={
                        "account_status": "NON_COMPLIANT",
                        "regional_discovery": regional_discovery,
                        "total_trails_discovered": len(trails),
                        "multi_region_trails_count": len(multi_region_trails),
                        "qualified_trails_count": len(qualified_candidates),
                        "disqualified_trails_count": len(disqualified_candidates),
                        "indeterminate_trails_count": len(indeterminate_candidates),
                        "evaluated_candidates": candidate_evaluations,
                        "details": details_msg,
                    },
                )
            ]

        # --- Rule C: Regional discovery is PARTIAL or FAILED ---
        # Critical Invariant: Incomplete discovery can NEVER establish account-wide compliance or absence.
        # Even if all discovered candidates are DISQUALIFIED, an uninspected region might host another qualifying trail.
        limitation_msg = (
            f"Regional discovery is {discovery_status} "
            f"(attempted: {len(regional_discovery.get('attempted_regions', []))}, "
            f"successful: {len(regional_discovery.get('successful_regions', []))}, "
            f"failed: {len(regional_discovery.get('failed_regions', []))}). "
            "Account-wide CloudTrail posture cannot be conclusively established without complete regional discovery."
        )

        if execution_summary is not None:
            failure_msg = f"CT-001: CloudTrail multi-Region assessment is INDETERMINATE: {limitation_msg}"
            if failure_msg not in execution_summary.errors:
                execution_summary.add_failure(failure_msg)

        return [
            self.build_finding(
                resource_id=account_arn,
                title_override="CloudTrail Multi-Region Assessment Indeterminate Due to Incomplete Regional Discovery",
                severity_override=Severity.MEDIUM,
                description_override=(
                    "CloudTrail multi-Region compliance cannot be conclusively established because regional discovery "
                    "was incomplete or encountered errors. Uninspected regions may host additional trails."
                ),
                evidence={
                    "account_status": "INDETERMINATE",
                    "regional_discovery": regional_discovery,
                    "total_trails_discovered": len(trails),
                    "multi_region_trails_count": len(multi_region_trails),
                    "qualified_trails_count": len(qualified_candidates),
                    "disqualified_trails_count": len(disqualified_candidates),
                    "indeterminate_trails_count": len(indeterminate_candidates),
                    "evaluated_candidates": candidate_evaluations,
                    "assessment_limitation": limitation_msg,
                },
                remediation_override=(
                    "Ensure the audit identity has 'ec2:DescribeRegions' and 'cloudtrail:DescribeTrails' permissions "
                    "across all enabled AWS regions to allow complete posture assessment."
                ),
            )
        ]
