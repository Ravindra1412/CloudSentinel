"""
CT-003: CloudTrail CloudWatch Logs Integration Rule (CIS AWS Foundations Benchmark v1.4.0 Control 3.4).

Evaluates whether CloudTrail trails are integrated with an Amazon CloudWatch Logs log group.
Both CloudWatchLogsLogGroupArn and CloudWatchLogsRoleArn are required for CloudTrail to assume
the IAM role and stream audit events to CloudWatch Logs.

Operational Delivery Health:
    Captures any recorded LatestCloudWatchLogsDeliveryError or inaccessible operational status
    (ACCESS_DENIED, ERROR) as operational diagnostic limitations in ExecutionSummary,
    preserving the distinction between formal CIS configuration compliance and runtime delivery health.
"""

from __future__ import annotations

from typing import Any

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class CloudTrailCloudWatchRule(BaseRule):
    """
    Evaluates CIS 3.4 compliance: CloudTrail trails must be configured to deliver
    log events to an Amazon CloudWatch Logs log group with a valid delivery role.
    """

    rule_id = "CT-003"
    title = "CloudTrail CloudWatch Logs Integration Disabled"
    service = "cloudtrail"
    severity = Severity.LOW
    cis_id = "CIS 3.4"
    description = (
        "CloudTrail is not configured to deliver log events to an Amazon CloudWatch Logs log group. "
        "Sending CloudTrail logs to CloudWatch Logs enables real-time monitoring, security metric filters, "
        "and automated alerting on critical administrative and security events. Both a target log group ARN "
        "and an IAM delivery role ARN are required."
    )
    remediation = (
        "Configure CloudWatch Logs integration for the trail via AWS CLI: "
        "aws cloudtrail update-trail --name <TRAIL_NAME> "
        "--cloud-watch-logs-log-group-arn <LOG_GROUP_ARN> --cloud-watch-logs-role-arn <ROLE_ARN>"
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate CloudWatch Logs integration across all collected trails.

        Args:
            collected_data: Dict returned by CloudTrailCollector containing 'trails'.
            execution_summary: Optional ExecutionSummary tracking check execution stats and limitations.

        Returns:
            List of Finding objects for any trails lacking CloudWatch Logs integration.
        """
        findings: list[Finding] = []
        trails = collected_data.get("trails") or []
        has_operational_limitation = False

        for trail in trails:
            trail_name = trail.get("name", "Unknown")
            trail_arn = trail.get("trail_arn") or f"arn:aws:cloudtrail:::trail/{trail_name}"
            log_group_arn = trail.get("cloudwatch_logs_log_group_arn")
            role_arn = trail.get("cloudwatch_logs_role_arn")
            status_info = trail.get("status") or {}
            trail_status = status_info.get("status")

            has_log_group = bool(log_group_arn and str(log_group_arn).strip())
            has_role = bool(role_arn and str(role_arn).strip())

            # 1. Configuration Check (CIS 3.4): Both log group ARN and role ARN are required
            if not has_log_group or not has_role:
                if not has_log_group and not has_role:
                    missing_component = "BOTH"
                    title_override = "CloudTrail CloudWatch Logs Integration Disabled (Missing Log Group and Role)"
                    details_msg = (
                        f"Trail '{trail_name}' has neither a CloudWatch Logs log group nor an IAM role configured. "
                        "Both components are required for CloudTrail to deliver audit events to CloudWatch Logs."
                    )
                elif not has_log_group:
                    missing_component = "LOG_GROUP"
                    title_override = "CloudTrail CloudWatch Logs Log Group Not Configured"
                    details_msg = (
                        f"Trail '{trail_name}' does not have a CloudWatch Logs log group configured. "
                        "Real-time log metric filters and alarms cannot be triggered."
                    )
                else:
                    missing_component = "ROLE"
                    title_override = "CloudTrail CloudWatch Logs Delivery Role Not Configured"
                    details_msg = (
                        f"Trail '{trail_name}' has a CloudWatch Logs log group configured but is missing the required "
                        "IAM role ARN ('CloudWatchLogsRoleArn') for event delivery permissions."
                    )

                findings.append(
                    self.build_finding(
                        resource_id=trail_arn,
                        title_override=title_override,
                        evidence={
                            "trail_name": trail_name,
                            "trail_arn": trail_arn,
                            "home_region": trail.get("home_region"),
                            "is_multi_region": trail.get("is_multi_region"),
                            "cloudwatch_logs_configured": False,
                            "missing_configuration": missing_component,
                            "cloudwatch_logs_log_group_arn": log_group_arn if has_log_group else None,
                            "cloudwatch_logs_role_arn": role_arn if has_role else None,
                            "is_logging": status_info.get("is_logging"),
                            "trail_status": trail_status,
                            "details": details_msg,
                        },
                        remediation_override=(
                            f"Configure CloudWatch Logs delivery on '{trail_name}' via AWS CLI: "
                            f"aws cloudtrail update-trail --name {trail_name} "
                            f"--cloud-watch-logs-log-group-arn <LOG_GROUP_ARN> "
                            f"--cloud-watch-logs-role-arn <ROLE_ARN>"
                        ),
                    )
                )

            # 2. Operational Delivery Health & Assessment Completeness Check
            cw_delivery_err = status_info.get("latest_cloudwatch_delivery_error")
            if cw_delivery_err and execution_summary is not None:
                has_operational_limitation = True
                diag_msg = (
                    f"CT-003: Trail '{trail_name}' recorded a CloudWatch Logs operational delivery error: {cw_delivery_err}"
                )
                if diag_msg not in execution_summary.errors:
                    execution_summary.errors.append(diag_msg)
                execution_summary.status = ScanStatus.PARTIAL

            if trail_status in ("ACCESS_DENIED", "ERROR") and execution_summary is not None:
                has_operational_limitation = True
                status_err = status_info.get("error") or trail_status
                limitation_msg = (
                    f"CT-003: Operational status for trail '{trail_name}' could not be verified ({trail_status}): {status_err}"
                )
                if limitation_msg not in execution_summary.errors:
                    execution_summary.errors.append(limitation_msg)
                execution_summary.status = ScanStatus.PARTIAL

        if execution_summary is not None:
            if findings:
                execution_summary.add_failure(
                    f"CT-003: Found {len(findings)} trail(s) without complete CloudWatch Logs integration."
                )
            elif not has_operational_limitation:
                execution_summary.add_success()

        return findings

