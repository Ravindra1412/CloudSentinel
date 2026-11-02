"""Common validation helpers for CloudSentinel Network Security Group rules."""

from __future__ import annotations

from typing import Any

from cloudsentinel.models.summary import ExecutionSummary, ScanStatus


def validate_security_groups_evidence(
    rule_id: str,
    collected_data: Any,
    execution_summary: ExecutionSummary | None = None,
) -> tuple[bool, list[dict[str, Any]], str]:
    """
    Validates collected Security Group evidence with strict fail-closed and partial handling.

    Policy: Evaluate available evidence without falsely claiming complete coverage.

    1. Missing or Malformed Evidence (Fail-Closed):
       - collected_data is missing, None, or not a dict.
       - category_status is absent, None, or not a dict.
       - 'security_groups' status key is missing from category_status.
       - 'security_groups' list is missing, None, or not a list.
       - Status is ERROR or ACCESS_DENIED.
       - Status is PARTIAL but security_groups list is empty (no usable resources).
       -> Inhibit evaluation (return False, []).
       -> Mark execution_summary.status = ScanStatus.PARTIAL.
       -> Add diagnostic error to execution_summary.errors.
       -> Do NOT call add_success().

    2. Usable Partial Evidence (Evaluate Available Evidence):
       - Status is explicitly 'PARTIAL'.
       - security_groups is a valid list containing >= 1 resources.
       -> Allow evaluation (return True, security_groups, region).
       -> Ensure execution_summary.status remains ScanStatus.PARTIAL.
       -> Record a diagnostic explaining that assessment used partial evidence.

    3. Complete Evidence:
       - Status is explicitly 'COMPLETE'.
       - security_groups is a valid list.
       -> Allow evaluation (return True, security_groups, region).
       -> Preserves existing behavior.

    Args:
        rule_id: ID of the evaluating rule (e.g., 'NET-001').
        collected_data: Dict returned by NetworkCollector.
        execution_summary: Optional ExecutionSummary tracking check execution stats and status.

    Returns:
        tuple of (is_valid, security_groups_list, assessed_region).
    """
    if not isinstance(collected_data, dict):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Collected data is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    category_status = collected_data.get("category_status")
    if not isinstance(category_status, dict):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Category status metadata is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    if "security_groups" not in category_status:
        if execution_summary is not None:
            err_msg = f"{rule_id}: 'security_groups' category status key is missing."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    sg_status = category_status.get("security_groups")

    raw_sgs = collected_data.get("security_groups")
    if not isinstance(raw_sgs, list):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Security Group list is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    regional_scope = collected_data.get("regional_scope")
    region = "unknown"
    if isinstance(regional_scope, dict):
        region = str(regional_scope.get("assessed_region") or "unknown")

    # COMPLETE status: Full valid evidence
    if sg_status == "COMPLETE":
        return True, raw_sgs, region

    # PARTIAL status: Evaluate only if valid, non-empty resources exist
    if sg_status == "PARTIAL":
        if len(raw_sgs) > 0:
            if execution_summary is not None:
                execution_summary.status = ScanStatus.PARTIAL
                diag_msg = f"{rule_id}: Evaluated partial Security Group evidence; assessment inventory may be incomplete."
                if diag_msg not in execution_summary.errors:
                    execution_summary.errors.append(diag_msg)
            return True, raw_sgs, region
        else:
            # PARTIAL with empty resource list -> fail closed (no usable evidence)
            if execution_summary is not None:
                err_msg = f"{rule_id}: Security Group collection was PARTIAL but contained no usable resources."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
            return False, [], region

    # Any other status (ERROR, ACCESS_DENIED, INCOMPLETE, etc.) -> Fail closed
    if execution_summary is not None:
        err_msg = f"{rule_id}: Security Group data was inaccessible or incomplete ({sg_status})."
        if err_msg not in execution_summary.errors:
            execution_summary.errors.append(err_msg)
        execution_summary.status = ScanStatus.PARTIAL
    return False, [], region


def validate_instances_evidence(
    rule_id: str,
    collected_data: Any,
    execution_summary: ExecutionSummary | None = None,
) -> tuple[bool, list[dict[str, Any]], str]:
    """
    Validates collected EC2 instances evidence with strict fail-closed and partial handling.

    Args:
        rule_id: ID of the evaluating rule (e.g., 'NET-006').
        collected_data: Dict returned by NetworkCollector.
        execution_summary: Optional ExecutionSummary tracking check execution stats and status.

    Returns:
        tuple of (is_valid, instances_list, assessed_region).
    """
    if not isinstance(collected_data, dict):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Collected data is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    category_status = collected_data.get("category_status")
    if not isinstance(category_status, dict):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Category status metadata is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    if "instances" not in category_status:
        if execution_summary is not None:
            err_msg = f"{rule_id}: 'instances' category status key is missing."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    inst_status = category_status.get("instances")

    raw_instances = collected_data.get("instances")
    if not isinstance(raw_instances, list):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Instance list is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    regional_scope = collected_data.get("regional_scope")
    region = "unknown"
    if isinstance(regional_scope, dict):
        region = str(regional_scope.get("assessed_region") or "unknown")

    # COMPLETE status: Full valid evidence
    if inst_status == "COMPLETE":
        return True, raw_instances, region

    # PARTIAL status: Evaluate only if valid, non-empty resources exist
    if inst_status == "PARTIAL":
        if len(raw_instances) > 0:
            if execution_summary is not None:
                execution_summary.status = ScanStatus.PARTIAL
                diag_msg = f"{rule_id}: Evaluated partial Instance evidence; assessment inventory may be incomplete."
                if diag_msg not in execution_summary.errors:
                    execution_summary.errors.append(diag_msg)
            return True, raw_instances, region
        else:
            # PARTIAL with empty resource list -> fail closed (no usable evidence)
            if execution_summary is not None:
                err_msg = f"{rule_id}: Instance collection was PARTIAL but contained no usable resources."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
            return False, [], region

    # Any other status (ERROR, ACCESS_DENIED, INCOMPLETE, etc.) -> Fail closed
    if execution_summary is not None:
        err_msg = f"{rule_id}: Instance data was inaccessible or incomplete ({inst_status})."
        if err_msg not in execution_summary.errors:
            execution_summary.errors.append(err_msg)
        execution_summary.status = ScanStatus.PARTIAL
    return False, [], region


def validate_nacl_evidence(
    rule_id: str,
    collected_data: Any,
    execution_summary: ExecutionSummary | None = None,
) -> tuple[bool, list[dict[str, Any]], str]:
    """
    Validates collected Network ACL evidence with strict fail-closed and partial handling.

    Args:
        rule_id: ID of the evaluating rule (e.g., 'NET-008').
        collected_data: Dict returned by NetworkCollector.
        execution_summary: Optional ExecutionSummary tracking check execution stats and status.

    Returns:
        tuple of (is_valid, network_acls_list, assessed_region).
    """
    if not isinstance(collected_data, dict):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Collected data is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    category_status = collected_data.get("category_status")
    if not isinstance(category_status, dict):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Category status metadata is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    if "network_acls" not in category_status:
        if execution_summary is not None:
            err_msg = f"{rule_id}: 'network_acls' category status key is missing."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    nacl_status = category_status.get("network_acls")

    raw_nacls = collected_data.get("network_acls")
    if not isinstance(raw_nacls, list):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Network ACL list is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, [], "unknown"

    regional_scope = collected_data.get("regional_scope")
    region = "unknown"
    if isinstance(regional_scope, dict):
        region = str(regional_scope.get("assessed_region") or "unknown")

    # COMPLETE status: Full valid evidence
    if nacl_status == "COMPLETE":
        return True, raw_nacls, region

    # PARTIAL status: Evaluate only if valid, non-empty resources exist
    if nacl_status == "PARTIAL":
        if len(raw_nacls) > 0:
            if execution_summary is not None:
                execution_summary.status = ScanStatus.PARTIAL
                diag_msg = f"{rule_id}: Evaluated partial Network ACL evidence; assessment inventory may be incomplete."
                if diag_msg not in execution_summary.errors:
                    execution_summary.errors.append(diag_msg)
            return True, raw_nacls, region
        else:
            # PARTIAL with empty resource list -> fail closed (no usable evidence)
            if execution_summary is not None:
                err_msg = f"{rule_id}: Network ACL collection was PARTIAL but contained no usable resources."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
            return False, [], region

    # Any other status (ERROR, ACCESS_DENIED, INCOMPLETE, etc.) -> Fail closed
    if execution_summary is not None:
        err_msg = f"{rule_id}: Network ACL data was inaccessible or incomplete ({nacl_status})."
        if err_msg not in execution_summary.errors:
            execution_summary.errors.append(err_msg)
        execution_summary.status = ScanStatus.PARTIAL
    return False, [], region


def validate_ec2_exposure_evidence(
    rule_id: str,
    collected_data: Any,
    execution_summary: ExecutionSummary | None = None,
) -> tuple[bool, dict[str, list[dict[str, Any]]], str]:
    """
    Validates collected network evidence for correlated EC2 exposure evaluation.

    Required categories:
    - instances
    - subnets
    - route_tables
    - internet_gateways
    - security_groups
    - network_acls
    - vpcs

    Policy:
    1. Missing or Malformed Evidence (Fail-Closed):
       - collected_data is missing, None, or not a dict.
       - category_status is absent, None, or not a dict.
       - Any required category status key is missing.
       - Any required category status is ERROR or ACCESS_DENIED.
       - Any required category resource list is missing, None, or not a list.
       - Any required category status is PARTIAL but contains 0 items (no usable resources).
       -> Inhibit evaluation (return False, {}, region).
       -> Mark execution_summary.status = ScanStatus.PARTIAL.
       -> Add diagnostic error to execution_summary.errors.
       -> Do NOT call add_success().

    2. Usable Partial Evidence:
       - One or more categories have status 'PARTIAL' with >= 1 items.
       - All other required categories are 'COMPLETE' or 'PARTIAL' with >= 1 items.
       -> Allow evaluation (return True, resources_dict, region).
       -> Mark execution_summary.status = ScanStatus.PARTIAL.
       -> Record a diagnostic explaining that assessment used partial evidence.

    3. Complete Evidence:
       - All required categories have status 'COMPLETE' with valid lists.
       -> Allow evaluation (return True, resources_dict, region).

    Args:
        rule_id: ID of the evaluating rule (e.g., 'NET-005').
        collected_data: Dict returned by NetworkCollector.
        execution_summary: Optional ExecutionSummary tracking check execution stats and status.

    Returns:
        tuple of (is_valid, resources_dict, assessed_region).
    """
    if not isinstance(collected_data, dict):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Collected data is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, {}, "unknown"

    category_status = collected_data.get("category_status")
    if not isinstance(category_status, dict):
        if execution_summary is not None:
            err_msg = f"{rule_id}: Category status metadata is missing or malformed."
            if err_msg not in execution_summary.errors:
                execution_summary.errors.append(err_msg)
            execution_summary.status = ScanStatus.PARTIAL
        return False, {}, "unknown"

    regional_scope = collected_data.get("regional_scope")
    region = "unknown"
    if isinstance(regional_scope, dict):
        region = str(regional_scope.get("assessed_region") or "unknown")

    required_categories = [
        "instances",
        "subnets",
        "route_tables",
        "internet_gateways",
        "security_groups",
        "network_acls",
        "vpcs",
    ]

    # Validate category presence and status
    for cat in required_categories:
        if cat not in category_status:
            if execution_summary is not None:
                err_msg = f"{rule_id}: '{cat}' category status key is missing."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
            return False, {}, region

        c_status = category_status.get(cat)
        if c_status in ("ERROR", "ACCESS_DENIED"):
            if execution_summary is not None:
                err_msg = f"{rule_id}: {cat} data was inaccessible or incomplete ({c_status})."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
            return False, {}, region

        raw_list = collected_data.get(cat)
        if not isinstance(raw_list, list):
            if execution_summary is not None:
                err_msg = f"{rule_id}: {cat} list is missing or malformed."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
            return False, {}, region

        if c_status == "PARTIAL" and len(raw_list) == 0:
            if execution_summary is not None:
                err_msg = f"{rule_id}: {cat} collection was PARTIAL but contained no usable resources."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
            return False, {}, region

        if c_status not in ("COMPLETE", "PARTIAL"):
            if execution_summary is not None:
                err_msg = f"{rule_id}: {cat} data has unhandled or incomplete status ({c_status})."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
            return False, {}, region

    # Check if any category was partial
    has_partial = any(category_status.get(cat) == "PARTIAL" for cat in required_categories)
    if has_partial and execution_summary is not None:
        execution_summary.status = ScanStatus.PARTIAL
        diag_msg = f"{rule_id}: Evaluated partial network evidence; assessment inventory may be incomplete."
        if diag_msg not in execution_summary.errors:
            execution_summary.errors.append(diag_msg)

    resources_dict: dict[str, list[dict[str, Any]]] = {
        cat: collected_data[cat] for cat in required_categories
    }
    return True, resources_dict, region

