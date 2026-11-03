"""
IAM-003: IAM Users Receive Permissions Only Through Groups Rule.

Evaluates whether IAM users have direct policy attachments rather than inheriting permissions through groups.
CIS AWS Foundations Benchmark v1.4.0: 1.15.
"""

from typing import Any
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class IAMUserGroupPermissionsRule(BaseRule):
    """Evaluates whether IAM user permissions are assigned exclusively via IAM groups."""

    rule_id = "IAM-003"
    title = "IAM User Has Direct Policy Attachments"
    service = "iam"
    severity = Severity.MEDIUM
    cis_id = "1.15"
    description = (
        "The IAM user has permissions granted directly via inline policies or attached managed policies. "
        "CIS 1.15 mandates that IAM user permissions must be inherited exclusively through IAM groups. "
        "Direct policy attachments lead to permission sprawl, lack of organizational visibility, "
        "and elevated risk of unauthorized privilege drift."
    )
    remediation = (
        "Detach direct policies from the IAM user and assign permissions through IAM groups: "
        "1. Create or identify an appropriate IAM group with the required job-function policies. "
        "2. Add the user to the group: aws iam add-user-to-group --user-name <USER> --group-name <GROUP>. "
        "3. Detach user managed policies: aws iam detach-user-policy --user-name <USER> --policy-arn <POLICY_ARN>. "
        "4. Delete user inline policies: aws iam delete-user-policy --user-name <USER> --policy-name <POLICY_NAME>."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate direct policy attachments across all collected IAM users.

        Args:
            collected_data: Dict returned by IAMCollector containing 'users'.
            execution_summary: Optional ExecutionSummary tracking scan status and limitations.

        Returns:
            List of Finding objects for users with direct inline or managed policies.
        """
        # 1. Defensive top-level validation
        if not isinstance(collected_data, dict):
            if execution_summary is not None:
                execution_summary.errors.append(
                    "IAM-003: Collected data is missing or malformed (expected dictionary)."
                )
                execution_summary.status = ScanStatus.PARTIAL
            return []

        # 2. Extract and validate root "users" key
        if "users" not in collected_data:
            if execution_summary is not None:
                execution_summary.errors.append(
                    "IAM-003: 'users' key is missing from collected data."
                )
                execution_summary.status = ScanStatus.PARTIAL
            return []

        raw_users = collected_data["users"]
        if raw_users is None:
            if execution_summary is not None:
                execution_summary.errors.append(
                    "IAM-003: 'users' field is malformed (expected list, got None)."
                )
                execution_summary.status = ScanStatus.PARTIAL
            return []

        if not isinstance(raw_users, list):
            if execution_summary is not None:
                execution_summary.errors.append(
                    f"IAM-003: 'users' field is malformed (expected list, got {type(raw_users).__name__})."
                )
                execution_summary.status = ScanStatus.PARTIAL
            return []

        # Legitimate clean empty account
        if len(raw_users) == 0:
            return []

        findings: list[Finding] = []
        unassessed_items: list[str] = []

        # 3. Iterate and evaluate each user entity
        for idx, user in enumerate(raw_users):
            if not isinstance(user, dict):
                unassessed_items.append(f"user_index_{idx}:malformed_entry")
                continue

            # Identity extraction and validation
            raw_name = user.get("UserName")
            has_valid_name = isinstance(raw_name, str) and bool(raw_name.strip())
            user_name = raw_name.strip() if has_valid_name else f"UNKNOWN_USER_{idx}"
            if not has_valid_name:
                unassessed_items.append(f"user_index_{idx}:missing_user_name")

            raw_arn = user.get("Arn")
            has_valid_arn = isinstance(raw_arn, str) and bool(raw_arn.strip())
            if has_valid_arn:
                user_arn = raw_arn.strip()
            elif has_valid_name:
                user_arn = f"arn:aws:iam:::user/{user_name}"
                unassessed_items.append(f"user:{user_name}:missing_arn")
            else:
                user_arn = f"arn:aws:iam:::user/unnamed_user_index_{idx}"
                unassessed_items.append(f"user_index_{idx}:missing_arn")

            # Extract direct inline policies (tracks unassessed limitations)
            inline_policies, unassessed_inlines = self._extract_inline_policies(user, user_name)
            unassessed_items.extend(unassessed_inlines)

            # Extract direct attached managed policies (tracks unassessed limitations)
            managed_policies, unassessed_managed = self._extract_managed_policies(user, user_name)
            unassessed_items.extend(unassessed_managed)

            # Extract contextual group memberships (does NOT track unassessed check limitations)
            group_memberships, group_data_incomplete = self._extract_group_memberships(user)

            total_direct = len(inline_policies) + len(managed_policies)

            # Flag only if confirmed direct policies exist
            if total_direct > 0:
                assessment_msg = (
                    f"User has {len(inline_policies)} direct inline policy(ies) and "
                    f"{len(managed_policies)} direct attached managed policy(ies). "
                    f"Current group memberships: {group_memberships or 'None'}."
                )
                if group_data_incomplete:
                    assessment_msg += " (Note: Group membership data was partially malformed or unavailable)."

                evidence: dict[str, Any] = {
                    "user_name": user_name,
                    "direct_inline_policies": inline_policies,
                    "direct_attached_managed_policies": managed_policies,
                    "direct_policy_count": total_direct,
                    "group_memberships": group_memberships,
                    "assessment": assessment_msg,
                }
                if group_data_incomplete:
                    evidence["group_data_note"] = "Group membership evidence was partially malformed or unavailable."
                if not has_valid_name or not has_valid_arn:
                    evidence["identity_metadata_note"] = "User identity metadata (UserName or Arn) was missing or invalid."

                findings.append(
                    self.build_finding(
                        resource_id=user_arn,
                        evidence=evidence,
                    )
                )

        # 4. Record unassessed limitations to ExecutionSummary
        if unassessed_items and execution_summary is not None:
            diag_msg = (
                f"IAM-003: {len(unassessed_items)} policy attachment or identity item(s) could not be fully assessed "
                f"(malformed structure): {', '.join(unassessed_items[:5])}"
            )
            execution_summary.errors.append(diag_msg)
            execution_summary.status = ScanStatus.PARTIAL

        return findings

    def _extract_inline_policies(
        self, user: dict[str, Any], user_name: str
    ) -> tuple[list[str], list[str]]:
        """Extract valid inline policy names and collect malformed entries."""
        if "UserPolicyList" not in user:
            return [], []

        raw_inlines = user["UserPolicyList"]
        if raw_inlines is None:
            return [], [f"user:{user_name}:inline:null_container"]
        if not isinstance(raw_inlines, list):
            return [], [f"user:{user_name}:inline:invalid_container"]

        valid_inlines: list[str] = []
        unassessed: list[str] = []

        for p_idx, p in enumerate(raw_inlines):
            if not isinstance(p, dict):
                unassessed.append(f"user:{user_name}:inline_index_{p_idx}:malformed_entry")
                continue

            pol_name = p.get("PolicyName")
            if isinstance(pol_name, str) and pol_name.strip():
                valid_inlines.append(pol_name.strip())
            else:
                unassessed.append(f"user:{user_name}:inline_index_{p_idx}:missing_policy_name")

        return valid_inlines, unassessed

    def _extract_managed_policies(
        self, user: dict[str, Any], user_name: str
    ) -> tuple[list[str], list[str]]:
        """Extract valid attached managed policy identifiers and collect malformed entries."""
        if "AttachedManagedPolicies" not in user:
            return [], []

        raw_managed = user["AttachedManagedPolicies"]
        if raw_managed is None:
            return [], [f"user:{user_name}:managed:null_container"]
        if not isinstance(raw_managed, list):
            return [], [f"user:{user_name}:managed:invalid_container"]

        valid_managed: list[str] = []
        unassessed: list[str] = []

        for p_idx, p in enumerate(raw_managed):
            if not isinstance(p, dict):
                unassessed.append(f"user:{user_name}:managed_index_{p_idx}:malformed_entry")
                continue

            pol_arn = p.get("PolicyArn")
            pol_name = p.get("PolicyName")

            identifier: str | None = None
            if isinstance(pol_arn, str) and pol_arn.strip():
                identifier = pol_arn.strip()
            elif isinstance(pol_name, str) and pol_name.strip():
                identifier = pol_name.strip()

            if identifier:
                valid_managed.append(identifier)
            else:
                unassessed.append(f"user:{user_name}:managed_index_{p_idx}:missing_policy_identifier")

        return valid_managed, unassessed

    def _extract_group_memberships(
        self, user: dict[str, Any]
    ) -> tuple[list[str], bool]:
        """
        Extract valid group names. Group metadata is contextual evidence only
        and never appends an execution error or sets scan status to PARTIAL.
        """
        if "GroupList" not in user:
            return [], False

        raw_groups = user["GroupList"]
        if raw_groups is None:
            return [], True

        if not isinstance(raw_groups, list):
            return [], True

        if len(raw_groups) == 0:
            return [], False

        valid_groups: list[str] = []
        group_data_incomplete = False

        for g in raw_groups:
            if isinstance(g, str) and g.strip():
                valid_groups.append(g.strip())
            elif isinstance(g, dict) and isinstance(g.get("GroupName"), str) and g["GroupName"].strip():
                valid_groups.append(g["GroupName"].strip())
            else:
                group_data_incomplete = True

        return valid_groups, group_data_incomplete
