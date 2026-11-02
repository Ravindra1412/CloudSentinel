"""
IAM-003: IAM Users Receive Permissions Only Through Groups Rule.

Evaluates whether IAM users have direct policy attachments rather than inheriting permissions through groups.
CIS AWS Foundations Benchmark v1.4.0: 1.15.
"""

from typing import Any
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary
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
        findings: list[Finding] = []

        for user in collected_data.get("users", []):
            user_name = user.get("UserName", "UNKNOWN_USER")
            user_arn = user.get("Arn", f"arn:aws:iam:::user/{user_name}")

            # Collect direct inline policies
            inline_policies = [
                p.get("PolicyName")
                for p in user.get("UserPolicyList", [])
                if p.get("PolicyName")
            ]

            # Collect direct attached managed policies
            attached_managed_policies = [
                p.get("PolicyArn") or p.get("PolicyName")
                for p in user.get("AttachedManagedPolicies", [])
                if p.get("PolicyArn") or p.get("PolicyName")
            ]

            group_memberships = user.get("GroupList", [])
            total_direct = len(inline_policies) + len(attached_managed_policies)

            # Flag only if direct policies exist
            if total_direct > 0:
                findings.append(
                    self.build_finding(
                        resource_id=user_arn,
                        evidence={
                            "user_name": user_name,
                            "direct_inline_policies": inline_policies,
                            "direct_attached_managed_policies": attached_managed_policies,
                            "direct_policy_count": total_direct,
                            "group_memberships": group_memberships,
                            "assessment": (
                                f"User has {len(inline_policies)} direct inline policy(ies) and "
                                f"{len(attached_managed_policies)} direct attached managed policy(ies). "
                                f"Current group memberships: {group_memberships or 'None'}."
                            ),
                        },
                    )
                )

        return findings
