"""
IAM-004: Overly Permissive Administrative Privileges Rule.

Detects IAM policy statements granting full administrative permissions (Action: '*', Resource: '*', Effect: 'Allow').
CIS AWS Foundations Benchmark v1.4.0: 1.16.

IMPORTANT ACCURACY REQUIREMENT:
    This rule evaluates broad policy statement grants ('*:*'). It does not compute effective
    permissions, which may be constrained by explicit Deny statements, Permissions Boundaries,
    Service Control Policies (SCPs), session policies, or resource-based policies.
"""

from __future__ import annotations

from typing import Any, NamedTuple
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


class AdminStatementResult(NamedTuple):
    """Result of evaluating a single IAM policy statement for administrative privileges."""
    is_admin: bool
    grant_type: str | None = None          # 'action_wildcard' or 'not_action_broad_grant'
    has_condition: bool = False
    condition: Any = None
    not_action: list[str] | None = None
    iam_excluded: bool = False
    is_unassessed: bool = False
    unassessed_reason: str | None = None


class IAMAdminAccessRule(BaseRule):
    """Detects broad administrative wildcard grants (Action: '*', Resource: '*', Effect: 'Allow')."""

    rule_id = "IAM-004"
    title = "Identity Granted Full Administrative Privileges Policy (*:*)"
    service = "iam"
    severity = Severity.HIGH
    cis_id = "1.16"
    description = (
        "An IAM policy granting full administrative privileges (Action: '*', Resource: '*', Effect: 'Allow') "
        "is attached to this identity. Note that this check evaluates broad policy grants and does not claim "
        "the identity has effective administrator access, which may be constrained by explicit Deny statements, "
        "Permissions Boundaries, Service Control Policies (SCPs), or session policies."
    )
    remediation = (
        "Remove full '*:*' wildcard permissions and apply least-privilege principles: "
        "1. Replace broad wildcard actions ('*') with specific service actions (e.g. 's3:GetObject'). "
        "2. Restrict resource ARNs from '*' to specific target resource ARNs. "
        "3. Detach AdministratorAccess and assign AWS-managed or customer-managed job-function policies."
    )

    def evaluate(
        self,
        collected_data: dict[str, Any],
        execution_summary: ExecutionSummary | None = None,
    ) -> list[Finding]:
        """
        Evaluate full administrative grants across users, groups, and customer roles.

        Args:
            collected_data: Dict returned by IAMCollector containing 'users', 'groups',
                            'roles', and 'managed_policies'.
            execution_summary: Optional ExecutionSummary tracking scan status and limitations.

        Returns:
            List of Finding objects for identities with broad administrative grants.
        """
        findings: list[Finding] = []

        # Defensive top-level check for collected_data
        if not isinstance(collected_data, dict):
            if execution_summary is not None:
                err_msg = "IAM-004: Collected data is missing or malformed (expected dictionary)."
                if err_msg not in execution_summary.errors:
                    execution_summary.errors.append(err_msg)
                execution_summary.status = ScanStatus.PARTIAL
            return []

        raw_managed_policies = collected_data.get("managed_policies", {})
        managed_policies = raw_managed_policies if isinstance(raw_managed_policies, dict) else {}
        total_unassessed_policies: list[str] = []

        # 1. Evaluate IAM Users (Severity: CRITICAL for direct grants)
        for user in collected_data.get("users", []):
            finding = self._evaluate_identity(
                identity=user,
                identity_type="user",
                identity_name=user.get("UserName", "UNKNOWN_USER"),
                identity_arn=user.get("Arn", f"arn:aws:iam:::user/{user.get('UserName', 'UNKNOWN_USER')}"),
                policy_list_key="UserPolicyList",
                managed_policies=managed_policies,
                severity=Severity.CRITICAL,
                severity_rationale=(
                    "CRITICAL: Direct user administrative grant (*:*) violates CIS 1.15 and least-privilege "
                    "principles, creating immediate unrestricted blast radius if user credentials are compromised."
                ),
                unassessed_collector=total_unassessed_policies,
            )
            if finding:
                findings.append(finding)

        # 2. Evaluate IAM Groups (Severity: HIGH)
        for group in collected_data.get("groups", []):
            finding = self._evaluate_identity(
                identity=group,
                identity_type="group",
                identity_name=group.get("GroupName", "UNKNOWN_GROUP"),
                identity_arn=group.get("Arn", f"arn:aws:iam:::group/{group.get('GroupName', 'UNKNOWN_GROUP')}"),
                policy_list_key="GroupPolicyList",
                managed_policies=managed_policies,
                severity=Severity.HIGH,
                severity_rationale=(
                    "HIGH: Full administrative wildcard grant (*:*) assigned to an IAM group grants all members "
                    "unrestricted service access, violating least-privilege role separation."
                ),
                unassessed_collector=total_unassessed_policies,
            )
            if finding:
                findings.append(finding)

        # 3. Evaluate Customer IAM Roles (Severity: HIGH)
        for role in collected_data.get("roles", []):
            finding = self._evaluate_identity(
                identity=role,
                identity_type="role",
                identity_name=role.get("RoleName", "UNKNOWN_ROLE"),
                identity_arn=role.get("Arn", f"arn:aws:iam:::role/{role.get('RoleName', 'UNKNOWN_ROLE')}"),
                policy_list_key="RolePolicyList",
                managed_policies=managed_policies,
                severity=Severity.HIGH,
                severity_rationale=(
                    "HIGH: Full administrative wildcard grant (*:*) assigned to an IAM role creates broad "
                    "operational blast radius for any workload or principal assuming the role."
                ),
                unassessed_collector=total_unassessed_policies,
            )
            if finding:
                findings.append(finding)

        # 4. Record any partial assessment limitations
        if total_unassessed_policies and execution_summary is not None:
            msg = (
                f"IAM-004: {len(total_unassessed_policies)} policy document(s) could not be assessed "
                f"(missing or malformed): {', '.join(total_unassessed_policies[:5])}"
            )
            if msg not in execution_summary.errors:
                execution_summary.errors.append(msg)
            execution_summary.status = ScanStatus.PARTIAL

        return findings

    def _evaluate_identity(
        self,
        identity: dict[str, Any],
        identity_type: str,
        identity_name: str,
        identity_arn: str,
        policy_list_key: str,
        managed_policies: dict[str, Any],
        severity: Severity,
        severity_rationale: str,
        unassessed_collector: list[str],
    ) -> Finding | None:
        """Evaluate inline policies and attached managed policies for an identity."""
        admin_grants: list[dict[str, Any]] = []
        unassessed_for_identity: list[dict[str, Any]] = []

        # Check inline policies
        for inline_pol in identity.get(policy_list_key, []):
            if not isinstance(inline_pol, dict):
                unassessed_collector.append(f"{identity_type}:{identity_name}:inline:malformed_entry")
                continue

            pol_name = inline_pol.get("PolicyName", "UnknownInline")
            doc = inline_pol.get("PolicyDocument")

            if not isinstance(doc, dict) or doc.get("_is_malformed"):
                unassessed_collector.append(f"{identity_type}:{identity_name}:inline:{pol_name}")
                unassessed_for_identity.append({
                    "policy_type": "inline",
                    "policy_name": pol_name,
                    "reason": doc.get("_error") if isinstance(doc, dict) else "Missing or invalid document",
                })
                continue

            for idx, stmt in enumerate(doc.get("Statement", [])):
                res = self._is_admin_statement(stmt)
                if res.is_unassessed:
                    unassessed_collector.append(
                        f"{identity_type}:{identity_name}:inline:{pol_name}:stmt_{idx} ({res.unassessed_reason})"
                    )
                    unassessed_for_identity.append({
                        "policy_type": "inline",
                        "policy_name": pol_name,
                        "statement_index": idx,
                        "reason": res.unassessed_reason,
                    })
                    continue

                if res.is_admin:
                    grant_data: dict[str, Any] = {
                        "policy_type": "inline",
                        "policy_name": pol_name,
                        "statement_index": idx,
                        "grant_type": res.grant_type,
                        "action": stmt.get("Action") if res.grant_type == "action_wildcard" else None,
                        "resource": stmt.get("Resource"),
                        "has_condition": res.has_condition,
                        "condition": res.condition,
                    }
                    if res.grant_type == "not_action_broad_grant":
                        grant_data["not_action"] = res.not_action
                        if res.iam_excluded:
                            grant_data["iam_excluded"] = True
                    admin_grants.append(grant_data)

        # Check attached managed policies
        for att in identity.get("AttachedManagedPolicies", []):
            if not isinstance(att, dict):
                unassessed_collector.append(f"{identity_type}:{identity_name}:managed:malformed_entry")
                continue

            pol_arn = att.get("PolicyArn")
            pol_name = att.get("PolicyName", pol_arn or "UnknownManaged")

            if not pol_arn or pol_arn not in managed_policies:
                unassessed_collector.append(f"{identity_type}:{identity_name}:managed:{pol_name}")
                unassessed_for_identity.append({
                    "policy_type": "attached_managed",
                    "policy_name": pol_name,
                    "policy_arn": pol_arn,
                    "reason": "Policy document not available in collector managed_policies",
                })
                continue

            doc = managed_policies[pol_arn]
            if not isinstance(doc, dict) or doc.get("_is_malformed"):
                unassessed_collector.append(f"{identity_type}:{identity_name}:managed:{pol_name}")
                unassessed_for_identity.append({
                    "policy_type": "attached_managed",
                    "policy_name": pol_name,
                    "policy_arn": pol_arn,
                    "reason": doc.get("_error") if isinstance(doc, dict) else "Missing or invalid document",
                })
                continue

            for idx, stmt in enumerate(doc.get("Statement", [])):
                res = self._is_admin_statement(stmt)
                if res.is_unassessed:
                    unassessed_collector.append(
                        f"{identity_type}:{identity_name}:managed:{pol_name}:stmt_{idx} ({res.unassessed_reason})"
                    )
                    unassessed_for_identity.append({
                        "policy_type": "attached_managed",
                        "policy_name": pol_name,
                        "policy_arn": pol_arn,
                        "statement_index": idx,
                        "reason": res.unassessed_reason,
                    })
                    continue

                if res.is_admin:
                    grant_data = {
                        "policy_type": "attached_managed",
                        "policy_name": pol_name,
                        "policy_arn": pol_arn,
                        "statement_index": idx,
                        "grant_type": res.grant_type,
                        "action": stmt.get("Action") if res.grant_type == "action_wildcard" else None,
                        "resource": stmt.get("Resource"),
                        "has_condition": res.has_condition,
                        "condition": res.condition,
                    }
                    if res.grant_type == "not_action_broad_grant":
                        grant_data["not_action"] = res.not_action
                        if res.iam_excluded:
                            grant_data["iam_excluded"] = True
                    admin_grants.append(grant_data)

        # Construct single consolidated finding per identity if admin grants detected
        if admin_grants:
            description = (
                f"{self.description}\n\n"
                f"Severity Rationale: {severity_rationale}"
            )
            return self.build_finding(
                resource_id=identity_arn,
                severity_override=severity,
                description_override=description,
                evidence={
                    "identity_type": identity_type,
                    "identity_name": identity_name,
                    "administrative_grants": admin_grants,
                    "grant_count": len(admin_grants),
                    "unassessed_policies": unassessed_for_identity,
                    "evaluation_note": (
                        "Evaluates policy statement grants (*:*). Effective permissions may be "
                        "constrained by explicit Deny statements, Permissions Boundaries, SCPs, or session policies."
                    ),
                },
            )

        return None

    @staticmethod
    def _is_admin_statement(stmt: dict[str, Any]) -> AdminStatementResult:
        """
        Evaluate if a policy statement grants broad administrative privileges.

        Matching criteria:
        - Effect is Allow.
        - Statement must specify literal wildcard Resource ('*').
        - Action contains literal '*' (action_wildcard) OR NotAction specifies broad exclusions (not_action_broad_grant).
        - Rejects statements where NotAction contains '*' (grants zero actions).
        - Rejects conflicting statements containing both Action and NotAction (marks unassessed).
        - Strictly validates list elements (rejects non-string or empty elements, marking unassessed).
        - Preserves Condition block and reports has_condition flag.

        Returns:
            AdminStatementResult indicating match, grant classification, condition, and assessment completeness.
        """
        if not isinstance(stmt, dict):
            return AdminStatementResult(
                is_admin=False,
                is_unassessed=True,
                unassessed_reason="Statement entry is not a dictionary.",
            )

        effect = stmt.get("Effect")
        if effect == "Deny":
            # Explicit Deny statements never grant privileges (safe non-match)
            return AdminStatementResult(is_admin=False)
        elif effect != "Allow":
            # Invalid or missing Effect cannot be reliably assessed
            return AdminStatementResult(
                is_admin=False,
                is_unassessed=True,
                unassessed_reason=f"Statement Effect is invalid or malformed: {effect!r}",
            )

        # Check Action vs NotAction presence
        has_action = "Action" in stmt
        has_not_action = "NotAction" in stmt

        if has_action and has_not_action:
            return AdminStatementResult(
                is_admin=False,
                is_unassessed=True,
                unassessed_reason="Statement contains contradictory elements: both 'Action' and 'NotAction' are present.",
            )
        if not has_action and not has_not_action:
            return AdminStatementResult(
                is_admin=False,
                is_unassessed=True,
                unassessed_reason="Statement contains neither 'Action' nor 'NotAction'.",
            )

        # Check Resource: must contain literal wildcard '*'
        # Statements with scoped resources or only NotResource cannot grant account-wide '*:*' access.
        raw_resources = stmt.get("Resource", [])
        if isinstance(raw_resources, str):
            resources = [raw_resources]
        elif isinstance(raw_resources, (list, tuple)):
            resources = list(raw_resources)
        else:
            return AdminStatementResult(
                is_admin=False,
                is_unassessed=True,
                unassessed_reason="Statement Resource is malformed (expected string or list).",
            )

        if not resources:
            # Resource is empty (or only NotResource was specified)
            # NotResource is an exclusion pattern, not Resource: '*'
            return AdminStatementResult(is_admin=False)

        if not all(isinstance(r, str) for r in resources):
            return AdminStatementResult(
                is_admin=False,
                is_unassessed=True,
                unassessed_reason="Statement Resource list contains non-string elements.",
            )

        has_wildcard_resource = any(r.strip() == "*" for r in resources)
        if not has_wildcard_resource:
            # Scoped resource (e.g. arn:aws:s3:::bucket/*) -> safe non-match
            return AdminStatementResult(is_admin=False)

        # Condition inspection
        condition = stmt.get("Condition")
        has_condition = bool(condition and isinstance(condition, dict) and len(condition) > 0)

        # Evaluate Action wildcard
        if has_action:
            raw_actions = stmt.get("Action", [])
            if isinstance(raw_actions, str):
                actions = [raw_actions]
            elif isinstance(raw_actions, (list, tuple)):
                actions = list(raw_actions)
            else:
                return AdminStatementResult(
                    is_admin=False,
                    is_unassessed=True,
                    unassessed_reason="Statement Action is malformed (expected string or list).",
                )

            if not actions:
                return AdminStatementResult(
                    is_admin=False,
                    is_unassessed=True,
                    unassessed_reason="Statement Action is empty.",
                )

            if not all(isinstance(a, str) and a.strip() != "" for a in actions):
                return AdminStatementResult(
                    is_admin=False,
                    is_unassessed=True,
                    unassessed_reason="Statement Action list contains non-string or whitespace-only elements.",
                )

            has_wildcard_action = any(a.strip() == "*" for a in actions)
            if has_wildcard_action:
                return AdminStatementResult(
                    is_admin=True,
                    grant_type="action_wildcard",
                    has_condition=has_condition,
                    condition=condition,
                )
            else:
                # Service-specific actions (e.g. 's3:*') -> safe non-match
                return AdminStatementResult(is_admin=False)

        # Evaluate NotAction broad grant
        if has_not_action:
            raw_not_action = stmt.get("NotAction", [])
            if isinstance(raw_not_action, str):
                not_actions = [raw_not_action]
            elif isinstance(raw_not_action, (list, tuple)):
                not_actions = list(raw_not_action)
            else:
                return AdminStatementResult(
                    is_admin=False,
                    is_unassessed=True,
                    unassessed_reason="Statement NotAction is malformed (expected string or list).",
                )

            if not not_actions:
                return AdminStatementResult(
                    is_admin=False,
                    is_unassessed=True,
                    unassessed_reason="Statement NotAction is empty.",
                )

            if not all(isinstance(na, str) and na.strip() != "" for na in not_actions):
                return AdminStatementResult(
                    is_admin=False,
                    is_unassessed=True,
                    unassessed_reason="Statement NotAction list contains non-string or whitespace-only elements.",
                )

            # In AWS IAM, Allow with NotAction: '*' allows nothing (All minus All = empty set)
            has_wildcard_exclusion = any(na.strip() == "*" for na in not_actions)
            if has_wildcard_exclusion:
                return AdminStatementResult(is_admin=False)

            cleaned_not_actions = [na.strip() for na in not_actions]
            iam_excluded = any(na.lower() == "iam:*" for na in cleaned_not_actions)

            return AdminStatementResult(
                is_admin=True,
                grant_type="not_action_broad_grant",
                has_condition=has_condition,
                condition=condition,
                not_action=cleaned_not_actions,
                iam_excluded=iam_excluded,
            )

        return AdminStatementResult(is_admin=False)
