"""
IAM-004: Overly Permissive Administrative Privileges Rule.

Detects IAM policy statements granting full administrative permissions (Action: '*', Resource: '*', Effect: 'Allow').
CIS AWS Foundations Benchmark v1.4.0: 1.16.

IMPORTANT ACCURACY REQUIREMENT:
    This rule evaluates broad policy statement grants ('*:*'). It does not compute effective
    permissions, which may be constrained by explicit Deny statements, Permissions Boundaries,
    Service Control Policies (SCPs), session policies, or resource-based policies.
"""

from typing import Any
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.base import BaseRule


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
        managed_policies = collected_data.get("managed_policies", {})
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
                is_admin, has_cond, cond = self._is_admin_statement(stmt)
                if is_admin:
                    admin_grants.append({
                        "policy_type": "inline",
                        "policy_name": pol_name,
                        "statement_index": idx,
                        "action": stmt.get("Action"),
                        "resource": stmt.get("Resource"),
                        "has_condition": has_cond,
                        "condition": cond,
                    })

        # Check attached managed policies
        for att in identity.get("AttachedManagedPolicies", []):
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
                is_admin, has_cond, cond = self._is_admin_statement(stmt)
                if is_admin:
                    admin_grants.append({
                        "policy_type": "attached_managed",
                        "policy_name": pol_name,
                        "policy_arn": pol_arn,
                        "statement_index": idx,
                        "action": stmt.get("Action"),
                        "resource": stmt.get("Resource"),
                        "has_condition": has_cond,
                        "condition": cond,
                    })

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
    def _is_admin_statement(stmt: dict[str, Any]) -> tuple[bool, bool, Any]:
        """
        Evaluate if a policy statement grants full administrative privileges.

        Matching criteria:
        - Effect is Allow.
        - Action contains literal '*' (does NOT match 's3:*', 'ec2:*', etc.).
        - Resource contains literal '*'.
        - Does NOT treat NotAction as Action or NotResource as Resource.
        - Preserves Condition block and reports has_condition flag.

        Returns:
            Tuple of (is_admin, has_condition, condition_block).
        """
        if not isinstance(stmt, dict):
            return False, False, None

        if stmt.get("Effect") != "Allow":
            return False, False, None

        # Check Action: must contain literal wildcard '*'
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        elif not isinstance(actions, (list, tuple)):
            actions = []

        has_wildcard_action = any(
            isinstance(a, str) and a.strip() == "*" for a in actions
        )
        if not has_wildcard_action:
            return False, False, None

        # Check Resource: must contain literal wildcard '*'
        resources = stmt.get("Resource", [])
        if isinstance(resources, str):
            resources = [resources]
        elif not isinstance(resources, (list, tuple)):
            resources = []

        has_wildcard_resource = any(
            isinstance(r, str) and r.strip() == "*" for r in resources
        )
        if not has_wildcard_resource:
            return False, False, None

        # Condition inspection
        condition = stmt.get("Condition")
        has_condition = bool(condition and isinstance(condition, dict) and len(condition) > 0)

        return True, has_condition, condition
