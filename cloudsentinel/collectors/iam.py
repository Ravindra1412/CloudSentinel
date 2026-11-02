"""
AWS IAM Resource Collector for CloudSentinel.

Discovers IAM entities and extracts authorization configurations:
- Account summary flags for root credential hygiene (AccountMFAEnabled, AccountAccessKeysPresent).
- IAM users and group memberships via GetAccountAuthorizationDetails.
- IAM groups and policies.
- IAM roles, trust policies, and separation of AWS service-linked roles.
- Normalized inline policy documents and managed policy documents with in-memory caching.
- Structured tracking of malformed policies, unresolvable managed policies, and affected identities.

READ-ONLY GUARANTEE:
    This collector executes only read-only operations:
    - iam:GetAccountSummary
    - iam:GetAccountAuthorizationDetails
    - iam:GetPolicy
    - iam:GetPolicyVersion
    Zero credential inspection, zero secret key exposure, and zero modification (Put*, Create*, Update*, Delete*) calls.
"""

from __future__ import annotations

import copy
import json
import urllib.parse
from typing import Any
from botocore.exceptions import ClientError

from cloudsentinel.collectors.base import (
    BaseCollector,
    CollectorError,
    CollectorPermissionError,
)


def normalize_policy_document(
    policy_doc: dict[str, Any] | str | None,
) -> dict[str, Any]:
    """
    Normalize an IAM policy document into a standardized dictionary structure.

    Features:
    - Accepts dict, raw JSON string, or RFC 3986 URL-encoded JSON string.
    - Normalizes single-object 'Statement' into a list of statements.
    - Normalizes single-string 'Action', 'NotAction', 'Resource', 'NotResource' into lists.
    - Preserves 'NotAction' and 'NotResource' without conversion to Action/Resource.
    - Preserves 'Condition', 'Effect', 'Principal', and statement metadata.
    - Gracefully flags malformed JSON or invalid types with structured metadata (_is_malformed, _error)
      while returning Statement: [] to prevent crashes.

    Args:
        policy_doc: Policy document as dict, JSON string, URL-encoded JSON string, or None.

    Returns:
        Standardized policy document dictionary with 'Statement' as a list.
    """
    if policy_doc is None or policy_doc == "":
        return {"Statement": []}

    if isinstance(policy_doc, str):
        try:
            unquoted = urllib.parse.unquote(policy_doc)
            parsed = json.loads(unquoted)
            if not isinstance(parsed, dict):
                return {
                    "Statement": [],
                    "_is_malformed": True,
                    "_error": f"Policy document root must be a JSON object, got {type(parsed).__name__}",
                }
            doc = parsed
        except Exception as exc:
            return {
                "Statement": [],
                "_is_malformed": True,
                "_error": f"Failed to parse policy document JSON: {exc}",
            }
    elif isinstance(policy_doc, dict):
        doc = copy.deepcopy(policy_doc)
    else:
        return {
            "Statement": [],
            "_is_malformed": True,
            "_error": f"Invalid policy document type: expected dict or str, got {type(policy_doc).__name__}",
        }

    raw_statements = doc.get("Statement")
    if isinstance(raw_statements, dict):
        stmt_list = [raw_statements]
    elif isinstance(raw_statements, list):
        stmt_list = [s for s in raw_statements if isinstance(s, dict)]
    elif raw_statements is not None:
        doc["_is_malformed"] = True
        doc["_error"] = f"Policy Statement must be an object or list, got {type(raw_statements).__name__}"
        stmt_list = []
    else:
        stmt_list = []

    normalized_stmts: list[dict[str, Any]] = []
    for stmt in stmt_list:
        s = copy.deepcopy(stmt)

        # Normalize Action to list
        if "Action" in s:
            if isinstance(s["Action"], str):
                s["Action"] = [s["Action"]]
            elif isinstance(s["Action"], (list, tuple)):
                s["Action"] = list(s["Action"])

        # Preserve NotAction and normalize to list (do NOT convert to Action)
        if "NotAction" in s:
            if isinstance(s["NotAction"], str):
                s["NotAction"] = [s["NotAction"]]
            elif isinstance(s["NotAction"], (list, tuple)):
                s["NotAction"] = list(s["NotAction"])

        # Normalize Resource to list
        if "Resource" in s:
            if isinstance(s["Resource"], str):
                s["Resource"] = [s["Resource"]]
            elif isinstance(s["Resource"], (list, tuple)):
                s["Resource"] = list(s["Resource"])

        # Preserve NotResource and normalize to list (do NOT convert to Resource)
        if "NotResource" in s:
            if isinstance(s["NotResource"], str):
                s["NotResource"] = [s["NotResource"]]
            elif isinstance(s["NotResource"], (list, tuple)):
                s["NotResource"] = list(s["NotResource"])

        normalized_stmts.append(s)

    doc["Statement"] = normalized_stmts
    return doc


class IAMCollector(BaseCollector):
    """Collector for AWS IAM identities, policies, and root account posture."""

    @property
    def service_name(self) -> str:
        return "iam"

    def collect(self) -> dict[str, Any]:
        """
        Collect IAM entity configurations, policies, and account summary.

        Returns:
            Dictionary containing:
            - account_summary: Dict with root MFA and access key flags, status, and error.
            - users: List of user configuration dictionaries with normalized inline policies.
            - groups: List of group configuration dictionaries with normalized inline policies.
            - roles: List of customer role configurations with normalized policies.
            - managed_policies: Dict mapping PolicyArn to normalized policy document.
            - service_linked_roles_count: Number of AWS service-linked roles detected.
            - service_linked_roles_excluded: True (discloses that service-linked roles are excluded from customer roles).
            - policy_fetch_errors: List of structured error dicts for unresolvable attached managed policies.
            - errors: List of non-fatal collection warning and error messages.

        Raises:
            CollectorPermissionError: If primary discovery is denied by IAM permissions.
            CollectorError: If unhandled AWS API failure occurs.
        """
        iam_client = self.get_client()
        collection_errors: list[str] = []

        # 1. Collect Account Summary (Root Credential Posture)
        account_summary = self._get_account_summary(iam_client, collection_errors)

        # 2. Collect Authorization Details (Users, Groups, Roles, Managed Policies) with Pagination
        (
            users,
            groups,
            raw_roles,
            managed_policies,
        ) = self._get_authorization_details(iam_client, collection_errors)

        # 3. Filter out AWS Service-Linked Roles and normalize customer roles
        customer_roles, service_linked_count = self._filter_roles(raw_roles, collection_errors)

        # 4. Resolve and Cache Missing Attached Managed Policies with affected identity tracking
        policy_fetch_errors = self._resolve_missing_managed_policies(
            iam_client,
            users,
            groups,
            customer_roles,
            managed_policies,
            collection_errors,
        )

        return {
            "account_summary": account_summary,
            "users": users,
            "groups": groups,
            "roles": customer_roles,
            "managed_policies": managed_policies,
            "service_linked_roles_count": service_linked_count,
            "service_linked_roles_excluded": True,
            "policy_fetch_errors": policy_fetch_errors,
            "errors": collection_errors,
        }

    def _get_account_summary(
        self, iam_client: Any, errors: list[str]
    ) -> dict[str, Any]:
        """Retrieve IAM account summary containing root MFA and access key flags."""
        try:
            response = iam_client.get_account_summary()
            summary_map = response.get("SummaryMap", {})
            return {
                "status": "CONFIGURED",
                "data": {
                    "AccountMFAEnabled": summary_map.get("AccountMFAEnabled", 0),
                    "AccountAccessKeysPresent": summary_map.get("AccountAccessKeysPresent", 0),
                },
                "error": None,
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = exc.response.get("Error", {}).get("Message", str(exc))
            err_str = f"iam:GetAccountSummary failed [{code}]: {msg}"
            errors.append(err_str)
            if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
                return {
                    "status": "ACCESS_DENIED",
                    "data": {},
                    "error": err_str,
                }
            return {
                "status": "ERROR",
                "data": {},
                "error": err_str,
            }
        except Exception as exc:
            err_str = f"Unexpected error in iam:GetAccountSummary: {exc}"
            errors.append(err_str)
            return {
                "status": "ERROR",
                "data": {},
                "error": err_str,
            }

    def _get_authorization_details(
        self, iam_client: Any, errors: list[str]
    ) -> tuple[
        list[dict[str, Any]],
        list[dict[str, Any]],
        list[dict[str, Any]],
        dict[str, Any],
    ]:
        """Paginate through GetAccountAuthorizationDetails and normalize inline policies."""
        all_users: list[dict[str, Any]] = []
        all_groups: list[dict[str, Any]] = []
        all_roles: list[dict[str, Any]] = []
        managed_policies: dict[str, Any] = {}

        marker: str | None = None
        while True:
            kwargs: dict[str, Any] = {}
            if marker:
                kwargs["Marker"] = marker

            try:
                resp = iam_client.get_account_authorization_details(**kwargs)
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "Unknown")
                if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
                    raise CollectorPermissionError(
                        f"Access denied when calling iam:GetAccountAuthorizationDetails: {exc}"
                    ) from exc
                raise CollectorError(
                    f"Failed to retrieve IAM authorization details [{code}]: {exc}"
                ) from exc
            except Exception as exc:
                raise CollectorError(
                    f"Unexpected error retrieving IAM authorization details: {exc}"
                ) from exc

            # Users
            for user in resp.get("UserDetailList", []):
                u_name = user.get("UserName", "Unknown")
                for inline_pol in user.get("UserPolicyList", []):
                    if "PolicyDocument" in inline_pol:
                        norm_doc = normalize_policy_document(inline_pol["PolicyDocument"])
                        inline_pol["PolicyDocument"] = norm_doc
                        if norm_doc.get("_is_malformed"):
                            errors.append(
                                f"Malformed inline policy document for user '{u_name}', "
                                f"policy '{inline_pol.get('PolicyName')}': {norm_doc.get('_error')}"
                            )
                all_users.append(user)

            # Groups
            for group in resp.get("GroupDetailList", []):
                g_name = group.get("GroupName", "Unknown")
                for inline_pol in group.get("GroupPolicyList", []):
                    if "PolicyDocument" in inline_pol:
                        norm_doc = normalize_policy_document(inline_pol["PolicyDocument"])
                        inline_pol["PolicyDocument"] = norm_doc
                        if norm_doc.get("_is_malformed"):
                            errors.append(
                                f"Malformed inline policy document for group '{g_name}', "
                                f"policy '{inline_pol.get('PolicyName')}': {norm_doc.get('_error')}"
                            )
                all_groups.append(group)

            # Roles
            for role in resp.get("RoleDetailList", []):
                all_roles.append(role)

            # Managed policies returned directly in response
            for pol in resp.get("Policies", []):
                arn = pol.get("Arn")
                if not arn:
                    continue
                default_version_id = pol.get("DefaultVersionId")
                for ver in pol.get("PolicyVersionList", []):
                    is_default = ver.get("IsDefaultVersion", False)
                    ver_id = ver.get("VersionId")
                    if is_default or (default_version_id and ver_id == default_version_id):
                        doc = ver.get("Document")
                        if doc is not None:
                            norm_doc = normalize_policy_document(doc)
                            managed_policies[arn] = norm_doc
                            if norm_doc.get("_is_malformed"):
                                errors.append(
                                    f"Malformed managed policy document for ARN '{arn}': {norm_doc.get('_error')}"
                                )
                        break

            if resp.get("IsTruncated"):
                marker = resp.get("Marker")
                if not marker:
                    break
            else:
                break

        return all_users, all_groups, all_roles, managed_policies

    def _filter_roles(
        self, raw_roles: list[dict[str, Any]], errors: list[str]
    ) -> tuple[list[dict[str, Any]], int]:
        """
        Separate AWS service-linked roles from customer-created roles.

        AWS service-linked roles (path starting with '/aws-service-role/') are counted
        and excluded from customer roles to avoid false positives on AWS-managed resources.
        Customer roles have their trust policies and inline policies normalized.
        """
        customer_roles: list[dict[str, Any]] = []
        service_linked_count = 0

        for role in raw_roles:
            path = role.get("Path", "")
            r_name = role.get("RoleName", "Unknown")
            if path.startswith("/aws-service-role/"):
                service_linked_count += 1
                continue

            # Customer role: normalize assume role policy and inline policies
            if "AssumeRolePolicyDocument" in role:
                norm_trust = normalize_policy_document(role["AssumeRolePolicyDocument"])
                role["AssumeRolePolicyDocument"] = norm_trust
                if norm_trust.get("_is_malformed"):
                    errors.append(
                        f"Malformed trust policy for role '{r_name}': {norm_trust.get('_error')}"
                    )

            for inline_pol in role.get("RolePolicyList", []):
                if "PolicyDocument" in inline_pol:
                    norm_doc = normalize_policy_document(inline_pol["PolicyDocument"])
                    inline_pol["PolicyDocument"] = norm_doc
                    if norm_doc.get("_is_malformed"):
                        errors.append(
                            f"Malformed inline policy document for role '{r_name}', "
                            f"policy '{inline_pol.get('PolicyName')}': {norm_doc.get('_error')}"
                        )

            role["is_service_linked"] = False
            customer_roles.append(role)

        return customer_roles, service_linked_count

    def _resolve_missing_managed_policies(
        self,
        iam_client: Any,
        users: list[dict[str, Any]],
        groups: list[dict[str, Any]],
        roles: list[dict[str, Any]],
        managed_policies: dict[str, Any],
        errors: list[str],
    ) -> list[dict[str, Any]]:
        """
        Fetch active policy documents for attached managed policies not in GetAccountAuthorizationDetails.

        Queries are cached in managed_policies by PolicyArn to avoid duplicate requests.
        Tracks affected identities, operations, and error details for partial assessment tracking.
        """
        policy_to_identities: dict[str, list[dict[str, str]]] = {}
        policy_fetch_errors: list[dict[str, Any]] = []

        for user in users:
            u_name = user.get("UserName", "Unknown")
            for att in user.get("AttachedManagedPolicies", []):
                if arn := att.get("PolicyArn"):
                    policy_to_identities.setdefault(arn, []).append({
                        "type": "user",
                        "name": u_name,
                        "arn": user.get("Arn", ""),
                    })

        for group in groups:
            g_name = group.get("GroupName", "Unknown")
            for att in group.get("AttachedManagedPolicies", []):
                if arn := att.get("PolicyArn"):
                    policy_to_identities.setdefault(arn, []).append({
                        "type": "group",
                        "name": g_name,
                        "arn": group.get("Arn", ""),
                    })

        for role in roles:
            r_name = role.get("RoleName", "Unknown")
            for att in role.get("AttachedManagedPolicies", []):
                if arn := att.get("PolicyArn"):
                    policy_to_identities.setdefault(arn, []).append({
                        "type": "role",
                        "name": r_name,
                        "arn": role.get("Arn", ""),
                    })

        for arn in sorted(policy_to_identities.keys()):
            if arn in managed_policies:
                continue

            affected = policy_to_identities.get(arn, [])
            ident_summary = ", ".join(f"{i['type']}:{i['name']}" for i in affected)

            try:
                policy_resp = iam_client.get_policy(PolicyArn=arn)
                default_version_id = policy_resp.get("Policy", {}).get("DefaultVersionId")
                if not default_version_id:
                    err_msg = f"No default version ID found for policy {arn} attached to [{ident_summary}]"
                    errors.append(err_msg)
                    policy_fetch_errors.append({
                        "policy_arn": arn,
                        "operation": "iam:GetPolicy",
                        "affected_identities": affected,
                        "error": err_msg,
                        "error_code": "NoDefaultVersionId",
                    })
                    continue

                version_resp = iam_client.get_policy_version(
                    PolicyArn=arn,
                    VersionId=default_version_id,
                )
                raw_doc = version_resp.get("PolicyVersion", {}).get("Document")
                if raw_doc is not None:
                    norm_doc = normalize_policy_document(raw_doc)
                    managed_policies[arn] = norm_doc
                    if norm_doc.get("_is_malformed"):
                        errors.append(
                            f"Malformed managed policy document for ARN '{arn}' attached to [{ident_summary}]: {norm_doc.get('_error')}"
                        )
                else:
                    err_msg = f"No document found for policy {arn} version {default_version_id} attached to [{ident_summary}]"
                    errors.append(err_msg)
                    policy_fetch_errors.append({
                        "policy_arn": arn,
                        "operation": "iam:GetPolicyVersion",
                        "version_id": default_version_id,
                        "affected_identities": affected,
                        "error": err_msg,
                        "error_code": "EmptyDocument",
                    })
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "Unknown")
                msg = exc.response.get("Error", {}).get("Message", str(exc))
                op = "iam:GetPolicy" if "default_version_id" not in locals() else "iam:GetPolicyVersion"
                err_msg = f"Failed to fetch policy document for {arn} [{code}]: {msg} (attached to [{ident_summary}])"
                errors.append(err_msg)
                policy_fetch_errors.append({
                    "policy_arn": arn,
                    "operation": op,
                    "affected_identities": affected,
                    "error": err_msg,
                    "error_code": code,
                })
            except Exception as exc:
                err_msg = f"Unexpected error fetching policy document for {arn}: {exc} (attached to [{ident_summary}])"
                errors.append(err_msg)
                policy_fetch_errors.append({
                    "policy_arn": arn,
                    "operation": "unknown",
                    "affected_identities": affected,
                    "error": err_msg,
                    "error_code": "UnexpectedException",
                })

        return policy_fetch_errors
