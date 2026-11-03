"""
Unit tests for CloudSentinel IAM Security Rules.

Tests cover:
- IAM-001 (CIS 1.5): Root Account MFA
- IAM-002 (CIS 1.4): Root Account Access Key
- IAM-003 (CIS 1.15): IAM Users Receive Permissions Only Through Groups
- IAM-004 (CIS 1.16): Overly Permissive Administrative Privileges (*:*)
"""

import pytest
from cloudsentinel.models.finding import Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.rules.iam import (
    IAMRootMFARule,
    IAMRootAccessKeyRule,
    IAMUserGroupPermissionsRule,
    IAMAdminAccessRule,
)


# ============================================================================
# IAM-001 Tests: Root Account MFA
# ============================================================================

class TestIAMRootMFARule:
    """Tests for IAM-001 (CIS 1.5): Root Account MFA."""

    def test_root_mfa_enabled_compliant(self):
        rule = IAMRootMFARule()
        data = {
            "account_summary": {
                "status": "CONFIGURED",
                "data": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
                "error": None,
            }
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_root_mfa_disabled_generates_high_finding(self):
        rule = IAMRootMFARule()
        data = {
            "account_summary": {
                "status": "CONFIGURED",
                "data": {"AccountMFAEnabled": 0, "AccountAccessKeysPresent": 0},
                "error": None,
            }
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "IAM-001"
        assert f.title == "Root Account MFA Not Enabled"
        assert f.severity == Severity.HIGH
        assert f.cis_id == "1.5"
        assert f.resource_id == "arn:aws:iam:::root"
        assert f.evidence["AccountMFAEnabled"] == 0
        assert f.evidence["root_account"] is True

    def test_missing_account_summary_marks_unassessed(self):
        rule = IAMRootMFARule()
        summary = ExecutionSummary(total_checks=1)
        data = {}  # No account_summary

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("IAM-001" in err for err in summary.errors)

    def test_access_denied_account_summary_marks_unassessed_not_compliant(self):
        rule = IAMRootMFARule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "account_summary": {
                "status": "ACCESS_DENIED",
                "data": {},
                "error": "AccessDenied: User is not authorized to perform iam:GetAccountSummary",
            }
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("AccessDenied" in err for err in summary.errors)


# ============================================================================
# IAM-002 Tests: Root Account Access Key
# ============================================================================

class TestIAMRootAccessKeyRule:
    """Tests for IAM-002 (CIS 1.4): Root Account Access Key."""

    def test_root_access_key_absent_compliant(self):
        rule = IAMRootAccessKeyRule()
        data = {
            "account_summary": {
                "status": "CONFIGURED",
                "data": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
                "error": None,
            }
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_root_access_key_present_generates_critical_finding(self):
        rule = IAMRootAccessKeyRule()
        data = {
            "account_summary": {
                "status": "CONFIGURED",
                "data": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 1},
                "error": None,
            }
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "IAM-002"
        assert f.title == "Root Account Active Access Key Detected"
        assert f.severity == Severity.CRITICAL
        assert f.cis_id == "1.4"
        assert f.resource_id == "arn:aws:iam:::root"
        assert f.evidence["AccountAccessKeysPresent"] == 1
        assert f.evidence["root_account"] is True

    def test_missing_account_summary_marks_unassessed(self):
        rule = IAMRootAccessKeyRule()
        summary = ExecutionSummary(total_checks=1)
        data = {"account_summary": {"status": "ERROR", "data": {}, "error": "Internal Error"}}

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("IAM-002" in err for err in summary.errors)


# ============================================================================
# IAM-003 Tests: Users Receive Permissions Only Through Groups
# ============================================================================

class TestIAMUserGroupPermissionsRule:
    """Tests for IAM-003 (CIS 1.15): Group-based permission assignment."""

    def test_user_with_inline_policy_generates_medium_finding(self):
        rule = IAMUserGroupPermissionsRule()
        data = {
            "users": [
                {
                    "UserName": "bob",
                    "Arn": "arn:aws:iam::123456789012:user/bob",
                    "UserPolicyList": [{"PolicyName": "BobDirectInline"}],
                    "AttachedManagedPolicies": [],
                    "GroupList": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "IAM-003"
        assert f.severity == Severity.MEDIUM
        assert f.cis_id == "1.15"
        assert f.resource_id == "arn:aws:iam::123456789012:user/bob"
        assert f.evidence["direct_inline_policies"] == ["BobDirectInline"]
        assert f.evidence["direct_attached_managed_policies"] == []
        assert f.evidence["direct_policy_count"] == 1

    def test_user_with_attached_managed_policy_generates_finding(self):
        rule = IAMUserGroupPermissionsRule()
        data = {
            "users": [
                {
                    "UserName": "carol",
                    "Arn": "arn:aws:iam::123456789012:user/carol",
                    "UserPolicyList": [],
                    "AttachedManagedPolicies": [
                        {"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
                    ],
                    "GroupList": ["Developers"],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.resource_id == "arn:aws:iam::123456789012:user/carol"
        assert "arn:aws:iam::aws:policy/ReadOnlyAccess" in f.evidence["direct_attached_managed_policies"]
        assert f.evidence["group_memberships"] == ["Developers"]

    def test_user_with_both_inline_and_managed_policies(self):
        rule = IAMUserGroupPermissionsRule()
        data = {
            "users": [
                {
                    "UserName": "dan",
                    "Arn": "arn:aws:iam::123456789012:user/dan",
                    "UserPolicyList": [{"PolicyName": "DanInline"}],
                    "AttachedManagedPolicies": [
                        {"PolicyName": "AmazonS3FullAccess", "PolicyArn": "arn:aws:iam::aws:policy/AmazonS3FullAccess"}
                    ],
                    "GroupList": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        assert findings[0].evidence["direct_policy_count"] == 2

    def test_user_with_no_direct_policies_compliant(self):
        rule = IAMUserGroupPermissionsRule()
        data = {
            "users": [
                {
                    "UserName": "clean_user",
                    "Arn": "arn:aws:iam::123456789012:user/clean_user",
                    "UserPolicyList": [],
                    "AttachedManagedPolicies": [],
                    "GroupList": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_user_with_group_membership_and_group_policies_compliant(self):
        rule = IAMUserGroupPermissionsRule()
        data = {
            "users": [
                {
                    "UserName": "grouped_user",
                    "Arn": "arn:aws:iam::123456789012:user/grouped_user",
                    "UserPolicyList": [],
                    "AttachedManagedPolicies": [],
                    "GroupList": ["SecurityAuditors", "Engineering"],
                }
            ],
            "groups": [
                {
                    "GroupName": "SecurityAuditors",
                    "GroupPolicyList": [{"PolicyName": "AuditPolicy"}],
                    "AttachedManagedPolicies": [{"PolicyName": "SecurityAudit"}],
                }
            ],
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_multiple_users_evaluated_independently(self):
        rule = IAMUserGroupPermissionsRule()
        data = {
            "users": [
                {
                    "UserName": "clean_user1",
                    "Arn": "arn:aws:iam::123456789012:user/clean_user1",
                    "UserPolicyList": [],
                    "AttachedManagedPolicies": [],
                    "GroupList": ["Admins"],
                },
                {
                    "UserName": "dirty_user2",
                    "Arn": "arn:aws:iam::123456789012:user/dirty_user2",
                    "UserPolicyList": [{"PolicyName": "DirectPolicy"}],
                    "AttachedManagedPolicies": [],
                    "GroupList": ["Admins"],
                },
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        assert findings[0].resource_id == "arn:aws:iam::123456789012:user/dirty_user2"


# ============================================================================
# IAM-004 Tests: Overly Permissive Administrative Privileges (*:*)
# ============================================================================

class TestIAMAdminAccessRule:
    """Tests for IAM-004 (CIS 1.16): Broad administrative wildcard grants."""

    def test_exact_wildcard_inline_policy_on_user_generates_critical_finding(self):
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "admin_user",
                    "Arn": "arn:aws:iam::123456789012:user/admin_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "DirectRoot",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ],
            "groups": [],
            "roles": [],
            "managed_policies": {},
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "IAM-004"
        assert f.severity == Severity.CRITICAL
        assert f.cis_id == "1.16"
        assert f.resource_id == "arn:aws:iam::123456789012:user/admin_user"
        assert f.evidence["identity_type"] == "user"
        assert f.evidence["grant_count"] == 1
        assert f.evidence["administrative_grants"][0]["action"] == ["*"]
        assert f.evidence["administrative_grants"][0]["resource"] == ["*"]
        assert f.evidence["administrative_grants"][0]["has_condition"] is False

    def test_scalar_action_and_resource_matching(self):
        rule = IAMAdminAccessRule()
        data = {
            "groups": [
                {
                    "GroupName": "Admins",
                    "Arn": "arn:aws:iam::123456789012:group/Admins",
                    "GroupPolicyList": [
                        {
                            "PolicyName": "ScalarAdmin",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "Action": "*", "Resource": "*"}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.HIGH
        assert f.resource_id == "arn:aws:iam::123456789012:group/Admins"

    def test_attached_customer_managed_policy_on_customer_role(self):
        rule = IAMAdminAccessRule()
        policy_arn = "arn:aws:iam::123456789012:policy/CustomSuperAdmin"
        data = {
            "roles": [
                {
                    "RoleName": "CiCdDeploymentRole",
                    "Arn": "arn:aws:iam::123456789012:role/CiCdDeploymentRole",
                    "RolePolicyList": [],
                    "AttachedManagedPolicies": [
                        {"PolicyName": "CustomSuperAdmin", "PolicyArn": policy_arn}
                    ],
                }
            ],
            "managed_policies": {
                policy_arn: {
                    "Statement": [
                        {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}
                    ]
                }
            },
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.HIGH
        assert f.resource_id == "arn:aws:iam::123456789012:role/CiCdDeploymentRole"
        assert f.evidence["administrative_grants"][0]["policy_arn"] == policy_arn

    def test_aws_managed_administrator_access_policy(self):
        rule = IAMAdminAccessRule()
        admin_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
        data = {
            "users": [
                {
                    "UserName": "eve",
                    "Arn": "arn:aws:iam::123456789012:user/eve",
                    "UserPolicyList": [],
                    "AttachedManagedPolicies": [
                        {"PolicyName": "AdministratorAccess", "PolicyArn": admin_arn}
                    ],
                }
            ],
            "managed_policies": {
                admin_arn: {
                    "Statement": [
                        {"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}
                    ]
                }
            },
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        assert findings[0].severity == Severity.CRITICAL

    def test_not_action_preservation_does_not_flag(self):
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "restricted_user",
                    "Arn": "arn:aws:iam::123456789012:user/restricted_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "NotActionDeny",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Deny", "NotAction": ["s3:*"], "Resource": ["*"]}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_explicit_deny_statement_does_not_flag(self):
        rule = IAMAdminAccessRule()
        data = {
            "roles": [
                {
                    "RoleName": "DenyAllRole",
                    "Arn": "arn:aws:iam::123456789012:role/DenyAllRole",
                    "RolePolicyList": [
                        {
                            "PolicyName": "ExplicitDenyAll",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Deny", "Action": ["*"], "Resource": ["*"]}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_service_specific_wildcard_does_not_flag(self):
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "s3_admin",
                    "Arn": "arn:aws:iam::123456789012:user/s3_admin",
                    "UserPolicyList": [
                        {
                            "PolicyName": "S3WildcardOnly",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "Action": ["s3:*"], "Resource": ["*"]}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_wildcard_with_restricted_resource_does_not_flag(self):
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "scoped_user",
                    "Arn": "arn:aws:iam::123456789012:user/scoped_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "AllActionsScopedBucket",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "Action": ["*"], "Resource": ["arn:aws:s3:::mybucket/*"]}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_conditional_allow_statement_flagged_with_condition_preserved(self):
        rule = IAMAdminAccessRule()
        cond_block = {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}
        data = {
            "roles": [
                {
                    "RoleName": "IpRestrictedAdmin",
                    "Arn": "arn:aws:iam::123456789012:role/IpRestrictedAdmin",
                    "RolePolicyList": [
                        {
                            "PolicyName": "ConditionalAdmin",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": ["*"],
                                        "Resource": ["*"],
                                        "Condition": cond_block,
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        grant = findings[0].evidence["administrative_grants"][0]
        assert grant["has_condition"] is True
        assert grant["condition"] == cond_block

    def test_missing_or_malformed_policy_tracks_partial_status(self):
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "users": [
                {
                    "UserName": "broken_policy_user",
                    "Arn": "arn:aws:iam::123456789012:user/broken_policy_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "MalformedPolicy",
                            "PolicyDocument": {
                                "Statement": [],
                                "_is_malformed": True,
                                "_error": "JSON parse failed",
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [
                        {
                            "PolicyName": "MissingManagedDoc",
                            "PolicyArn": "arn:aws:iam::123456789012:policy/MissingDoc",
                        }
                    ],
                }
            ],
            "managed_policies": {},  # MissingDoc not in managed_policies
        }
        findings = rule.evaluate(data, execution_summary=summary)
        # Cannot prove admin grant, but must NOT treat as completely clean without tracking limitations
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("IAM-004" in err for err in summary.errors)

    def test_duplicate_managed_policy_consolidated_per_identity(self):
        rule = IAMAdminAccessRule()
        admin_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
        data = {
            "users": [
                {
                    "UserName": "multi_admin_user",
                    "Arn": "arn:aws:iam::123456789012:user/multi_admin_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "InlineAdmin",
                            "PolicyDocument": {
                                "Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [
                        {"PolicyName": "AdministratorAccess", "PolicyArn": admin_arn}
                    ],
                }
            ],
            "managed_policies": {
                admin_arn: {
                    "Statement": [{"Effect": "Allow", "Action": ["*"], "Resource": ["*"]}]
                }
            },
        }
        findings = rule.evaluate(data)
        # Exactly ONE finding per identity, aggregating both grants in evidence
        assert len(findings) == 1
        f = findings[0]
        assert f.resource_id == "arn:aws:iam::123456789012:user/multi_admin_user"
        assert f.evidence["grant_count"] == 2

    def test_not_action_string_on_user_generates_critical_finding(self):
        """NotAction as single string on direct user generates CRITICAL finding with not_action_broad_grant."""
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "not_action_user",
                    "Arn": "arn:aws:iam::123456789012:user/not_action_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "NotActionUserPolicy",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "NotAction": "iam:DeleteUser", "Resource": "*"}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.rule_id == "IAM-004"
        assert f.severity == Severity.CRITICAL
        assert f.resource_id == "arn:aws:iam::123456789012:user/not_action_user"
        assert f.evidence["grant_count"] == 1
        grant = f.evidence["administrative_grants"][0]
        assert grant["grant_type"] == "not_action_broad_grant"
        assert grant["not_action"] == ["iam:DeleteUser"]
        assert grant["action"] is None
        assert grant["resource"] == "*"
        assert grant["has_condition"] is False
        assert grant["condition"] is None

    def test_not_action_list_on_group_generates_high_finding(self):
        """NotAction list of exclusions on IAM group generates HIGH finding."""
        rule = IAMAdminAccessRule()
        data = {
            "groups": [
                {
                    "GroupName": "AdminsGroup",
                    "Arn": "arn:aws:iam::123456789012:group/AdminsGroup",
                    "GroupPolicyList": [
                        {
                            "PolicyName": "NotActionGroupPolicy",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "NotAction": ["iam:DeleteUser", "iam:DeleteRole"],
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.HIGH
        assert f.resource_id == "arn:aws:iam::123456789012:group/AdminsGroup"
        grant = f.evidence["administrative_grants"][0]
        assert grant["grant_type"] == "not_action_broad_grant"
        assert grant["not_action"] == ["iam:DeleteUser", "iam:DeleteRole"]
        assert grant["action"] is None

    def test_not_action_attached_managed_policy_on_role_generates_high_finding(self):
        """Attached managed policy with NotAction evaluated on role generates HIGH finding."""
        rule = IAMAdminAccessRule()
        pol_arn = "arn:aws:iam::123456789012:policy/BroadNotActionPolicy"
        data = {
            "roles": [
                {
                    "RoleName": "DeployerRole",
                    "Arn": "arn:aws:iam::123456789012:role/DeployerRole",
                    "RolePolicyList": [],
                    "AttachedManagedPolicies": [
                        {"PolicyName": "BroadNotActionPolicy", "PolicyArn": pol_arn}
                    ],
                }
            ],
            "managed_policies": {
                pol_arn: {
                    "Statement": [
                        {"Effect": "Allow", "NotAction": ["s3:*"], "Resource": "*"}
                    ]
                }
            },
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.HIGH
        assert f.resource_id == "arn:aws:iam::123456789012:role/DeployerRole"
        grant = f.evidence["administrative_grants"][0]
        assert grant["policy_type"] == "attached_managed"
        assert grant["grant_type"] == "not_action_broad_grant"
        assert grant["not_action"] == ["s3:*"]

    def test_not_action_with_iam_wildcard_exclusion_behavior(self):
        """Service-wide exclusion of iam:* sets iam_excluded flag while preserving broad grant evidence."""
        rule = IAMAdminAccessRule()
        data = {
            "roles": [
                {
                    "RoleName": "PowerUserRole",
                    "Arn": "arn:aws:iam::123456789012:role/PowerUserRole",
                    "RolePolicyList": [
                        {
                            "PolicyName": "PowerUserStyle",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "NotAction": ["iam:*", "organizations:*"],
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.HIGH
        grant = f.evidence["administrative_grants"][0]
        assert grant["grant_type"] == "not_action_broad_grant"
        assert grant["iam_excluded"] is True
        assert grant["not_action"] == ["iam:*", "organizations:*"]

    def test_not_action_wildcard_alone_does_not_flag(self):
        """NotAction containing only '*' allows zero actions (All minus All = empty set) and generates 0 findings."""
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "negated_all_user",
                    "Arn": "arn:aws:iam::123456789012:user/negated_all_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "NegateAll",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "NotAction": "*", "Resource": "*"}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_not_action_list_containing_wildcard_does_not_flag(self):
        """NotAction list containing '*' negates all actions and generates 0 findings."""
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "negated_list_all_user",
                    "Arn": "arn:aws:iam::123456789012:user/negated_list_all_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "NegateListAll",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "NotAction": ["s3:GetObject", "*"], "Resource": "*"}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_not_action_conditional_grant_preserves_condition(self):
        """Conditional NotAction statement generates finding with condition preserved."""
        rule = IAMAdminAccessRule()
        mfa_cond = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
        data = {
            "roles": [
                {
                    "RoleName": "MfaRestrictedRole",
                    "Arn": "arn:aws:iam::123456789012:role/MfaRestrictedRole",
                    "RolePolicyList": [
                        {
                            "PolicyName": "ConditionalNotAction",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "NotAction": ["iam:DeleteUser"],
                                        "Resource": "*",
                                        "Condition": mfa_cond,
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        grant = findings[0].evidence["administrative_grants"][0]
        assert grant["grant_type"] == "not_action_broad_grant"
        assert grant["has_condition"] is True
        assert grant["condition"] == mfa_cond

    def test_not_action_deny_effect_does_not_flag(self):
        """Effect: Deny with NotAction never grants privileges and generates 0 findings."""
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "deny_user",
                    "Arn": "arn:aws:iam::123456789012:user/deny_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "DenyNotAction",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Deny", "NotAction": ["iam:DeleteUser"], "Resource": "*"}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_not_action_scoped_resource_does_not_flag(self):
        """Allow with NotAction on a resource-scoped ARN does not grant account-wide access and generates 0 findings."""
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "scoped_user",
                    "Arn": "arn:aws:iam::123456789012:user/scoped_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "ScopedNotAction",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "NotAction": "iam:DeleteUser",
                                        "Resource": "arn:aws:s3:::example-bucket/*",
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_not_resource_without_resource_wildcard_does_not_flag(self):
        """Statement with NotResource and lacking literal Resource: '*' is not treated as wildcard resource grant."""
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "not_resource_user",
                    "Arn": "arn:aws:iam::123456789012:user/not_resource_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "NotResourcePolicy",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "NotAction": "iam:DeleteUser",
                                        "NotResource": "arn:aws:s3:::example-bucket/*",
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert findings == []

    def test_not_action_with_both_action_and_not_action_tracks_unassessed(self):
        """Contradictory statement containing both Action and NotAction is marked unassessed with PARTIAL status."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "users": [
                {
                    "UserName": "contradictory_user",
                    "Arn": "arn:aws:iam::123456789012:user/contradictory_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "ContradictoryPolicy",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "Action": "*",
                                        "NotAction": "iam:DeleteUser",
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("both 'Action' and 'NotAction'" in err for err in summary.errors)

    def test_not_action_empty_list_tracks_unassessed(self):
        """Empty NotAction list cannot be assessed deterministically and is marked unassessed with PARTIAL status."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "users": [
                {
                    "UserName": "empty_not_action_user",
                    "Arn": "arn:aws:iam::123456789012:user/empty_not_action_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "EmptyNotActionPolicy",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "NotAction": [], "Resource": "*"}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("NotAction is empty" in err for err in summary.errors)

    def test_not_action_malformed_non_string_element_tracks_unassessed(self):
        """NotAction list containing non-string integer element is rejected and marked unassessed."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "users": [
                {
                    "UserName": "corrupted_element_user",
                    "Arn": "arn:aws:iam::123456789012:user/corrupted_element_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "CorruptedNotAction",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "NotAction": ["iam:DeleteUser", 123],
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("NotAction list contains non-string" in err for err in summary.errors)

    def test_not_action_malformed_none_element_tracks_unassessed(self):
        """NotAction list containing None element is rejected and marked unassessed."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "users": [
                {
                    "UserName": "corrupted_none_user",
                    "Arn": "arn:aws:iam::123456789012:user/corrupted_none_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "CorruptedNoneNotAction",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "Allow",
                                        "NotAction": ["iam:DeleteUser", None],
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("NotAction list contains non-string" in err for err in summary.errors)

    def test_invalid_effect_tracks_unassessed(self):
        """Statement with invalid Effect value cannot be reliably assessed and is marked unassessed."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "users": [
                {
                    "UserName": "invalid_effect_user",
                    "Arn": "arn:aws:iam::123456789012:user/invalid_effect_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "InvalidEffectPolicy",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "INVALID_VALUE",
                                        "NotAction": "iam:DeleteUser",
                                        "Resource": "*",
                                    }
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("Statement Effect is invalid or malformed" in err for err in summary.errors)

    def test_mixed_action_and_not_action_statements_in_same_policy(self):
        """Policy with both non-admin Action statement and admin NotAction statement flags only the admin statement."""
        rule = IAMAdminAccessRule()
        data = {
            "users": [
                {
                    "UserName": "mixed_stmts_user",
                    "Arn": "arn:aws:iam::123456789012:user/mixed_stmts_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "MixedStatementsPolicy",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
                                    {"Effect": "Allow", "NotAction": "iam:DeleteUser", "Resource": "*"},
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data)
        assert len(findings) == 1
        f = findings[0]
        assert f.severity == Severity.CRITICAL
        assert f.evidence["grant_count"] == 1
        grant = f.evidence["administrative_grants"][0]
        assert grant["statement_index"] == 1
        assert grant["grant_type"] == "not_action_broad_grant"
        assert grant["not_action"] == ["iam:DeleteUser"]

    def test_malformed_collected_data_none_marks_partial(self):
        """collected_data=None is handled defensibly and marked PARTIAL without crashing."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        findings = rule.evaluate(None, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("Collected data is missing or malformed" in err for err in summary.errors)

    def test_multiple_unassessed_statements_within_one_policy(self):
        """Single policy containing multiple malformed/unassessed statements tracks each statement."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "users": [
                {
                    "UserName": "multi_unassessed_stmt_user",
                    "Arn": "arn:aws:iam::123456789012:user/multi_unassessed_stmt_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "MultiBadStmtPolicy",
                            "PolicyDocument": {
                                "Statement": [
                                    {
                                        "Effect": "INVALID_EFFECT",
                                        "Action": "*",
                                        "Resource": "*",
                                    },
                                    {
                                        "Effect": "Allow",
                                        "Action": "*",
                                        "NotAction": "s3:*",
                                        "Resource": "*",
                                    },
                                    {
                                        "Effect": "Allow",
                                        "NotAction": [],
                                        "Resource": "*",
                                    },
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        err = summary.errors[0]
        assert "IAM-004: 3 policy document(s) could not be assessed" in err
        assert "stmt_0 (Statement Effect is invalid or malformed: 'INVALID_EFFECT')" in err
        assert "stmt_1 (Statement contains contradictory elements: both 'Action' and 'NotAction' are present.)" in err
        assert "stmt_2 (Statement NotAction is empty.)" in err
        # Check counters remain unmutated by the rule (delegated to CLI fallback)
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 0

    def test_unassessed_statements_across_multiple_policies(self):
        """Unassessed statements across distinct inline and managed policies are tracked."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "users": [
                {
                    "UserName": "multi_policy_user",
                    "Arn": "arn:aws:iam::123456789012:user/multi_policy_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "InlineBad1",
                            "PolicyDocument": {
                                "Statement": [{"Effect": "Allow", "NotAction": [], "Resource": "*"}]
                            },
                        },
                        {
                            "PolicyName": "InlineBad2",
                            "PolicyDocument": {
                                "Statement": [{"Effect": "Allow", "NotAction": [123], "Resource": "*"}]
                            },
                        },
                    ],
                    "AttachedManagedPolicies": [
                        {
                            "PolicyName": "ManagedBad1",
                            "PolicyArn": "arn:aws:iam::123456789012:policy/ManagedBad1",
                        }
                    ],
                }
            ],
            "managed_policies": {
                "arn:aws:iam::123456789012:policy/ManagedBad1": {
                    "Statement": [{"Effect": "BOGUS_EFFECT", "Action": "*", "Resource": "*"}]
                }
            },
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        err = summary.errors[0]
        assert "IAM-004: 3 policy document(s) could not be assessed" in err
        assert "inline:InlineBad1:stmt_0 (Statement NotAction is empty.)" in err
        assert "inline:InlineBad2:stmt_0 (Statement NotAction list contains non-string" in err
        assert "managed:ManagedBad1:stmt_0 (Statement Effect is invalid or malformed: 'BOGUS_EFFECT')" in err
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 0

    def test_unassessed_across_multiple_identities(self):
        """Unassessed policies across users, groups, and roles are consolidated into summary."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        data = {
            "users": [
                {
                    "UserName": "bad_user",
                    "Arn": "arn:aws:iam::123456789012:user/bad_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "UserBadPol",
                            "PolicyDocument": {
                                "Statement": [{"Effect": "Allow", "NotAction": [], "Resource": "*"}]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ],
            "groups": [
                {
                    "GroupName": "bad_group",
                    "Arn": "arn:aws:iam::123456789012:group/bad_group",
                    "GroupPolicyList": [
                        {
                            "PolicyName": "GroupBadPol",
                            "PolicyDocument": {
                                "Statement": [{"Effect": "INVALID_VAL", "Action": "*", "Resource": "*"}]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ],
            "roles": [
                {
                    "RoleName": "bad_role",
                    "Arn": "arn:aws:iam::123456789012:role/bad_role",
                    "RolePolicyList": [
                        {
                            "PolicyName": "RoleBadPol",
                            "PolicyDocument": {
                                "Statement": [],
                                "_is_malformed": True,
                                "_error": "JSON parse error",
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ],
            "managed_policies": {},
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        err = summary.errors[0]
        assert "IAM-004: 3 policy document(s) could not be assessed" in err
        assert "user:bad_user:inline:UserBadPol:stmt_0" in err
        assert "group:bad_group:inline:GroupBadPol:stmt_0" in err
        assert "role:bad_role:inline:RoleBadPol" in err
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 0

    def test_valid_admin_grant_and_unassessed_statement_in_same_scan(self):
        """Valid admin findings are preserved and generated even when unassessed statements exist."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        user_arn = "arn:aws:iam::123456789012:user/admin_with_bad_stmt"
        data = {
            "users": [
                {
                    "UserName": "admin_with_bad_stmt",
                    "Arn": user_arn,
                    "UserPolicyList": [
                        {
                            "PolicyName": "MixedAdminAndBadPolicy",
                            "PolicyDocument": {
                                "Statement": [
                                    # stmt 0: Valid admin grant
                                    {"Effect": "Allow", "Action": "*", "Resource": "*"},
                                    # stmt 1: Malformed / unassessed statement
                                    {"Effect": "Allow", "NotAction": [], "Resource": "*"},
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ]
        }
        findings = rule.evaluate(data, execution_summary=summary)
        # 1. Finding must be generated for the admin grant
        assert len(findings) == 1
        f = findings[0]
        assert f.resource_id == user_arn
        assert f.severity == Severity.CRITICAL
        assert f.evidence["grant_count"] == 1
        assert f.evidence["administrative_grants"][0]["grant_type"] == "action_wildcard"
        assert f.evidence["administrative_grants"][0]["statement_index"] == 0
        # 2. Unassessed statement is preserved in finding evidence
        assert len(f.evidence["unassessed_policies"]) == 1
        assert f.evidence["unassessed_policies"][0]["statement_index"] == 1
        assert f.evidence["unassessed_policies"][0]["reason"] == "Statement NotAction is empty."
        # 3. Execution summary reflects partial status and diagnostic error
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "IAM-004: 1 policy document(s) could not be assessed" in summary.errors[0]
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 0

    def test_multiple_identities_with_valid_administrative_findings(self):
        """Multiple identities with admin grants generate distinct findings with appropriate severities."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        user_arn = "arn:aws:iam::123456789012:user/alice_admin"
        group_arn = "arn:aws:iam::123456789012:group/ops_admin"
        role_arn = "arn:aws:iam::123456789012:role/deploy_admin"
        data = {
            "users": [
                {
                    "UserName": "alice_admin",
                    "Arn": user_arn,
                    "UserPolicyList": [
                        {
                            "PolicyName": "UserAdmin",
                            "PolicyDocument": {
                                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ],
            "groups": [
                {
                    "GroupName": "ops_admin",
                    "Arn": group_arn,
                    "GroupPolicyList": [
                        {
                            "PolicyName": "GroupAdmin",
                            "PolicyDocument": {
                                "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ],
            "roles": [
                {
                    "RoleName": "deploy_admin",
                    "Arn": role_arn,
                    "RolePolicyList": [
                        {
                            "PolicyName": "RoleAdmin",
                            "PolicyDocument": {
                                "Statement": [
                                    {"Effect": "Allow", "NotAction": "iam:DeleteUser", "Resource": "*"}
                                ]
                            },
                        }
                    ],
                    "AttachedManagedPolicies": [],
                }
            ],
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 3
        findings_by_arn = {f.resource_id: f for f in findings}
        assert user_arn in findings_by_arn
        assert group_arn in findings_by_arn
        assert role_arn in findings_by_arn

        # Verify User finding (CRITICAL)
        assert findings_by_arn[user_arn].severity == Severity.CRITICAL
        assert findings_by_arn[user_arn].evidence["grant_count"] == 1
        assert findings_by_arn[user_arn].evidence["administrative_grants"][0]["grant_type"] == "action_wildcard"

        # Verify Group finding (HIGH)
        assert findings_by_arn[group_arn].severity == Severity.HIGH
        assert findings_by_arn[group_arn].evidence["grant_count"] == 1
        assert findings_by_arn[group_arn].evidence["administrative_grants"][0]["grant_type"] == "action_wildcard"

        # Verify Role finding (HIGH)
        assert findings_by_arn[role_arn].severity == Severity.HIGH
        assert findings_by_arn[role_arn].evidence["grant_count"] == 1
        assert findings_by_arn[role_arn].evidence["administrative_grants"][0]["grant_type"] == "not_action_broad_grant"

        # All policies evaluated cleanly
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 0

    def test_exact_unassessed_diagnostic_count_and_truncation_behavior(self):
        """More than 5 unassessed items reports total count while truncating preview to first 5."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary(total_checks=1)
        users = [
            {
                "UserName": f"user_{i}",
                "Arn": f"arn:aws:iam::123456789012:user/user_{i}",
                "UserPolicyList": [
                    {
                        "PolicyName": f"BadPol_{i}",
                        "PolicyDocument": {
                            "Statement": [{"Effect": "Allow", "NotAction": [], "Resource": "*"}]
                        },
                    }
                ],
                "AttachedManagedPolicies": [],
            }
            for i in range(7)
        ]
        data = {"users": users}
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        err = summary.errors[0]
        # Exact total count must be 7
        assert "IAM-004: 7 policy document(s) could not be assessed" in err
        # First 5 must be in preview
        for i in range(5):
            assert f"user:user_{i}:inline:BadPol_{i}:stmt_0" in err
        # 6th and 7th (index 5 and 6) must NOT be in preview
        assert "user:user_5:" not in err
        assert "user:user_6:" not in err

    def test_scan_status_partial_when_unassessed_items_exist(self):
        """ScanStatus transitions from COMPLETE to PARTIAL when unassessed items are encountered."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary()
        assert summary.status == ScanStatus.COMPLETE
        assert summary.total_checks == 0
        assert summary.failed_checks == 0

        data = {
            "users": [
                {
                    "UserName": "partial_user",
                    "Arn": "arn:aws:iam::123456789012:user/partial_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "BadPolicy",
                            "PolicyDocument": {
                                "Statement": [{"Effect": "Allow", "NotAction": [], "Resource": "*"}]
                            },
                        }
                    ],
                }
            ]
        }
        rule.evaluate(data, execution_summary=summary)
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        # Counters remain unmutated by the rule (delegated to CLI fallback)
        assert summary.total_checks == 0
        assert summary.failed_checks == 0
        assert summary.successful_checks == 0

    def test_scan_status_complete_when_all_policies_assessed_cleanly(self):
        """ScanStatus remains COMPLETE when all policies across identities evaluate cleanly."""
        rule = IAMAdminAccessRule()
        summary = ExecutionSummary()
        assert summary.status == ScanStatus.COMPLETE

        data = {
            "users": [
                {
                    "UserName": "clean_user",
                    "Arn": "arn:aws:iam::123456789012:user/clean_user",
                    "UserPolicyList": [
                        {
                            "PolicyName": "NormalS3Policy",
                            "PolicyDocument": {
                                "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]
                            },
                        }
                    ],
                }
            ],
            "groups": [],
            "roles": [],
            "managed_policies": {},
        }
        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []
        # Counters remain unmutated by the rule
        assert summary.total_checks == 0
        assert summary.successful_checks == 0
        assert summary.failed_checks == 0


# ============================================================================
# IAM-003 Defensive Hardening & Summary Accounting Tests (Stage 3.9.2)
# ============================================================================

class TestIAMUserGroupPermissionsDefensiveAndAccounting:
    """Comprehensive tests for IAM-003 defensive hardening, unassessed policy accounting, and CLI fallback."""

    def test_missing_root_users_key_marks_partial(self):
        """Missing root 'users' key indicates malformed collector output and sets status PARTIAL."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {}

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "IAM-003: 'users' key is missing from collected data." in summary.errors[0]
        assert summary.total_checks == 0

    def test_users_field_explicit_none_marks_partial(self):
        """Explicit None value for 'users' key is malformed and sets status PARTIAL."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {"users": None}

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "IAM-003: 'users' field is malformed (expected list, got None)." in summary.errors[0]
        assert summary.total_checks == 0

    def test_non_list_users_field_marks_partial(self):
        """Non-list container for 'users' is malformed and sets status PARTIAL."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {"users": "invalid_users_container"}

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "IAM-003: 'users' field is malformed (expected list, got str)." in summary.errors[0]
        assert summary.total_checks == 0

    def test_empty_root_users_list_clean_success(self):
        """Legitimate empty account (users: []) evaluates cleanly with status COMPLETE and zero errors."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {"users": []}

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []
        assert summary.total_checks == 0

    def test_malformed_user_entries_skipped_and_tracked(self):
        """Non-dict user elements are skipped and tracked as unassessed items."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {"users": [None, "user_string", 123]}

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        err = summary.errors[0]
        assert "IAM-003: 3 policy attachment or identity item(s) could not be fully assessed" in err
        assert "user_index_0:malformed_entry" in err
        assert "user_index_1:malformed_entry" in err
        assert "user_index_2:malformed_entry" in err

    def test_missing_user_name_with_direct_policy(self):
        """User missing UserName preserves direct policy finding with fallback name and logs identity limitation."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        user_arn = "arn:aws:iam::123456789012:user/unnamed_user"
        data = {
            "users": [
                {
                    "Arn": user_arn,
                    "UserPolicyList": [{"PolicyName": "DirectInline"}],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        f = findings[0]
        assert f.resource_id == user_arn
        assert f.evidence["user_name"] == "UNKNOWN_USER_0"
        assert f.evidence["direct_inline_policies"] == ["DirectInline"]
        assert f.evidence["identity_metadata_note"] == "User identity metadata (UserName or Arn) was missing or invalid."
        assert summary.status == ScanStatus.PARTIAL
        assert any("user_index_0:missing_user_name" in err for err in summary.errors)

    def test_missing_arn_with_direct_policy(self):
        """User missing Arn preserves direct policy finding using convention ARN and logs identity limitation."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "bob_no_arn",
                    "UserPolicyList": [{"PolicyName": "DirectInline"}],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        f = findings[0]
        assert f.resource_id == "arn:aws:iam:::user/bob_no_arn"
        assert f.evidence["user_name"] == "bob_no_arn"
        assert f.evidence["identity_metadata_note"] == "User identity metadata (UserName or Arn) was missing or invalid."
        assert summary.status == ScanStatus.PARTIAL
        assert any("user:bob_no_arn:missing_arn" in err for err in summary.errors)

    def test_missing_both_user_name_and_arn_with_direct_policy(self):
        """User missing both UserName and Arn preserves finding with non-misleading fallback ID."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserPolicyList": [{"PolicyName": "DirectInline"}],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        f = findings[0]
        assert f.resource_id == "arn:aws:iam:::user/unnamed_user_index_0"
        assert f.evidence["user_name"] == "UNKNOWN_USER_0"
        assert f.evidence["identity_metadata_note"] == "User identity metadata (UserName or Arn) was missing or invalid."
        assert summary.status == ScanStatus.PARTIAL
        err = summary.errors[0]
        assert "user_index_0:missing_user_name" in err
        assert "user_index_0:missing_arn" in err

    def test_missing_optional_policy_fields_clean(self):
        """Omitted optional policy attachment fields are treated as clean empty lists."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "clean_user",
                    "Arn": "arn:aws:iam::123456789012:user/clean_user",
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_empty_optional_policy_lists_clean(self):
        """Explicit empty policy attachment lists evaluate cleanly as compliant."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "clean_user",
                    "Arn": "arn:aws:iam::123456789012:user/clean_user",
                    "UserPolicyList": [],
                    "AttachedManagedPolicies": [],
                    "GroupList": [],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_explicit_none_inline_policy_list_malformed(self):
        """Explicit None for UserPolicyList is malformed and tracked as unassessed container."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "null_inline_user",
                    "Arn": "arn:aws:iam::123456789012:user/null_inline_user",
                    "UserPolicyList": None,
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("user:null_inline_user:inline:null_container" in err for err in summary.errors)

    def test_explicit_none_managed_policy_list_malformed(self):
        """Explicit None for AttachedManagedPolicies is malformed and tracked as unassessed container."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "null_managed_user",
                    "Arn": "arn:aws:iam::123456789012:user/null_managed_user",
                    "AttachedManagedPolicies": None,
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("user:null_managed_user:managed:null_container" in err for err in summary.errors)

    def test_invalid_inline_policy_container_malformed(self):
        """Non-list container for UserPolicyList is malformed and tracked as unassessed container."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "bad_container_user",
                    "Arn": "arn:aws:iam::123456789012:user/bad_container_user",
                    "UserPolicyList": "invalid_string_container",
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("user:bad_container_user:inline:invalid_container" in err for err in summary.errors)

    def test_invalid_managed_policy_container_malformed(self):
        """Non-list container for AttachedManagedPolicies is malformed and tracked as unassessed container."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "bad_container_user",
                    "Arn": "arn:aws:iam::123456789012:user/bad_container_user",
                    "AttachedManagedPolicies": 12345,
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert any("user:bad_container_user:managed:invalid_container" in err for err in summary.errors)

    def test_malformed_inline_policy_elements(self):
        """Non-dict elements or dicts missing valid PolicyName are skipped and tracked."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "bad_elements_user",
                    "Arn": "arn:aws:iam::123456789012:user/bad_elements_user",
                    "UserPolicyList": [None, 123, "string_element", {}, {"PolicyName": ""}, {"PolicyName": "   "}],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        err = summary.errors[0]
        assert "6 policy attachment or identity item(s) could not be fully assessed" in err
        assert "inline_index_0:malformed_entry" in err
        assert "inline_index_3:missing_policy_name" in err

    def test_malformed_managed_policy_elements(self):
        """Non-dict elements or dicts missing PolicyArn and PolicyName are skipped and tracked."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "bad_elements_user",
                    "Arn": "arn:aws:iam::123456789012:user/bad_elements_user",
                    "AttachedManagedPolicies": [None, 123, "string_element", {}, {"PolicyArn": "", "PolicyName": ""}],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        err = summary.errors[0]
        assert "5 policy attachment or identity item(s) could not be fully assessed" in err
        assert "managed_index_0:malformed_entry" in err
        assert "managed_index_3:missing_policy_identifier" in err

    def test_valid_and_malformed_inline_attachments_together(self):
        """Valid direct inline policies generate finding while malformed elements are tracked."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "mixed_inline_user",
                    "Arn": "arn:aws:iam::123456789012:user/mixed_inline_user",
                    "UserPolicyList": [{"PolicyName": "ValidInline"}, None],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        assert findings[0].evidence["direct_inline_policies"] == ["ValidInline"]
        assert summary.status == ScanStatus.PARTIAL
        assert any("user:mixed_inline_user:inline_index_1:malformed_entry" in err for err in summary.errors)

    def test_valid_and_malformed_managed_attachments_together(self):
        """Valid direct managed policies generate finding while malformed elements are tracked."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "mixed_managed_user",
                    "Arn": "arn:aws:iam::123456789012:user/mixed_managed_user",
                    "AttachedManagedPolicies": [
                        {"PolicyName": "ValidPolicy", "PolicyArn": "arn:aws:iam::aws:policy/ValidPolicy"},
                        None,
                    ],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        assert findings[0].evidence["direct_attached_managed_policies"] == ["arn:aws:iam::aws:policy/ValidPolicy"]
        assert summary.status == ScanStatus.PARTIAL
        assert any("user:mixed_managed_user:managed_index_1:malformed_entry" in err for err in summary.errors)

    def test_valid_violating_user_alongside_malformed_user(self):
        """Valid violating user is flagged even when an adjacent user is malformed."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "valid_violator",
                    "Arn": "arn:aws:iam::123456789012:user/valid_violator",
                    "UserPolicyList": [{"PolicyName": "DirectPol"}],
                },
                None,
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        assert findings[0].resource_id == "arn:aws:iam::123456789012:user/valid_violator"
        assert summary.status == ScanStatus.PARTIAL
        assert any("user_index_1:malformed_entry" in err for err in summary.errors)

    def test_multiple_malformed_attachments_single_diagnostic(self):
        """Multiple malformed attachments across users are aggregated into exactly one diagnostic error."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "user_a",
                    "Arn": "arn:aws:iam::123456789012:user/user_a",
                    "UserPolicyList": [None, "str"],
                },
                {
                    "UserName": "user_b",
                    "Arn": "arn:aws:iam::123456789012:user/user_b",
                    "AttachedManagedPolicies": [None, 123],
                },
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "4 policy attachment or identity item(s) could not be fully assessed" in summary.errors[0]

    def test_grouplist_missing_or_empty_clean(self):
        """Missing or empty GroupList produces clean contextual evidence with zero errors."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "direct_user",
                    "Arn": "arn:aws:iam::123456789012:user/direct_user",
                    "UserPolicyList": [{"PolicyName": "Pol1"}],
                    "GroupList": [],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        assert findings[0].evidence["group_memberships"] == []
        assert "group_data_note" not in findings[0].evidence
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_grouplist_explicit_none_or_invalid_container_evidence_note(self):
        """Explicit None or invalid container for GroupList notes evidence limitation without marking scan PARTIAL."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "direct_user",
                    "Arn": "arn:aws:iam::123456789012:user/direct_user",
                    "UserPolicyList": [{"PolicyName": "Pol1"}],
                    "GroupList": None,
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        f = findings[0]
        assert f.evidence["group_memberships"] == []
        assert f.evidence["group_data_note"] == "Group membership evidence was partially malformed or unavailable."
        assert "(Note: Group membership data was partially malformed or unavailable)." in f.evidence["assessment"]
        # Critical invariant: GroupList defect alone does NOT mark scan PARTIAL or append errors
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_grouplist_mixed_valid_and_malformed_elements(self):
        """Mixed valid and malformed group elements preserve valid names and note limitation without setting PARTIAL."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()
        data = {
            "users": [
                {
                    "UserName": "direct_user",
                    "Arn": "arn:aws:iam::123456789012:user/direct_user",
                    "UserPolicyList": [{"PolicyName": "Pol1"}],
                    "GroupList": ["Developers", None, 123, {"GroupName": "Admins"}],
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=summary)
        assert len(findings) == 1
        f = findings[0]
        assert f.evidence["group_memberships"] == ["Developers", "Admins"]
        assert f.evidence["group_data_note"] == "Group membership evidence was partially malformed or unavailable."
        assert "(Note: Group membership data was partially malformed or unavailable)." in f.evidence["assessment"]
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_diagnostic_deduplication_does_not_cause_false_success(self, monkeypatch):
        """
        Exercise the real CLI fallback path (cli.run_scan) evaluating the same malformed
        IAM-003 payload twice sequentially using the same ExecutionSummary instance.

        Confirms:
        - Evaluation 1: total_checks=1, failed_checks=1, successful_checks=0, errors=1, status=PARTIAL
        - Evaluation 2: total_checks=2, failed_checks=2, successful_checks=0, errors=2, status=PARTIAL
        - Multiple malformed entries on one user produce only 1 failed check per evaluation
        - Zero phantom successes occur on repeated evaluation
        """
        import argparse
        import cloudsentinel.cli as cli
        from cloudsentinel.cli import DOMAIN_REGISTRY, IAMCollector, run_scan
        from cloudsentinel.session import CallerIdentity, SessionManager

        # 1. Multi-malformed input: 1 user containing two distinct malformed policy containers
        malformed_data = {
            "users": [
                {
                    "UserName": "user_with_multi_malformed_policies",
                    "Arn": "arn:aws:iam::123456789012:user/user_with_multi_malformed_policies",
                    "UserPolicyList": None,          # Malformed container 1
                    "AttachedManagedPolicies": 123,  # Malformed container 2
                }
            ]
        }

        # 2. Mock pre-flight authentication and collector output
        dummy_identity = CallerIdentity(
            account_id="123456789012",
            arn="arn:aws:iam::123456789012:root",
            user_id="123456789012",
        )
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: dummy_identity)
        monkeypatch.setattr("cloudsentinel.cli.IAMCollector.collect", lambda self, *a, **k: malformed_data)

        # 3. Configure domain registry with two consecutive IAMUserGroupPermissionsRule evaluations
        monkeypatch.setitem(
            DOMAIN_REGISTRY,
            "iam",
            (IAMCollector, [IAMUserGroupPermissionsRule, IAMUserGroupPermissionsRule]),
        )

        # 4. Spy on invoke_rule to verify the summary state immediately after the first evaluation completes
        shared_summary = None
        call_count = 0
        state_after_eval_1 = {}

        original_invoke_rule = cli.invoke_rule

        def spy_invoke_rule(rule, collected_data, summary):
            nonlocal shared_summary, call_count
            if shared_summary is None:
                shared_summary = summary
            else:
                # Explicit assertion that both invocations receive the exact same ExecutionSummary instance
                assert summary is shared_summary

            call_count += 1
            if call_count == 2:
                # Evaluation 1 and its CLI fallback accounting have already completed on this summary
                state_after_eval_1["total_checks"] = summary.total_checks
                state_after_eval_1["failed_checks"] = summary.failed_checks
                state_after_eval_1["successful_checks"] = summary.successful_checks
                state_after_eval_1["status"] = summary.status
                state_after_eval_1["errors_count"] = len(summary.errors)
            return original_invoke_rule(rule, collected_data, summary)

        monkeypatch.setattr("cloudsentinel.cli.invoke_rule", spy_invoke_rule)

        # 5. Execute the real CLI orchestration path
        args = argparse.Namespace(
            command="scan",
            domains=["iam"],
            profile=None,
            region="us-east-1",
            output="terminal",
            report_file=None,
            fail_on_findings=False,
            no_color=True,
        )
        exit_code = run_scan(args)

        # 6. Assertions for Evaluation 1 (captured immediately prior to Evaluation 2)
        assert state_after_eval_1["total_checks"] == 1
        assert state_after_eval_1["failed_checks"] == 1
        assert state_after_eval_1["successful_checks"] == 0
        assert state_after_eval_1["status"] == ScanStatus.PARTIAL
        assert state_after_eval_1["errors_count"] == 1

        # 7. Assertions for Evaluation 2 (captured after run_scan completes on the same summary)
        assert shared_summary is not None
        assert shared_summary.total_checks == 2
        assert shared_summary.failed_checks == 2
        assert shared_summary.successful_checks == 0   # Invariant: NO phantom success recorded!
        assert shared_summary.status == ScanStatus.PARTIAL
        assert len(shared_summary.errors) == 2        # Exactly 1 new diagnostic added per invocation
        assert exit_code == cli.EXIT_PARTIAL_SCAN

    def test_evaluation_without_execution_summary(self):
        """Rule evaluates malformed data cleanly without exception when execution_summary is None."""
        rule = IAMUserGroupPermissionsRule()
        data = {
            "users": [
                {
                    "UserName": "u1",
                    "Arn": "arn:aws:iam::123456789012:user/u1",
                    "UserPolicyList": None,
                    "AttachedManagedPolicies": "invalid",
                }
            ]
        }

        findings = rule.evaluate(data, execution_summary=None)
        assert findings == []

    def test_non_dict_collected_data_marks_partial(self):
        """Non-dict or None collected_data records diagnostic and sets status PARTIAL."""
        rule = IAMUserGroupPermissionsRule()
        summary = ExecutionSummary()

        findings = rule.evaluate(None, execution_summary=summary)
        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "IAM-003: Collected data is missing or malformed" in summary.errors[0]
