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
