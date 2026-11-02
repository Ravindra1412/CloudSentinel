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
