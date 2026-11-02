"""
Unit tests for CloudSentinel IAMCollector and normalize_policy_document using botocore.stub.Stubber.

Covers:
- Policy document normalization (dict, URL-encoded string, malformed JSON, single statement, Action/Resource list coercion, NotAction/NotResource preservation).
- Account summary collection (CONFIGURED, ACCESS_DENIED, ERROR).
- Account authorization details discovery (users, groups, roles, managed policies).
- Pagination with Marker and IsTruncated.
- Separation and counting of AWS service-linked roles.
- Resolution and caching of missing attached managed policies.
- Permission errors and general API error handling.
"""

import json
import urllib.parse
from datetime import datetime, timezone
import boto3
from botocore.stub import Stubber
import pytest

from cloudsentinel.collectors.base import CollectorError, CollectorPermissionError
from cloudsentinel.collectors.iam import IAMCollector, normalize_policy_document
from cloudsentinel.session import SessionManager


# ============================================================================
# Fixtures
# ============================================================================

@pytest.fixture
def iam_client():
    """Create an IAM client for testing."""
    return boto3.client("iam", region_name="us-east-1")


@pytest.fixture
def iam_stubber(iam_client):
    """Create and activate Stubber on iam_client."""
    stubber = Stubber(iam_client)
    stubber.activate()
    yield stubber
    stubber.deactivate()


@pytest.fixture
def mock_session_manager(iam_client):
    """SessionManager returning the stubbed iam client."""
    manager = SessionManager(region_name="us-east-1")

    def get_client(service):
        if service == "iam":
            return iam_client
        raise ValueError(f"Unexpected service requested: {service}")

    manager.get_client = get_client
    return manager


# ============================================================================
# Policy Document Normalization Tests
# ============================================================================

class TestPolicyDocumentNormalization:
    """Tests for normalize_policy_document helper."""

    def test_normalize_none_returns_empty_statement(self):
        result = normalize_policy_document(None)
        assert result == {"Statement": []}

    def test_normalize_invalid_types_return_empty_statement(self):
        res1 = normalize_policy_document(123)
        assert res1["Statement"] == []
        assert res1.get("_is_malformed") is True

        res2 = normalize_policy_document(["list_not_dict"])
        assert res2["Statement"] == []
        assert res2.get("_is_malformed") is True

    def test_normalize_malformed_json_returns_empty_statement(self):
        res1 = normalize_policy_document("not-valid-json{{{")
        assert res1["Statement"] == []
        assert res1.get("_is_malformed") is True

        res2 = normalize_policy_document("")
        assert res2 == {"Statement": []}

        res3 = normalize_policy_document("[1, 2, 3]")
        assert res3["Statement"] == []
        assert res3.get("_is_malformed") is True

    def test_normalize_single_statement_object_to_list(self):
        doc = {
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::mybucket/*",
            },
        }
        normalized = normalize_policy_document(doc)
        assert normalized["Version"] == "2012-10-17"
        assert isinstance(normalized["Statement"], list)
        assert len(normalized["Statement"]) == 1
        stmt = normalized["Statement"][0]
        assert stmt["Effect"] == "Allow"
        assert stmt["Action"] == ["s3:GetObject"]
        assert stmt["Resource"] == ["arn:aws:s3:::mybucket/*"]

    def test_normalize_url_encoded_json_string(self):
        original = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "iam:PassRole",
                    "Resource": "*",
                }
            ],
        }
        encoded = urllib.parse.quote(json.dumps(original))
        normalized = normalize_policy_document(encoded)
        assert normalized["Version"] == "2012-10-17"
        assert normalized["Statement"][0]["Action"] == ["iam:PassRole"]
        assert normalized["Statement"][0]["Resource"] == ["*"]

    def test_normalize_plain_json_string(self):
        raw_json = json.dumps({
            "Statement": {
                "Effect": "Deny",
                "Action": "ec2:StopInstances",
                "Resource": "*",
            }
        })
        normalized = normalize_policy_document(raw_json)
        assert len(normalized["Statement"]) == 1
        assert normalized["Statement"][0]["Action"] == ["ec2:StopInstances"]

    def test_normalize_preserves_not_action_and_not_resource(self):
        doc = {
            "Statement": [
                {
                    "Effect": "Deny",
                    "NotAction": "s3:Get*",
                    "NotResource": "arn:aws:s3:::sensitive-bucket/*",
                }
            ]
        }
        normalized = normalize_policy_document(doc)
        stmt = normalized["Statement"][0]
        # NotAction must be a list and must NOT be converted to Action
        assert stmt["NotAction"] == ["s3:Get*"]
        assert "Action" not in stmt
        # NotResource must be a list and must NOT be converted to Resource
        assert stmt["NotResource"] == ["arn:aws:s3:::sensitive-bucket/*"]
        assert "Resource" not in stmt

    def test_normalize_preserves_condition_and_sid_and_principal(self):
        doc = {
            "Statement": [
                {
                    "Sid": "AllowSpecificIP",
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                    "Action": ["s3:GetObject", "s3:PutObject"],
                    "Resource": ["arn:aws:s3:::test/*"],
                    "Condition": {
                        "IpAddress": {"aws:SourceIp": "192.0.2.0/24"}
                    },
                }
            ]
        }
        normalized = normalize_policy_document(doc)
        stmt = normalized["Statement"][0]
        assert stmt["Sid"] == "AllowSpecificIP"
        assert stmt["Effect"] == "Allow"
        assert stmt["Principal"] == {"AWS": "arn:aws:iam::123456789012:root"}
        assert stmt["Action"] == ["s3:GetObject", "s3:PutObject"]
        assert stmt["Condition"] == {"IpAddress": {"aws:SourceIp": "192.0.2.0/24"}}


# ============================================================================
# IAMCollector Tests
# ============================================================================

class TestIAMCollector:
    """Tests for IAMCollector implementation."""

    def test_service_name_is_iam(self, mock_session_manager):
        collector = IAMCollector(mock_session_manager)
        assert collector.service_name == "iam"

    def test_collect_account_summary_success(self, mock_session_manager, iam_stubber):
        iam_stubber.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        )
        iam_stubber.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [],
                "GroupDetailList": [],
                "RoleDetailList": [],
                "Policies": [],
                "IsTruncated": False,
            },
        )

        collector = IAMCollector(mock_session_manager)
        data = collector.collect()

        assert data["account_summary"]["status"] == "CONFIGURED"
        assert data["account_summary"]["data"]["AccountMFAEnabled"] == 1
        assert data["account_summary"]["data"]["AccountAccessKeysPresent"] == 0
        assert data["account_summary"]["error"] is None
        assert data["errors"] == []

    def test_collect_account_summary_access_denied_handled_gracefully(
        self, mock_session_manager, iam_stubber
    ):
        iam_stubber.add_client_error(
            "get_account_summary",
            service_error_code="AccessDenied",
            service_message="User is not authorized to perform iam:GetAccountSummary",
        )
        iam_stubber.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [],
                "GroupDetailList": [],
                "RoleDetailList": [],
                "Policies": [],
                "IsTruncated": False,
            },
        )

        collector = IAMCollector(mock_session_manager)
        data = collector.collect()

        assert data["account_summary"]["status"] == "ACCESS_DENIED"
        assert data["account_summary"]["data"] == {}
        assert "AccessDenied" in data["account_summary"]["error"]
        assert any("GetAccountSummary failed [AccessDenied]" in err for err in data["errors"])

    def test_collect_account_summary_generic_error_handled_gracefully(
        self, mock_session_manager, iam_stubber
    ):
        iam_stubber.add_client_error(
            "get_account_summary",
            service_error_code="ServiceUnavailable",
            service_message="IAM service is temporarily unavailable",
        )
        iam_stubber.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [],
                "GroupDetailList": [],
                "RoleDetailList": [],
                "Policies": [],
                "IsTruncated": False,
            },
        )

        collector = IAMCollector(mock_session_manager)
        data = collector.collect()

        assert data["account_summary"]["status"] == "ERROR"
        assert "ServiceUnavailable" in data["account_summary"]["error"]

    def test_collect_entities_and_normalize_inline_policies(
        self, mock_session_manager, iam_stubber
    ):
        iam_stubber.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        )

        sample_policy = json.dumps({
            "Version": "2012-10-17",
            "Statement": {
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*",
            },
        })

        iam_stubber.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [
                    {
                        "UserName": "alice",
                        "Arn": "arn:aws:iam::123456789012:user/alice",
                        "Path": "/",
                        "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
                        "GroupList": ["Admins"],
                        "UserPolicyList": [
                            {"PolicyName": "AliceInline", "PolicyDocument": sample_policy}
                        ],
                        "AttachedManagedPolicies": [],
                    }
                ],
                "GroupDetailList": [
                    {
                        "GroupName": "Admins",
                        "Arn": "arn:aws:iam::123456789012:group/Admins",
                        "Path": "/",
                        "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
                        "GroupPolicyList": [
                            {"PolicyName": "GroupInline", "PolicyDocument": sample_policy}
                        ],
                        "AttachedManagedPolicies": [],
                    }
                ],
                "RoleDetailList": [
                    {
                        "RoleName": "AppRole",
                        "Arn": "arn:aws:iam::123456789012:role/AppRole",
                        "Path": "/",
                        "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
                        "AssumeRolePolicyDocument": sample_policy,
                        "RolePolicyList": [
                            {"PolicyName": "RoleInline", "PolicyDocument": sample_policy}
                        ],
                        "AttachedManagedPolicies": [],
                    }
                ],
                "Policies": [
                    {
                        "PolicyName": "AccountManagedPolicy",
                        "Arn": "arn:aws:iam::123456789012:policy/AccountManagedPolicy",
                        "Path": "/",
                        "DefaultVersionId": "v1",
                        "PolicyVersionList": [
                            {
                                "VersionId": "v1",
                                "IsDefaultVersion": True,
                                "Document": sample_policy,
                            }
                        ],
                    }
                ],
                "IsTruncated": False,
            },
        )

        collector = IAMCollector(mock_session_manager)
        data = collector.collect()

        assert len(data["users"]) == 1
        alice = data["users"][0]
        assert alice["UserName"] == "alice"
        assert alice["GroupList"] == ["Admins"]
        # User inline policy statement normalized to list
        assert alice["UserPolicyList"][0]["PolicyDocument"]["Statement"][0]["Action"] == ["*"]

        assert len(data["groups"]) == 1
        admins = data["groups"][0]
        assert admins["GroupName"] == "Admins"
        assert admins["GroupPolicyList"][0]["PolicyDocument"]["Statement"][0]["Action"] == ["*"]

        assert len(data["roles"]) == 1
        role = data["roles"][0]
        assert role["RoleName"] == "AppRole"
        assert role["is_service_linked"] is False
        assert role["AssumeRolePolicyDocument"]["Statement"][0]["Action"] == ["*"]
        assert role["RolePolicyList"][0]["PolicyDocument"]["Statement"][0]["Action"] == ["*"]

        assert "arn:aws:iam::123456789012:policy/AccountManagedPolicy" in data["managed_policies"]
        assert data["service_linked_roles_count"] == 0

    def test_collect_separates_service_linked_roles(
        self, mock_session_manager, iam_stubber
    ):
        iam_stubber.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        )

        sample_policy = '{"Statement": []}'

        iam_stubber.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [],
                "GroupDetailList": [],
                "RoleDetailList": [
                    {
                        "RoleName": "AWSServiceRoleForElasticBeanstalk",
                        "Arn": "arn:aws:iam::123456789012:role/aws-service-role/elasticbeanstalk.amazonaws.com/AWSServiceRoleForElasticBeanstalk",
                        "Path": "/aws-service-role/elasticbeanstalk.amazonaws.com/",
                        "AssumeRolePolicyDocument": sample_policy,
                        "RolePolicyList": [],
                        "AttachedManagedPolicies": [],
                    },
                    {
                        "RoleName": "AWSServiceRoleForRDS",
                        "Arn": "arn:aws:iam::123456789012:role/aws-service-role/rds.amazonaws.com/AWSServiceRoleForRDS",
                        "Path": "/aws-service-role/rds.amazonaws.com/",
                        "AssumeRolePolicyDocument": sample_policy,
                        "RolePolicyList": [],
                        "AttachedManagedPolicies": [],
                    },
                    {
                        "RoleName": "MyCustomerRole",
                        "Arn": "arn:aws:iam::123456789012:role/MyCustomerRole",
                        "Path": "/",
                        "AssumeRolePolicyDocument": sample_policy,
                        "RolePolicyList": [],
                        "AttachedManagedPolicies": [],
                    },
                ],
                "Policies": [],
                "IsTruncated": False,
            },
        )

        collector = IAMCollector(mock_session_manager)
        data = collector.collect()

        assert data["service_linked_roles_count"] == 2
        assert len(data["roles"]) == 1
        assert data["roles"][0]["RoleName"] == "MyCustomerRole"
        assert data["roles"][0]["is_service_linked"] is False

    def test_collect_pagination_with_marker(
        self, mock_session_manager, iam_stubber
    ):
        iam_stubber.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        )

        # Page 1
        iam_stubber.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [
                    {
                        "UserName": "user-page-1",
                        "Arn": "arn:aws:iam::123456789012:user/user-page-1",
                        "Path": "/",
                        "GroupList": [],
                        "UserPolicyList": [],
                        "AttachedManagedPolicies": [],
                    }
                ],
                "GroupDetailList": [],
                "RoleDetailList": [],
                "Policies": [],
                "IsTruncated": True,
                "Marker": "token-for-page-2",
            },
            {},
        )

        # Page 2 (with Marker parameter)
        iam_stubber.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [
                    {
                        "UserName": "user-page-2",
                        "Arn": "arn:aws:iam::123456789012:user/user-page-2",
                        "Path": "/",
                        "GroupList": [],
                        "UserPolicyList": [],
                        "AttachedManagedPolicies": [],
                    }
                ],
                "GroupDetailList": [],
                "RoleDetailList": [],
                "Policies": [],
                "IsTruncated": False,
            },
            {"Marker": "token-for-page-2"},
        )

        collector = IAMCollector(mock_session_manager)
        data = collector.collect()

        assert len(data["users"]) == 2
        usernames = [u["UserName"] for u in data["users"]]
        assert usernames == ["user-page-1", "user-page-2"]

    def test_collect_fetches_and_caches_missing_managed_policies(
        self, mock_session_manager, iam_stubber
    ):
        iam_stubber.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        )

        policy_arn = "arn:aws:iam::123456789012:policy/CustomAdminPolicy"

        # User and Role both attach the same managed policy
        iam_stubber.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [
                    {
                        "UserName": "user1",
                        "Arn": "arn:aws:iam::123456789012:user/user1",
                        "Path": "/",
                        "GroupList": [],
                        "UserPolicyList": [],
                        "AttachedManagedPolicies": [
                            {"PolicyName": "CustomAdminPolicy", "PolicyArn": policy_arn}
                        ],
                    }
                ],
                "GroupDetailList": [],
                "RoleDetailList": [
                    {
                        "RoleName": "role1",
                        "Arn": "arn:aws:iam::123456789012:role/role1",
                        "Path": "/",
                        "AssumeRolePolicyDocument": '{"Statement": []}',
                        "RolePolicyList": [],
                        "AttachedManagedPolicies": [
                            {"PolicyName": "CustomAdminPolicy", "PolicyArn": policy_arn}
                        ],
                    }
                ],
                "Policies": [],  # Document NOT present in authorization details
                "IsTruncated": False,
            },
        )

        # GetPolicy called exactly once due to in-memory caching
        iam_stubber.add_response(
            "get_policy",
            {
                "Policy": {
                    "PolicyName": "CustomAdminPolicy",
                    "Arn": policy_arn,
                    "DefaultVersionId": "v1",
                }
            },
            {"PolicyArn": policy_arn},
        )

        # GetPolicyVersion called exactly once
        policy_doc = json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "*", "Resource": "*"}
            ],
        })
        iam_stubber.add_response(
            "get_policy_version",
            {
                "PolicyVersion": {
                    "Document": policy_doc,
                    "VersionId": "v1",
                    "IsDefaultVersion": True,
                }
            },
            {"PolicyArn": policy_arn, "VersionId": "v1"},
        )

        collector = IAMCollector(mock_session_manager)
        data = collector.collect()

        assert policy_arn in data["managed_policies"]
        cached_doc = data["managed_policies"][policy_arn]
        assert cached_doc["Statement"][0]["Action"] == ["*"]
        assert data["errors"] == []

    def test_collect_missing_managed_policy_fetch_failure_records_error(
        self, mock_session_manager, iam_stubber
    ):
        iam_stubber.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        )

        policy_arn = "arn:aws:iam::123456789012:policy/RestrictedPolicy"

        iam_stubber.add_response(
            "get_account_authorization_details",
            {
                "UserDetailList": [
                    {
                        "UserName": "user1",
                        "Arn": "arn:aws:iam::123456789012:user/user1",
                        "Path": "/",
                        "GroupList": [],
                        "UserPolicyList": [],
                        "AttachedManagedPolicies": [
                            {"PolicyName": "RestrictedPolicy", "PolicyArn": policy_arn}
                        ],
                    }
                ],
                "GroupDetailList": [],
                "RoleDetailList": [],
                "Policies": [],
                "IsTruncated": False,
            },
        )

        iam_stubber.add_client_error(
            "get_policy",
            service_error_code="AccessDenied",
            service_message="User is not authorized to perform iam:GetPolicy",
            expected_params={"PolicyArn": policy_arn},
        )

        collector = IAMCollector(mock_session_manager)
        data = collector.collect()

        assert policy_arn not in data["managed_policies"]
        assert any(f"Failed to fetch policy document for {policy_arn} [AccessDenied]" in err for err in data["errors"])
        assert len(data["policy_fetch_errors"]) == 1
        pfe = data["policy_fetch_errors"][0]
        assert pfe["policy_arn"] == policy_arn
        assert pfe["operation"] == "iam:GetPolicy"
        assert pfe["error_code"] == "AccessDenied"
        assert pfe["affected_identities"][0]["name"] == "user1"
        assert pfe["affected_identities"][0]["type"] == "user"

    def test_collect_authorization_details_access_denied_raises_permission_error(
        self, mock_session_manager, iam_stubber
    ):
        iam_stubber.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        )

        iam_stubber.add_client_error(
            "get_account_authorization_details",
            service_error_code="AccessDenied",
            service_message="User is not authorized to perform iam:GetAccountAuthorizationDetails",
        )

        collector = IAMCollector(mock_session_manager)
        with pytest.raises(CollectorPermissionError) as exc_info:
            collector.collect()

        assert "Access denied when calling iam:GetAccountAuthorizationDetails" in str(exc_info.value)

    def test_collect_authorization_details_generic_error_raises_collector_error(
        self, mock_session_manager, iam_stubber
    ):
        iam_stubber.add_response(
            "get_account_summary",
            {"SummaryMap": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0}},
        )

        iam_stubber.add_client_error(
            "get_account_authorization_details",
            service_error_code="InternalFailure",
            service_message="Internal IAM service error",
        )

        collector = IAMCollector(mock_session_manager)
        with pytest.raises(CollectorError) as exc_info:
            collector.collect()

        assert "Failed to retrieve IAM authorization details [InternalFailure]" in str(exc_info.value)
