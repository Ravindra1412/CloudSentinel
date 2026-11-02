"""
Unit tests for CloudSentinel S3Collector using botocore.stub.Stubber.

Tests both account-level (s3control) and bucket-level (s3) resource collection.
"""

from datetime import datetime, timezone
import json
import boto3
from botocore.stub import Stubber
import pytest

from cloudsentinel.collectors.base import CollectorError, CollectorPermissionError
from cloudsentinel.collectors.s3 import S3Collector
from cloudsentinel.session import SessionManager


@pytest.fixture
def s3_client():
    """Create an S3 client for testing."""
    return boto3.client("s3", region_name="us-east-1")


@pytest.fixture
def s3control_client():
    """Create an S3Control client for testing."""
    return boto3.client("s3control", region_name="us-east-1")


@pytest.fixture
def s3_stubber(s3_client):
    """Create and activate Stubber on s3_client."""
    stubber = Stubber(s3_client)
    stubber.activate()
    yield stubber
    stubber.deactivate()


@pytest.fixture
def s3control_stubber(s3control_client):
    """Create and activate Stubber on s3control_client."""
    stubber = Stubber(s3control_client)
    stubber.activate()
    yield stubber
    stubber.deactivate()


@pytest.fixture
def mock_session_manager(s3_client, s3control_client):
    """SessionManager that returns the stubbed s3 and s3control clients."""
    manager = SessionManager(region_name="us-east-1")

    def get_client(service):
        if service == "s3":
            return s3_client
        if service == "s3control":
            return s3control_client
        return None

    manager.get_client = get_client
    return manager


class TestS3Collector:
    """Tests for S3Collector resource discovery across account and bucket scopes."""

    def test_collect_empty_buckets_and_account_pab_configured(
        self, mock_session_manager, s3_stubber, s3control_stubber
    ):
        """Verify collector captures account-level PAB and handles zero buckets cleanly."""
        # Account-level PAB query
        s3control_stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
            expected_params={"AccountId": "123456789012"},
        )
        s3_stubber.add_response("list_buckets", {"Buckets": []})

        collector = S3Collector(mock_session_manager)
        data = collector.collect(account_id="123456789012")

        assert data["account_level_public_access_block"]["status"] == "CONFIGURED"
        assert data["account_level_public_access_block"]["config"]["BlockPublicAcls"] is True
        assert data["buckets"] == []
        assert data["errors"] == []

    def test_collect_account_pab_not_configured(
        self, mock_session_manager, s3_stubber, s3control_stubber
    ):
        """Verify collector records NOT_CONFIGURED when account-level PAB is absent."""
        s3control_stubber.add_client_error(
            "get_public_access_block",
            service_error_code="NoSuchPublicAccessBlockConfiguration",
            service_message="The public access block configuration was not found",
            expected_params={"AccountId": "123456789012"},
        )
        s3_stubber.add_response("list_buckets", {"Buckets": []})

        collector = S3Collector(mock_session_manager)
        data = collector.collect(account_id="123456789012")

        assert data["account_level_public_access_block"]["status"] == "NOT_CONFIGURED"
        assert data["account_level_public_access_block"]["config"] is None
        assert data["errors"] == []

    def test_collect_account_pab_access_denied_recorded_as_error(
        self, mock_session_manager, s3_stubber, s3control_stubber
    ):
        """Verify AccessDenied on account-level PAB is recorded as ACCESS_DENIED and logged in errors."""
        s3control_stubber.add_client_error(
            "get_public_access_block",
            service_error_code="AccessDenied",
            service_message="User is not authorized to call s3control:GetPublicAccessBlock",
            expected_params={"AccountId": "123456789012"},
        )
        s3_stubber.add_response("list_buckets", {"Buckets": []})

        collector = S3Collector(mock_session_manager)
        data = collector.collect(account_id="123456789012")

        assert data["account_level_public_access_block"]["status"] == "ACCESS_DENIED"
        assert len(data["errors"]) == 1
        assert "[account] s3control" in data["errors"][0]

    def test_collect_single_bucket_fully_configured(
        self, mock_session_manager, s3_stubber, s3control_stubber
    ):
        """Verify full extraction of account and bucket configurations."""
        s3control_stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
            expected_params={"AccountId": "123456789012"},
        )
        # list_buckets
        s3_stubber.add_response(
            "list_buckets",
            {
                "Buckets": [
                    {
                        "Name": "prod-secure-data",
                        "CreationDate": datetime(2026, 1, 15, tzinfo=timezone.utc),
                    }
                ]
            },
        )
        # get_bucket_location
        s3_stubber.add_response(
            "get_bucket_location",
            {"LocationConstraint": "us-west-2"},
            expected_params={"Bucket": "prod-secure-data"},
        )
        # get_public_access_block
        s3_stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
            expected_params={"Bucket": "prod-secure-data"},
        )
        # get_bucket_encryption
        s3_stubber.add_response(
            "get_bucket_encryption",
            {
                "ServerSideEncryptionConfiguration": {
                    "Rules": [
                        {
                            "ApplyServerSideEncryptionByDefault": {
                                "SSEAlgorithm": "aws:kms",
                                "KMSMasterKeyID": "arn:aws:kms:us-west-2:123456789012:key/123",
                            }
                        }
                    ]
                }
            },
            expected_params={"Bucket": "prod-secure-data"},
        )
        # get_bucket_policy
        policy_doc = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [
                        "arn:aws:s3:::prod-secure-data",
                        "arn:aws:s3:::prod-secure-data/*",
                    ],
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                }
            ],
        }
        s3_stubber.add_response(
            "get_bucket_policy",
            {"Policy": json.dumps(policy_doc)},
            expected_params={"Bucket": "prod-secure-data"},
        )
        # get_bucket_policy_status
        s3_stubber.add_response(
            "get_bucket_policy_status",
            {"PolicyStatus": {"IsPublic": False}},
            expected_params={"Bucket": "prod-secure-data"},
        )
        # get_bucket_acl
        s3_stubber.add_response(
            "get_bucket_acl",
            {
                "Owner": {"DisplayName": "admin", "ID": "admin-id-123"},
                "Grants": [],
            },
            expected_params={"Bucket": "prod-secure-data"},
        )

        collector = S3Collector(mock_session_manager)
        data = collector.collect(account_id="123456789012")

        assert len(data["buckets"]) == 1
        b = data["buckets"][0]
        assert b["name"] == "prod-secure-data"
        assert b["region"] == "us-west-2"
        assert b["public_access_block"]["status"] == "CONFIGURED"
        assert b["public_access_block"]["config"]["BlockPublicAcls"] is True
        assert b["encryption"]["status"] == "CONFIGURED"
        assert b["policy"]["status"] == "CONFIGURED"
        assert b["policy_status"]["is_public"] is False
        assert data["errors"] == []

    def test_collect_missing_configurations_distinguished(
        self, mock_session_manager, s3_stubber, s3control_stubber
    ):
        """Verify collector flags missing configurations (PAB, encryption, policy) as NOT_CONFIGURED."""
        s3control_stubber.add_client_error(
            "get_public_access_block",
            service_error_code="NoSuchPublicAccessBlockConfiguration",
            service_message="Not found",
            expected_params={"AccountId": "123456789012"},
        )
        s3_stubber.add_response(
            "list_buckets",
            {"Buckets": [{"Name": "unconfigured-bucket", "CreationDate": datetime(2026, 2, 1, tzinfo=timezone.utc)}]},
        )
        s3_stubber.add_response(
            "get_bucket_location",
            {"LocationConstraint": ""},
            expected_params={"Bucket": "unconfigured-bucket"},
        )
        s3_stubber.add_client_error(
            "get_public_access_block",
            service_error_code="NoSuchPublicAccessBlockConfiguration",
            service_message="The public access block configuration was not found",
            expected_params={"Bucket": "unconfigured-bucket"},
        )
        s3_stubber.add_client_error(
            "get_bucket_encryption",
            service_error_code="ServerSideEncryptionConfigurationNotFoundError",
            service_message="The server side encryption configuration was not found",
            expected_params={"Bucket": "unconfigured-bucket"},
        )
        s3_stubber.add_client_error(
            "get_bucket_policy",
            service_error_code="NoSuchBucketPolicy",
            service_message="The bucket policy does not exist",
            expected_params={"Bucket": "unconfigured-bucket"},
        )
        s3_stubber.add_client_error(
            "get_bucket_policy_status",
            service_error_code="NoSuchBucketPolicy",
            service_message="The bucket policy does not exist",
            expected_params={"Bucket": "unconfigured-bucket"},
        )
        s3_stubber.add_response(
            "get_bucket_acl",
            {"Owner": {"ID": "owner-1"}, "Grants": []},
            expected_params={"Bucket": "unconfigured-bucket"},
        )

        collector = S3Collector(mock_session_manager)
        data = collector.collect(account_id="123456789012")

        assert len(data["buckets"]) == 1
        b = data["buckets"][0]
        assert b["region"] == "us-east-1"
        assert b["public_access_block"]["status"] == "NOT_CONFIGURED"
        assert b["encryption"]["status"] == "NOT_CONFIGURED"
        assert b["policy"]["status"] == "NOT_CONFIGURED"

    def test_collect_access_denied_on_sub_calls_records_errors(
        self, mock_session_manager, s3_stubber, s3control_stubber
    ):
        """Verify collector captures AccessDenied on specific bucket operations without crashing."""
        s3control_stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                }
            },
            expected_params={"AccountId": "123456789012"},
        )
        s3_stubber.add_response(
            "list_buckets",
            {"Buckets": [{"Name": "restricted-bucket", "CreationDate": datetime(2026, 2, 1, tzinfo=timezone.utc)}]},
        )
        s3_stubber.add_response(
            "get_bucket_location",
            {"LocationConstraint": "EU"},
            expected_params={"Bucket": "restricted-bucket"},
        )
        s3_stubber.add_client_error(
            "get_public_access_block",
            service_error_code="AccessDenied",
            service_message="Access Denied",
            expected_params={"Bucket": "restricted-bucket"},
        )
        s3_stubber.add_client_error(
            "get_bucket_encryption",
            service_error_code="AccessDenied",
            service_message="Access Denied",
            expected_params={"Bucket": "restricted-bucket"},
        )
        s3_stubber.add_client_error(
            "get_bucket_policy",
            service_error_code="AccessDenied",
            service_message="Access Denied",
            expected_params={"Bucket": "restricted-bucket"},
        )
        s3_stubber.add_client_error(
            "get_bucket_policy_status",
            service_error_code="AccessDenied",
            service_message="Access Denied",
            expected_params={"Bucket": "restricted-bucket"},
        )
        s3_stubber.add_client_error(
            "get_bucket_acl",
            service_error_code="AccessDenied",
            service_message="Access Denied",
            expected_params={"Bucket": "restricted-bucket"},
        )

        collector = S3Collector(mock_session_manager)
        data = collector.collect(account_id="123456789012")

        assert len(data["buckets"]) == 1
        b = data["buckets"][0]
        assert b["region"] == "eu-west-1"
        assert b["public_access_block"]["status"] == "ACCESS_DENIED"
        assert b["encryption"]["status"] == "ACCESS_DENIED"
        assert len(data["errors"]) > 0

    def test_collect_list_buckets_access_denied_raises_permission_error(
        self, mock_session_manager, s3_stubber, s3control_stubber
    ):
        """Verify CollectorPermissionError is raised when list_buckets is forbidden."""
        s3control_stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
            expected_params={"AccountId": "123456789012"},
        )
        s3_stubber.add_client_error(
            "list_buckets",
            service_error_code="AccessDenied",
            service_message="User is not authorized to perform: s3:ListAllMyBuckets",
        )

        collector = S3Collector(mock_session_manager)
        with pytest.raises(CollectorPermissionError, match="Access denied when listing S3 buckets"):
            collector.collect(account_id="123456789012")

    def test_collect_list_buckets_generic_api_error_raises_collector_error(
        self, mock_session_manager, s3_stubber, s3control_stubber
    ):
        """Verify CollectorError is raised on 500 InternalError."""
        s3control_stubber.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
            expected_params={"AccountId": "123456789012"},
        )
        s3_stubber.add_client_error(
            "list_buckets",
            service_error_code="InternalError",
            service_message="Internal error occurred.",
        )

        collector = S3Collector(mock_session_manager)
        with pytest.raises(CollectorError, match="Failed to list S3 buckets \\[InternalError\\]"):
            collector.collect(account_id="123456789012")
