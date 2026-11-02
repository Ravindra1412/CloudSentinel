"""
Unit tests for CloudSentinel SessionManager and AWS authentication handling.

Uses botocore.stub.Stubber and pytest to test credential verification and error paths
with ZERO live AWS calls or costs.
"""

from unittest.mock import MagicMock
import boto3
from botocore.exceptions import NoCredentialsError, PartialCredentialsError, ProfileNotFound
import pytest

from cloudsentinel.session import (
    AccessDeniedAuthError,
    CallerIdentity,
    CloudSentinelAuthError,
    MissingCredentialsError,
    ProfileNotFoundError,
    SessionManager,
)


class TestSessionManagerInitialization:
    """Tests for SessionManager configuration and initialization."""

    def test_default_initialization(self):
        """Verify default configuration has None profile and region."""
        manager = SessionManager()
        assert manager.profile_name is None
        assert manager.region_name is None
        assert manager._session is None

    def test_custom_profile_and_region(self):
        """Verify manager stores specified profile and region."""
        manager = SessionManager(profile_name="security-auditor", region_name="eu-west-1")
        assert manager.profile_name == "security-auditor"
        assert manager.region_name == "eu-west-1"

    def test_lazy_session_creation(self):
        """Verify get_session initializes and caches the boto3.Session."""
        manager = SessionManager(region_name="us-east-1")
        session1 = manager.get_session()
        assert isinstance(session1, boto3.Session)
        session2 = manager.get_session()
        assert session1 is session2  # Cached instance

    def test_invalid_profile_raises_profile_not_found_error(self, monkeypatch):
        """Verify that an invalid profile raises ProfileNotFoundError."""
        def mock_boto3_session(*args, **kwargs):
            raise ProfileNotFound(profile="non-existent-profile")

        monkeypatch.setattr(boto3, "Session", mock_boto3_session)
        manager = SessionManager(profile_name="non-existent-profile")

        with pytest.raises(ProfileNotFoundError, match="profile 'non-existent-profile' was not found"):
            manager.get_session()

    def test_get_client_returns_service_client(self):
        """Verify get_client produces the requested boto3 service client."""
        manager = SessionManager(region_name="us-east-1")
        s3_client = manager.get_client("s3")
        assert s3_client is not None
        assert hasattr(s3_client, "list_buckets")


class TestVerifyCallerIdentityWithStubber:
    """Tests for STS caller identity verification using botocore.stub.Stubber."""

    def test_verify_caller_identity_success(self, sts_client, sts_stubber):
        """Verify successful identity retrieval returns structured CallerIdentity."""
        expected_response = {
            "UserId": "AIDAIEXAMPLE123456789",
            "Account": "123456789012",
            "Arn": "arn:aws:iam::123456789012:user/cloudsentinel-scanner",
        }
        sts_stubber.add_response("get_caller_identity", expected_response)

        manager = SessionManager(region_name="us-east-1")
        identity = manager.verify_caller_identity(sts_client=sts_client)

        assert isinstance(identity, CallerIdentity)
        assert identity.account_id == "123456789012"
        assert identity.arn == "arn:aws:iam::123456789012:user/cloudsentinel-scanner"
        assert identity.user_id == "AIDAIEXAMPLE123456789"

    def test_verify_caller_identity_missing_credentials(self, sts_client):
        """Verify MissingCredentialsError is raised when no credentials exist."""
        mock_client = MagicMock()
        mock_client.get_caller_identity.side_effect = NoCredentialsError()

        manager = SessionManager(region_name="us-east-1")
        with pytest.raises(MissingCredentialsError, match="Unable to locate valid AWS credentials"):
            manager.verify_caller_identity(sts_client=mock_client)

    def test_verify_caller_identity_partial_credentials(self):
        """Verify MissingCredentialsError is raised when credentials are incomplete."""
        mock_client = MagicMock()
        mock_client.get_caller_identity.side_effect = PartialCredentialsError(
            provider="env", cred_var="AWS_SECRET_ACCESS_KEY"
        )

        manager = SessionManager(region_name="us-east-1")
        with pytest.raises(MissingCredentialsError, match="Unable to locate valid AWS credentials"):
            manager.verify_caller_identity(sts_client=mock_client)

    def test_verify_caller_identity_access_denied(self, sts_client, sts_stubber):
        """Verify AccessDeniedAuthError is raised when STS call is forbidden."""
        sts_stubber.add_client_error(
            "get_caller_identity",
            service_error_code="AccessDenied",
            service_message="User is not authorized to perform: sts:GetCallerIdentity",
        )

        manager = SessionManager(region_name="us-east-1")
        with pytest.raises(AccessDeniedAuthError, match="Access denied while calling sts:GetCallerIdentity"):
            manager.verify_caller_identity(sts_client=sts_client)

    def test_verify_caller_identity_expired_token(self, sts_client, sts_stubber):
        """Verify CloudSentinelAuthError is raised when session token is expired."""
        sts_stubber.add_client_error(
            "get_caller_identity",
            service_error_code="ExpiredToken",
            service_message="The security token included in the request is expired",
        )

        manager = SessionManager(region_name="us-east-1")
        with pytest.raises(CloudSentinelAuthError, match="AWS session token has expired"):
            manager.verify_caller_identity(sts_client=sts_client)

    def test_verify_caller_identity_generic_error(self, sts_client, sts_stubber):
        """Verify CloudSentinelAuthError is raised on unexpected AWS errors."""
        sts_stubber.add_client_error(
            "get_caller_identity",
            service_error_code="InternalFailure",
            service_message="AWS internal failure occurred",
        )

        manager = SessionManager(region_name="us-east-1")
        with pytest.raises(CloudSentinelAuthError, match="AWS authentication failed with error \\[InternalFailure\\]"):
            manager.verify_caller_identity(sts_client=sts_client)
