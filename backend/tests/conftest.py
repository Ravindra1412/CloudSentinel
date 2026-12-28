"""
Offline test configuration and network isolation guard for backend API tests.

Prevents accidental live AWS calls and provides deterministic mocked SessionManager
helpers built with botocore.stub.Stubber.
"""

from __future__ import annotations

import socket
from pathlib import Path
from typing import Any

import boto3
import pytest
from botocore.stub import Stubber

from cloudsentinel.session import CallerIdentity, SessionManager


@pytest.fixture(autouse=True)
def aws_mock_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Isolate tests from host AWS credentials and EC2 IMDS."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing-access-key-id")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing-secret-access-key")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing-session-token")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


@pytest.fixture(autouse=True)
def block_external_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block unexpected outbound TCP connections during backend tests."""
    def guarded_connect(self, address, *args, **kwargs):
        # Allow local loopback sockets if Starlette/anyio creates internal socketpairs.
        if isinstance(address, tuple) and address and address[0] in ("127.0.0.1", "::1", "localhost"):
            return _ORIG_CONNECT(self, address, *args, **kwargs)
        raise RuntimeError(
            f"Unexpected external network connection attempted during backend test: {address}"
        )

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)


_ORIG_CONNECT = socket.socket.connect


class FakeSessionManager(SessionManager):
    """Test double reusing real SessionManager inheritance with stubbed boto3 clients."""

    def __init__(
        self,
        *,
        region_name: str = "us-east-1",
        clients: dict[tuple[str, str | None], Any] | None = None,
        identity: CallerIdentity | None = None,
        auth_error: Exception | None = None,
    ) -> None:
        super().__init__(profile_name=None, region_name=region_name)
        self._clients = clients or {}
        self._identity = identity or CallerIdentity(
            account_id="111122223333",
            arn="arn:aws:iam::111122223333:role/TestAuditRole",
            user_id="AROATEST123456:audit",
        )
        self._auth_error = auth_error

    def get_session(self) -> boto3.Session:
        return boto3.Session(region_name=self.region_name)

    def get_client(self, service_name: str, region_name: str | None = None) -> Any:
        if (service_name, region_name) in self._clients:
            return self._clients[(service_name, region_name)]
        if (service_name, None) in self._clients:
            return self._clients[(service_name, None)]
        return boto3.client(service_name, region_name=region_name or self.region_name)

    def verify_caller_identity(self, sts_client: Any | None = None) -> CallerIdentity:
        if self._auth_error is not None:
            raise self._auth_error
        return self._identity


def make_s3_and_s3control_clients(
    *,
    bucket_name: str = "test-insecure-bucket",
    account_id: str = "111122223333",
    access_denied_list: bool = False,
    empty_buckets: bool = False,
) -> tuple[dict[tuple[str, str | None], Any], list[Stubber]]:
    """Build stubbed S3 and S3 Control clients for offline S3 domain scan tests."""
    from datetime import datetime, timezone

    s3 = boto3.client("s3", region_name="us-east-1")
    s3control = boto3.client("s3control", region_name="us-east-1")
    s3_stub = Stubber(s3)
    s3c_stub = Stubber(s3control)

    if access_denied_list:
        s3c_stub.add_client_error(
            "get_public_access_block",
            service_error_code="AccessDenied",
            service_message="Access Denied",
            expected_params={"AccountId": account_id},
        )
        s3_stub.add_client_error(
            "list_buckets",
            service_error_code="AccessDenied",
            service_message="Access Denied",
        )
    elif empty_buckets:
        s3c_stub.add_response(
            "get_public_access_block",
            {
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            },
            {"AccountId": account_id},
        )
        s3_stub.add_response("list_buckets", {"Buckets": [], "Owner": {"ID": "owner-id"}})
    else:
        s3c_stub.add_client_error(
            "get_public_access_block",
            service_error_code="NoSuchPublicAccessBlockConfiguration",
            service_message="No config",
            expected_params={"AccountId": account_id},
        )
        s3_stub.add_response(
            "list_buckets",
            {
                "Buckets": [
                    {
                        "Name": bucket_name,
                        "CreationDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
                    }
                ],
                "Owner": {"ID": "owner-id"},
            },
        )
        s3_stub.add_response("get_bucket_location", {}, {"Bucket": bucket_name})
        s3_stub.add_client_error(
            "get_public_access_block",
            service_error_code="NoSuchPublicAccessBlockConfiguration",
            service_message="Not configured",
            expected_params={"Bucket": bucket_name},
        )
        s3_stub.add_client_error(
            "get_bucket_encryption",
            service_error_code="ServerSideEncryptionConfigurationNotFoundError",
            service_message="Not configured",
            expected_params={"Bucket": bucket_name},
        )
        s3_stub.add_client_error(
            "get_bucket_policy",
            service_error_code="NoSuchBucketPolicy",
            service_message="No policy",
            expected_params={"Bucket": bucket_name},
        )
        s3_stub.add_client_error(
            "get_bucket_policy_status",
            service_error_code="NoSuchBucketPolicy",
            service_message="No policy",
            expected_params={"Bucket": bucket_name},
        )
        s3_stub.add_response(
            "get_bucket_acl",
            {"Owner": {"ID": "owner-id"}, "Grants": []},
            {"Bucket": bucket_name},
        )

    s3_stub.activate()
    s3c_stub.activate()
    return (
        {("s3", None): s3, ("s3control", None): s3control},
        [s3_stub, s3c_stub],
    )


def make_test_settings(tmp_path: Path):
    """Create isolated BackendSettings pointing to pytest's tmp_path reports dir."""
    from backend.config import BackendSettings

    return BackendSettings(reports_dir=tmp_path / "reports")
