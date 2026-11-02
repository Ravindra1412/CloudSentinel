"""
Pytest configuration, shared fixtures, and network isolation hardening for CloudSentinel.

Guarantees that tests NEVER make live network calls or search for real AWS credentials.
"""

import socket
import boto3
from botocore.stub import Stubber
import pytest


@pytest.fixture(autouse=True)
def aws_credentials_env(monkeypatch):
    """
    Mock AWS Credentials and disable EC2 metadata in the test environment.
    Prevents boto3 from ever querying live AWS endpoints, IMDS, or local ~/.aws/ files.
    """
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing-access-key-id")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing-secret-access-key")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "testing-security-token")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing-session-token")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


@pytest.fixture(autouse=True)
def block_unmocked_network(monkeypatch):
    """
    Test isolation guard: Monkeypatches socket.socket.connect to raise RuntimeError.
    Ensures that any unexpected or unmocked network attempt immediately halts the test.
    Mocked clients using botocore.stub.Stubber bypass socket.socket.connect completely.
    """
    def guarded_connect(self, *args, **kwargs):
        raise RuntimeError(
            "Unexpected network connection attempted during unit test! "
            "All AWS API interactions must be mocked with botocore.stub.Stubber."
        )

    monkeypatch.setattr(socket.socket, "connect", guarded_connect)


@pytest.fixture
def sts_client():
    """Return an STS client configured for testing in us-east-1."""
    return boto3.client("sts", region_name="us-east-1")


@pytest.fixture
def sts_stubber(sts_client):
    """Return an activated botocore Stubber for the STS client."""
    stubber = Stubber(sts_client)
    stubber.activate()
    yield stubber
    stubber.deactivate()
