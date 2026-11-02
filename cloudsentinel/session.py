"""
AWS Session and Credential Management for CloudSentinel.

Responsible for safely establishing read-only sessions with AWS APIs
using the default credential provider chain (AWS CLI profiles, environment variables,
or IAM role assumption). Never hardcodes or logs secrets.

READ-ONLY SAFETY NOTICE:
    CloudSentinel is strictly a defensive, read-only security assessment tool.
    Boto3 does NOT enforce read-only safety at the SDK client level.
    Instead, read-only safety is achieved through two strict mechanisms:
    1. Code Contract: CloudSentinel resource collectors are programmed to invoke
       ONLY read-only AWS API actions (Get*, List*, Describe*). CloudSentinel
       contains zero code for resource creation, modification, or deletion.
    2. IAM Least Privilege: Users should run CloudSentinel using credentials
       associated with the AWS-managed 'SecurityAudit' or 'ReadOnlyAccess' policy.
"""

from dataclasses import dataclass
from typing import Any
import boto3
from botocore.exceptions import (
    ClientError,
    NoCredentialsError,
    PartialCredentialsError,
    ProfileNotFound,
)


@dataclass(frozen=True)
class CallerIdentity:
    """
    Structured caller identity details retrieved from AWS STS.

    Attributes:
        account_id: The 12-digit AWS account ID.
        arn: The Amazon Resource Name (ARN) of the calling principal.
        user_id: The unique identifier of the calling principal.
    """
    account_id: str
    arn: str
    user_id: str


class CloudSentinelAuthError(Exception):
    """Base exception for authentication, profile, or permission issues."""
    pass


class MissingCredentialsError(CloudSentinelAuthError):
    """Raised when no AWS credentials could be located."""
    pass


class ProfileNotFoundError(CloudSentinelAuthError):
    """Raised when a specified AWS CLI profile does not exist."""
    pass


class AccessDeniedAuthError(CloudSentinelAuthError):
    """Raised when STS identity verification is denied by IAM policy."""
    pass


class SessionManager:
    """
    Manages AWS Session initialization and client creation.

    Provides a clean interface for resource collectors to obtain service clients
    while encapsulating authentication validation and error handling.
    """

    def __init__(
        self,
        profile_name: str | None = None,
        region_name: str | None = None,
        session: boto3.Session | None = None,
    ) -> None:
        """
        Initialize the SessionManager.

        Args:
            profile_name: Optional AWS CLI profile name (e.g. 'default', 'security-audit').
            region_name: Optional AWS region (e.g. 'us-east-1').
            session: Optional pre-configured boto3.Session (useful for testing & dependency injection).
        """
        self.profile_name = profile_name
        self.region_name = region_name
        self._session = session

    def get_session(self) -> boto3.Session:
        """
        Lazily initialize and return the boto3.Session.

        Raises:
            ProfileNotFoundError: If the specified profile does not exist in AWS config.
        """
        if self._session is None:
            try:
                self._session = boto3.Session(
                    profile_name=self.profile_name,
                    region_name=self.region_name,
                )
            except ProfileNotFound as exc:
                raise ProfileNotFoundError(
                    f"AWS CLI profile '{self.profile_name}' was not found. "
                    "Verify ~/.aws/credentials or specify a valid profile."
                ) from exc
        return self._session

    def get_client(self, service_name: str, region_name: str | None = None) -> Any:
        """
        Create a low-level service client for the requested AWS service.

        Args:
            service_name: Name of the AWS service (e.g. 's3', 'iam', 'cloudtrail', 'sts', 'ec2', 'kms').
            region_name: Optional AWS region override (e.g. 'eu-west-1'). If omitted,
                         falls back to the session's default region.

        Returns:
            A boto3 service client.
        """
        session = self.get_session()
        if region_name is not None:
            return session.client(service_name, region_name=region_name)
        return session.client(service_name)

    def verify_caller_identity(self, sts_client: Any | None = None) -> CallerIdentity:
        """
        Verify credentials and retrieve AWS account metadata via sts:GetCallerIdentity.

        Args:
            sts_client: Optional STS client override (used for testing with Stubber).

        Returns:
            CallerIdentity with account_id, arn, and user_id.

        Raises:
            MissingCredentialsError: If no valid AWS credentials are configured.
            AccessDeniedAuthError: If STS GetCallerIdentity is explicitly denied.
            CloudSentinelAuthError: If any other AWS API error occurs during verification.
        """
        client = sts_client if sts_client is not None else self.get_client("sts")

        try:
            response = client.get_caller_identity()
        except (NoCredentialsError, PartialCredentialsError) as exc:
            raise MissingCredentialsError(
                "Unable to locate valid AWS credentials. Configure AWS credentials via "
                "environment variables (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY), "
                "AWS CLI ('aws configure'), or an IAM role."
            ) from exc
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            message = exc.response.get("Error", {}).get("Message", str(exc))

            if code == "AccessDenied":
                raise AccessDeniedAuthError(
                    f"Access denied while calling sts:GetCallerIdentity. "
                    f"Ensure the IAM identity has permission to call STS: {message}"
                ) from exc
            elif code == "ExpiredToken":
                raise CloudSentinelAuthError(
                    "AWS session token has expired. Please refresh temporary credentials."
                ) from exc
            else:
                raise CloudSentinelAuthError(
                    f"AWS authentication failed with error [{code}]: {message}"
                ) from exc

        account_id = response.get("Account", "UNKNOWN")
        arn = response.get("Arn", "UNKNOWN")
        user_id = response.get("UserId", "UNKNOWN")

        return CallerIdentity(
            account_id=account_id,
            arn=arn,
            user_id=user_id,
        )
