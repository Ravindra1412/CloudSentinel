"""
Amazon S3 Resource Collector for CloudSentinel.

Discovers S3 buckets and extracts security-relevant configurations
(Account-level Public Access Block, Bucket-level Public Access Block,
Default Server-Side Encryption, Bucket Policy, Policy Status, and ACLs).

READ-ONLY GUARANTEE:
    This collector executes only read-only operations:
    - s3control:GetPublicAccessBlock (account-level)
    - s3:ListAllMyBuckets (list_buckets)
    - s3:GetBucketLocation
    - s3:GetBucketPublicAccessBlock
    - s3:GetEncryptionConfiguration
    - s3:GetBucketPolicy
    - s3:GetBucketPolicyStatus
    - s3:GetBucketAcl
    No object downloads (GetObject) and no modification calls (Put*, Delete*) are performed.
"""

import json
from typing import Any
from botocore.exceptions import ClientError

from cloudsentinel.collectors.base import BaseCollector, CollectorError, CollectorPermissionError


class S3Collector(BaseCollector):
    """Collector for Amazon S3 account-level and bucket-level configurations."""

    @property
    def service_name(self) -> str:
        return "s3"

    def collect(self, account_id: str | None = None) -> dict[str, Any]:
        """
        Collect S3 configurations for the account and all accessible S3 buckets.

        Args:
            account_id: Optional 12-digit AWS account ID. If omitted, attempts discovery via STS.

        Returns:
            Dictionary containing:
            - account_level_public_access_block: Dict with account-wide PAB status and config.
            - buckets: List of bucket configuration dictionaries.
            - errors: List of non-fatal collection warning/error messages.

        Raises:
            CollectorPermissionError: If initial bucket listing is denied by IAM policy.
            CollectorError: If unhandled AWS API error occurs during discovery.
        """
        s3_client = self.get_client()
        collected_buckets: list[dict[str, Any]] = []
        collection_errors: list[str] = []

        # 1. Resolve Account ID for Account-Level S3 Control APIs
        resolved_account_id = account_id
        if not resolved_account_id:
            try:
                identity = self.session_manager.verify_caller_identity()
                resolved_account_id = identity.account_id
            except Exception:
                resolved_account_id = None

        # 2. Collect Account-Level Public Access Block
        account_pab = self._get_account_public_access_block(resolved_account_id)
        if account_pab.get("status") in ("ACCESS_DENIED", "ERROR") and account_pab.get("error"):
            collection_errors.append(f"[account] s3control: {account_pab['error']}")

        # 3. List Buckets
        try:
            response = s3_client.list_buckets()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            if code in ("AccessDenied", "UnauthorizedOperation"):
                raise CollectorPermissionError(
                    f"Access denied when listing S3 buckets: {exc}"
                ) from exc
            raise CollectorError(f"Failed to list S3 buckets [{code}]: {exc}") from exc

        raw_buckets = response.get("Buckets", [])

        # 4. Collect Bucket-Level Configurations
        for bucket_dict in raw_buckets:
            bucket_name = bucket_dict.get("Name")
            if not bucket_name:
                continue

            creation_date = (
                bucket_dict["CreationDate"].isoformat()
                if hasattr(bucket_dict.get("CreationDate"), "isoformat")
                else str(bucket_dict.get("CreationDate"))
            )

            bucket_info: dict[str, Any] = {
                "name": bucket_name,
                "arn": f"arn:aws:s3:::{bucket_name}",
                "creation_date": creation_date,
                "region": self._get_bucket_region(s3_client, bucket_name),
                "public_access_block": self._get_public_access_block(s3_client, bucket_name),
                "encryption": self._get_encryption(s3_client, bucket_name),
                "policy": self._get_bucket_policy(s3_client, bucket_name),
                "policy_status": self._get_bucket_policy_status(s3_client, bucket_name),
                "acl": self._get_bucket_acl(s3_client, bucket_name),
            }

            # Aggregate sub-resource errors for reporting visibility
            for check_key in ("public_access_block", "encryption", "policy", "acl"):
                check_data = bucket_info.get(check_key, {})
                if check_data.get("status") in ("ACCESS_DENIED", "ERROR") and check_data.get("error"):
                    collection_errors.append(
                        f"[{bucket_name}] {check_key}: {check_data['error']}"
                    )

            collected_buckets.append(bucket_info)

        return {
            "account_level_public_access_block": account_pab,
            "buckets": collected_buckets,
            "errors": collection_errors,
        }

    def _get_account_public_access_block(self, account_id: str | None) -> dict[str, Any]:
        """Query account-level Public Access Block via S3 Control API."""
        if not account_id or account_id == "UNKNOWN":
            return {
                "status": "NOT_CONFIGURED",
                "config": None,
                "error": "Account ID unavailable for s3control query.",
            }

        try:
            s3control_client = self.session_manager.get_client("s3control")
            resp = s3control_client.get_public_access_block(AccountId=account_id)
            config = resp.get("PublicAccessBlockConfiguration", {})
            return {
                "status": "CONFIGURED",
                "config": {
                    "BlockPublicAcls": config.get("BlockPublicAcls", False),
                    "IgnorePublicAcls": config.get("IgnorePublicAcls", False),
                    "BlockPublicPolicy": config.get("BlockPublicPolicy", False),
                    "RestrictPublicBuckets": config.get("RestrictPublicBuckets", False),
                },
                "error": None,
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            if code in ("NoSuchPublicAccessBlockConfiguration", "NoSuchPublicAccessBlock"):
                return {
                    "status": "NOT_CONFIGURED",
                    "config": None,
                    "error": None,
                }
            if code in ("AccessDenied", "UnauthorizedOperation"):
                return {
                    "status": "ACCESS_DENIED",
                    "config": None,
                    "error": f"Access denied to s3control:GetPublicAccessBlock: {exc}",
                }
            return {
                "status": "ERROR",
                "config": None,
                "error": f"s3control API error [{code}]: {exc}",
            }
        except Exception as exc:
            return {
                "status": "ERROR",
                "config": None,
                "error": f"Unexpected error querying account PublicAccessBlock: {exc}",
            }

    def _get_bucket_region(self, client: Any, bucket_name: str) -> str:
        """Query bucket location constraint, normalizing us-east-1 and EU."""
        try:
            resp = client.get_bucket_location(Bucket=bucket_name)
            loc = resp.get("LocationConstraint")
            if not loc or loc == "None":
                return "us-east-1"
            if loc == "EU":
                return "eu-west-1"
            return str(loc)
        except ClientError:
            return "us-east-1"

    def _get_public_access_block(self, client: Any, bucket_name: str) -> dict[str, Any]:
        """Retrieve bucket PublicAccessBlock configuration, distinguishing missing config from AccessDenied."""
        try:
            resp = client.get_public_access_block(Bucket=bucket_name)
            config = resp.get("PublicAccessBlockConfiguration", {})
            return {
                "status": "CONFIGURED",
                "config": {
                    "BlockPublicAcls": config.get("BlockPublicAcls", False),
                    "IgnorePublicAcls": config.get("IgnorePublicAcls", False),
                    "BlockPublicPolicy": config.get("BlockPublicPolicy", False),
                    "RestrictPublicBuckets": config.get("RestrictPublicBuckets", False),
                },
                "error": None,
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            if code == "NoSuchPublicAccessBlockConfiguration":
                return {
                    "status": "NOT_CONFIGURED",
                    "config": None,
                    "error": None,
                }
            if code in ("AccessDenied", "UnauthorizedOperation"):
                return {
                    "status": "ACCESS_DENIED",
                    "config": None,
                    "error": f"Access denied to get_public_access_block: {exc}",
                }
            return {
                "status": "ERROR",
                "config": None,
                "error": f"API error [{code}]: {exc}",
            }

    def _get_encryption(self, client: Any, bucket_name: str) -> dict[str, Any]:
        """Retrieve bucket server-side encryption configuration."""
        try:
            resp = client.get_bucket_encryption(Bucket=bucket_name)
            rules = resp.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
            return {
                "status": "CONFIGURED",
                "rules": rules,
                "error": None,
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            if code == "ServerSideEncryptionConfigurationNotFoundError":
                return {
                    "status": "NOT_CONFIGURED",
                    "rules": None,
                    "error": None,
                }
            if code in ("AccessDenied", "UnauthorizedOperation"):
                return {
                    "status": "ACCESS_DENIED",
                    "rules": None,
                    "error": f"Access denied to get_bucket_encryption: {exc}",
                }
            return {
                "status": "ERROR",
                "rules": None,
                "error": f"API error [{code}]: {exc}",
            }

    def _get_bucket_policy(self, client: Any, bucket_name: str) -> dict[str, Any]:
        """Retrieve and parse JSON bucket policy document."""
        try:
            resp = client.get_bucket_policy(Bucket=bucket_name)
            raw_policy = resp.get("Policy", "")
            parsed_policy = json.loads(raw_policy) if isinstance(raw_policy, str) else raw_policy
            return {
                "status": "CONFIGURED",
                "document": parsed_policy,
                "error": None,
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            if code in ("NoSuchBucketPolicy", "NoSuchPolicy"):
                return {
                    "status": "NOT_CONFIGURED",
                    "document": None,
                    "error": None,
                }
            if code in ("AccessDenied", "UnauthorizedOperation"):
                return {
                    "status": "ACCESS_DENIED",
                    "document": None,
                    "error": f"Access denied to get_bucket_policy: {exc}",
                }
            return {
                "status": "ERROR",
                "document": None,
                "error": f"API error [{code}]: {exc}",
            }
        except json.JSONDecodeError as exc:
            return {
                "status": "ERROR",
                "document": None,
                "error": f"Malformed JSON in bucket policy: {exc}",
            }

    def _get_bucket_policy_status(self, client: Any, bucket_name: str) -> dict[str, Any]:
        """Retrieve AWS PolicyStatus (IsPublic flag) where available."""
        try:
            resp = client.get_bucket_policy_status(Bucket=bucket_name)
            policy_status = resp.get("PolicyStatus", {})
            return {
                "status": "CONFIGURED",
                "is_public": policy_status.get("IsPublic", False),
                "error": None,
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            if code in ("NoSuchBucketPolicy", "NoSuchPolicy"):
                return {
                    "status": "NOT_CONFIGURED",
                    "is_public": False,
                    "error": None,
                }
            if code in ("AccessDenied", "UnauthorizedOperation"):
                return {
                    "status": "ACCESS_DENIED",
                    "is_public": None,
                    "error": f"Access denied to get_bucket_policy_status: {exc}",
                }
            return {
                "status": "ERROR",
                "is_public": None,
                "error": f"API error [{code}]: {exc}",
            }

    def _get_bucket_acl(self, client: Any, bucket_name: str) -> dict[str, Any]:
        """Retrieve bucket Access Control List (ACL) grants and owner."""
        try:
            resp = client.get_bucket_acl(Bucket=bucket_name)
            return {
                "status": "CONFIGURED",
                "grants": resp.get("Grants", []),
                "owner": resp.get("Owner", {}),
                "error": None,
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            if code in ("AccessDenied", "UnauthorizedOperation"):
                return {
                    "status": "ACCESS_DENIED",
                    "grants": None,
                    "owner": None,
                    "error": f"Access denied to get_bucket_acl: {exc}",
                }
            return {
                "status": "ERROR",
                "grants": None,
                "owner": None,
                "error": f"API error [{code}]: {exc}",
            }
