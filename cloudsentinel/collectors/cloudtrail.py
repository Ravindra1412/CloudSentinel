"""
AWS CloudTrail Resource Collector for CloudSentinel.

Discovers CloudTrail trails across AWS regions and extracts factual security configurations:
- Canonical trail inventory deduplicated by TrailARN across enabled regions.
- Multi-Region vs Single-Region trail configurations.
- Regional operational logging status via GetTrailStatus across enabled regions.
- Basic and Advanced Event Selector configurations and normalized management event coverage.
- KMS Key encryption configuration and optional kms:DescribeKey metadata.
- Regional discovery completeness and per-operation assessment status.

READ-ONLY GUARANTEE:
    This collector executes only read-only AWS operations:
    - sts:GetCallerIdentity
    - ec2:DescribeRegions (AllRegions=False)
    - cloudtrail:DescribeTrails (IncludeShadowTrails=True)
    - cloudtrail:GetTrailStatus
    - cloudtrail:GetEventSelectors
    - kms:DescribeKey
    Zero trail creation, modification, logging toggle, or deletion calls are performed.
"""

from __future__ import annotations

import logging
from typing import Any
from botocore.exceptions import ClientError

from cloudsentinel.collectors.base import (
    BaseCollector,
    CollectorError,
    CollectorPermissionError,
)

logger = logging.getLogger(__name__)


class CloudTrailCollector(BaseCollector):
    """
    Collector for AWS CloudTrail configurations across all enabled AWS regions.
    """

    @property
    def service_name(self) -> str:
        return "cloudtrail"

    def _get_account_root_arn(self, sts_client: Any | None = None) -> str:
        """
        Construct the partition-independent canonical account root ARN:
        arn:<partition>:iam::<account_id>:root

        Validation Invariants:
        1. STS Caller Identity successfully returned.
        2. STS 'Account' field contains exactly 12 numeric digits.
        3. Caller ARN has exactly six colon-separated components.
        4. ARN prefix is exactly 'arn'.
        5. Partition component is non-empty.
        6. Service component is 'iam' or 'sts'.
        7. Caller ARN account component agrees with the STS 'Account' field.

        Raises:
            CollectorError: If any validation rule fails. Zero silent fallback to 'aws'.
        """
        try:
            client = sts_client if sts_client is not None else self.session_manager.get_client("sts")
            identity = self.session_manager.verify_caller_identity(sts_client=client)
            account_id = identity.account_id
            caller_arn = identity.arn
        except Exception as exc:
            if isinstance(exc, CollectorError):
                raise
            raise CollectorError(
                f"Failed to retrieve STS caller identity for root ARN resolution: {exc}"
            ) from exc

        # 1. Validate Account ID format
        if not account_id or len(account_id) != 12 or not account_id.isdigit():
            raise CollectorError(
                f"STS caller identity returned invalid account ID '{account_id}': "
                "must be exactly 12 numeric digits."
            )

        # 2. Validate Caller ARN structure
        if not caller_arn or not caller_arn.startswith("arn:"):
            raise CollectorError(
                f"STS caller ARN is missing or does not start with 'arn:': '{caller_arn}'"
            )

        parts = caller_arn.split(":")
        if len(parts) != 6:
            raise CollectorError(
                f"STS caller ARN '{caller_arn}' does not contain exactly 6 components "
                f"(found {len(parts)})."
            )

        prefix, partition, service, region, arn_account, resource = parts

        # 3. Validate Partition
        partition = partition.strip()
        if not partition:
            raise CollectorError(
                f"STS caller ARN '{caller_arn}' contains an empty partition string."
            )

        # 4. Validate Service (must be iam or sts)
        service = service.strip().lower()
        if service not in ("iam", "sts"):
            raise CollectorError(
                f"STS caller ARN '{caller_arn}' contains unexpected service '{service}' "
                "(expected 'iam' or 'sts')."
            )

        # 5. Validate Account ID consistency between fields
        if arn_account != account_id:
            raise CollectorError(
                f"STS caller identity mismatch: ARN account component '{arn_account}' "
                f"does not match STS Account field '{account_id}'."
            )

        return f"arn:{partition}:iam::{account_id}:root"

    def _discover_regions(
        self,
        ec2_client: Any | None = None,
    ) -> tuple[list[str], str, dict[str, str]]:
        """
        Discover enabled regions using ec2:DescribeRegions(AllRegions=False).

        Falls back to session region if DescribeRegions fails.

        Returns:
            Tuple of (enabled_regions, discovery_method, failure_dict).
        """
        client = ec2_client if ec2_client is not None else self.session_manager.get_client("ec2")
        failed: dict[str, str] = {}

        try:
            resp = client.describe_regions(AllRegions=False)
            regions = [
                r["RegionName"]
                for r in resp.get("Regions", [])
                if r.get("RegionName")
            ]
            if regions:
                return regions, "ec2:DescribeRegions", failed
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = exc.response.get("Error", {}).get("Message", str(exc))
            failed["ec2:DescribeRegions"] = f"[{code}] {msg}"
        except Exception as exc:
            failed["ec2:DescribeRegions"] = str(exc)

        fallback = self.session_manager.region_name or "us-east-1"
        return [fallback], "session_fallback", failed

    def _parse_kms_target_region(self, kms_key_id: str, home_region: str) -> str:
        """
        Extract the target AWS region from a KMS key ID or ARN in a partition-independent manner.
        """
        if kms_key_id.startswith("arn:"):
            parts = kms_key_id.split(":")
            if len(parts) >= 6 and parts[2] == "kms" and parts[3]:
                return parts[3]
        return home_region

    def _get_kms_key_details(
        self,
        kms_key_id: str | None,
        home_region: str,
        kms_client_override: Any | None = None,
    ) -> dict[str, Any]:
        """
        Inspect KMS key configuration using kms:DescribeKey in the key's region.
        """
        if not kms_key_id:
            return {
                "status": "NOT_CONFIGURED",
                "key_arn": None,
                "key_region": None,
                "key_state": None,
                "key_manager": None,
                "error": None,
            }

        target_region = self._parse_kms_target_region(kms_key_id, home_region)

        try:
            client = (
                kms_client_override
                if kms_client_override is not None
                else self.session_manager.get_client("kms", region_name=target_region)
            )
            resp = client.describe_key(KeyId=kms_key_id)
            meta = resp.get("KeyMetadata", {})
            return {
                "status": "ASSESSED",
                "key_arn": meta.get("Arn"),
                "key_region": target_region,
                "key_state": meta.get("KeyState"),
                "key_manager": meta.get("KeyManager"),
                "error": None,
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = exc.response.get("Error", {}).get("Message", str(exc))
            status = "ACCESS_DENIED" if code in ("AccessDenied", "AccessDeniedException") else "ERROR"
            return {
                "status": status,
                "key_arn": None,
                "key_region": target_region,
                "key_state": None,
                "key_manager": None,
                "error": f"[{code}] {msg}",
            }
        except Exception as exc:
            return {
                "status": "ERROR",
                "key_arn": None,
                "key_region": target_region,
                "key_state": None,
                "key_manager": None,
                "error": str(exc),
            }

    def _get_trail_status(
        self,
        client: Any,
        trail_arn: str,
        region: str,
    ) -> dict[str, Any]:
        """
        Retrieve operational status for a trail in a specific region using GetTrailStatus.
        """
        try:
            resp = client.get_trail_status(Name=trail_arn)
            latest_delivery = resp.get("LatestDeliveryTime")
            latest_digest = resp.get("LatestDigestDeliveryTime")
            latest_cw = resp.get("LatestCloudWatchLogsDeliveryTime")
            start_logging = resp.get("StartLoggingTime")
            stop_logging = resp.get("StopLoggingTime")

            return {
                "inspected_region": region,
                "status": "ASSESSED",
                "is_logging": bool(resp.get("IsLogging", False)),
                "latest_delivery_time": str(latest_delivery) if latest_delivery is not None else None,
                "latest_delivery_error": resp.get("LatestDeliveryError"),
                "latest_digest_delivery_time": str(latest_digest) if latest_digest is not None else None,
                "latest_digest_delivery_error": resp.get("LatestDigestDeliveryError"),
                "latest_cloudwatch_delivery_time": str(latest_cw) if latest_cw is not None else None,
                "latest_cloudwatch_delivery_error": resp.get("LatestCloudWatchLogsDeliveryError"),
                "start_logging_time": str(start_logging) if start_logging is not None else None,
                "stop_logging_time": str(stop_logging) if stop_logging is not None else None,
                "error": None,
            }
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = exc.response.get("Error", {}).get("Message", str(exc))
            status = "ACCESS_DENIED" if code in ("AccessDenied", "AccessDeniedException") else "ERROR"
            return {
                "inspected_region": region,
                "status": status,
                "is_logging": None,
                "latest_delivery_time": None,
                "latest_delivery_error": None,
                "latest_digest_delivery_time": None,
                "latest_digest_delivery_error": None,
                "latest_cloudwatch_delivery_time": None,
                "latest_cloudwatch_delivery_error": None,
                "start_logging_time": None,
                "stop_logging_time": None,
                "error": f"[{code}] {msg}",
            }
        except Exception as exc:
            return {
                "inspected_region": region,
                "status": "ERROR",
                "is_logging": None,
                "latest_delivery_time": None,
                "latest_delivery_error": None,
                "latest_digest_delivery_time": None,
                "latest_digest_delivery_error": None,
                "latest_cloudwatch_delivery_time": None,
                "latest_cloudwatch_delivery_error": None,
                "start_logging_time": None,
                "stop_logging_time": None,
                "error": str(exc),
            }

    def _normalize_event_selectors(
        self,
        basic_selectors: list[dict[str, Any]],
        advanced_selectors: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """
        Normalize event selectors and evaluate management event read/write coverage.
        """
        if advanced_selectors:
            selector_type = "advanced"
            covers_read = False
            covers_write = False
            has_excluded = False
            excluded_list: list[str] = []
            is_indeterminate = False

            for selector in advanced_selectors:
                field_selectors = selector.get("FieldSelectors", [])
                if not isinstance(field_selectors, list) or not field_selectors:
                    is_indeterminate = True
                    continue

                # 1. Identify and validate the eventCategory for this selector
                event_category_fs: dict[str, Any] | None = None
                category_op_invalid = False

                for fs in field_selectors:
                    if fs.get("Field") == "eventCategory":
                        event_category_fs = fs
                        # In CloudTrail trails, eventCategory only supports Equals
                        other_ops = [k for k in fs.keys() if k != "Field" and k != "Equals"]
                        if other_ops:
                            category_op_invalid = True
                        break

                if event_category_fs is None or category_op_invalid:
                    is_indeterminate = True
                    continue

                category_equals = event_category_fs.get("Equals", [])
                if not isinstance(category_equals, list) or not category_equals:
                    is_indeterminate = True
                    continue

                # 2. Process based on eventCategory
                if "Management" in category_equals:
                    selector_covers_read = False
                    selector_covers_write = False
                    has_explicit_readonly = False

                    for fs in field_selectors:
                        field = fs.get("Field")

                        if field == "eventCategory":
                            continue

                        elif field == "readOnly":
                            has_explicit_readonly = True
                            ro_equals = fs.get("Equals", [])
                            if "true" in ro_equals:
                                selector_covers_read = True
                            if "false" in ro_equals:
                                selector_covers_write = True
                            other_ops = [k for k in fs.keys() if k != "Field" and k != "Equals"]
                            if other_ops or not any(v in ("true", "false") for v in ro_equals):
                                is_indeterminate = True

                        elif field == "eventSource":
                            # In CloudTrail trail management context, eventSource ONLY supports NotEquals
                            if "NotEquals" in fs:
                                has_excluded = True
                                excluded_list.extend(fs["NotEquals"])
                            positive_ops = [
                                k for k in fs.keys()
                                if k in ("Equals", "StartsWith", "EndsWith", "NotStartsWith", "NotEndsWith")
                            ]
                            if positive_ops or "NotEquals" not in fs:
                                is_indeterminate = True

                        else:
                            # Any other field in a management selector is unexpected/unsupported
                            is_indeterminate = True

                    if not has_explicit_readonly:
                        selector_covers_read = True
                        selector_covers_write = True

                    if selector_covers_read:
                        covers_read = True
                    if selector_covers_write:
                        covers_write = True

                elif "Data" in category_equals:
                    # Valid Data Event Selector: preserve configuration in raw output,
                    # but exclude data-specific fields (e.g. resources.type, resources.ARN)
                    # from management-event evaluation. A valid data selector alone does not
                    # make management coverage indeterminate.
                    continue

                else:
                    # Unknown/unsupported eventCategory
                    is_indeterminate = True

            if is_indeterminate:
                read_write_type = "INDETERMINATE"
            elif covers_read and covers_write:
                read_write_type = "All"
            elif covers_read:
                read_write_type = "ReadOnly"
            elif covers_write:
                read_write_type = "WriteOnly"
            else:
                read_write_type = "None"

            return {
                "status": "ASSESSED",
                "selector_type": selector_type,
                "read_write_type": read_write_type,
                "includes_management_events": bool(covers_read or covers_write),
                "has_excluded_sources": has_excluded,
                "excluded_sources": sorted(list(set(excluded_list))),
                "is_indeterminate": is_indeterminate,
                "raw_basic_selectors": basic_selectors,
                "raw_advanced_selectors": advanced_selectors,
                "error": None,
            }

        elif basic_selectors:
            selector_type = "basic"
            covers_read = False
            covers_write = False
            has_excluded = False
            excluded_list = []

            for bs in basic_selectors:
                if bs.get("IncludeManagementEvents", True):
                    rw = bs.get("ReadWriteType", "All")
                    if rw == "All":
                        covers_read = True
                        covers_write = True
                    elif rw == "ReadOnly":
                        covers_read = True
                    elif rw == "WriteOnly":
                        covers_write = True

                    excluded = bs.get("ExcludeManagementEventSources", [])
                    if excluded:
                        has_excluded = True
                        excluded_list.extend(excluded)

            if covers_read and covers_write:
                read_write_type = "All"
            elif covers_read:
                read_write_type = "ReadOnly"
            elif covers_write:
                read_write_type = "WriteOnly"
            else:
                read_write_type = "None"

            return {
                "status": "ASSESSED",
                "selector_type": selector_type,
                "read_write_type": read_write_type,
                "includes_management_events": bool(covers_read or covers_write),
                "has_excluded_sources": has_excluded,
                "excluded_sources": sorted(list(set(excluded_list))),
                "is_indeterminate": False,
                "raw_basic_selectors": basic_selectors,
                "raw_advanced_selectors": advanced_selectors,
                "error": None,
            }

        else:
            return {
                "status": "ASSESSED",
                "selector_type": "none",
                "read_write_type": "None",
                "includes_management_events": False,
                "has_excluded_sources": False,
                "excluded_sources": [],
                "is_indeterminate": False,
                "raw_basic_selectors": [],
                "raw_advanced_selectors": [],
                "error": None,
            }

    def _get_event_selectors(
        self,
        client: Any,
        trail_arn: str,
    ) -> dict[str, Any]:
        """
        Query event selectors using GetEventSelectors in the trail's HomeRegion.
        """
        try:
            resp = client.get_event_selectors(TrailName=trail_arn)
            raw_basic = resp.get("EventSelectors", [])
            raw_advanced = resp.get("AdvancedEventSelectors", [])
            return self._normalize_event_selectors(raw_basic, raw_advanced)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "Unknown")
            msg = exc.response.get("Error", {}).get("Message", str(exc))
            status = "ACCESS_DENIED" if code in ("AccessDenied", "AccessDeniedException") else "ERROR"
            return {
                "status": status,
                "selector_type": "none",
                "read_write_type": "None",
                "includes_management_events": False,
                "has_excluded_sources": False,
                "excluded_sources": [],
                "is_indeterminate": False,
                "raw_basic_selectors": [],
                "raw_advanced_selectors": [],
                "error": f"[{code}] {msg}",
            }
        except Exception as exc:
            return {
                "status": "ERROR",
                "selector_type": "none",
                "read_write_type": "None",
                "includes_management_events": False,
                "has_excluded_sources": False,
                "excluded_sources": [],
                "is_indeterminate": False,
                "raw_basic_selectors": [],
                "raw_advanced_selectors": [],
                "error": str(exc),
            }

    def collect(
        self,
        sts_client: Any | None = None,
        ec2_client: Any | None = None,
        regional_clients: dict[str, Any] | None = None,
        kms_clients: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """
        Collect factual CloudTrail configurations across all enabled AWS regions.

        Args:
            sts_client: Optional STS client override for testing.
            ec2_client: Optional EC2 client override for testing.
            regional_clients: Optional mapping of region -> CloudTrail client for testing.
            kms_clients: Optional mapping of region -> KMS client for testing.

        Returns:
            Dictionary containing:
            - account_id: 12-digit AWS account ID
            - account_arn: Canonical account root ARN
            - regional_discovery: Regional discovery status and metadata
            - trails: Canonical list of collected trail dictionaries
            - collection_errors: Non-fatal collection error messages

        Raises:
            CollectorPermissionError: If all regional discovery calls are denied.
            CollectorError: If caller identity or discovery encounters fatal errors.
        """
        collection_errors: list[str] = []

        # 1. Resolve Account Root ARN and Account ID
        account_arn = self._get_account_root_arn(sts_client=sts_client)
        account_id = account_arn.split(":")[4]

        # 2. Discover Enabled Regions
        enabled_regions, discovery_method, disc_failures = self._discover_regions(ec2_client=ec2_client)
        if disc_failures:
            for k, v in disc_failures.items():
                collection_errors.append(f"Regional discovery fallback: {k} -> {v}")

        # 3. Discover Trails Across Enabled Regions
        canonical_trails_raw: dict[str, dict[str, Any]] = {}
        successful_regions: list[str] = []
        failed_regions: dict[str, str] = {}
        permission_denied_regions: list[str] = []

        for region in enabled_regions:
            try:
                ct_client = (
                    regional_clients.get(region)
                    if regional_clients and region in regional_clients
                    else self.session_manager.get_client("cloudtrail", region_name=region)
                )
                resp = ct_client.describe_trails(includeShadowTrails=True)
                successful_regions.append(region)

                for trail_raw in resp.get("trailList", []):
                    trail_arn = trail_raw.get("TrailARN")
                    if trail_arn and trail_arn not in canonical_trails_raw:
                        canonical_trails_raw[trail_arn] = trail_raw

            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "Unknown")
                msg = exc.response.get("Error", {}).get("Message", str(exc))
                failed_regions[region] = f"[{code}] {msg}"
                if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
                    permission_denied_regions.append(region)
            except Exception as exc:
                failed_regions[region] = str(exc)

        # Evaluate Discovery Completeness
        if enabled_regions and len(failed_regions) == len(enabled_regions):
            if len(permission_denied_regions) == len(enabled_regions):
                raise CollectorPermissionError(
                    f"All regional CloudTrail discovery calls were denied access: {failed_regions}"
                )
            raise CollectorError(
                f"All regional CloudTrail discovery calls failed: {failed_regions}"
            )

        if discovery_method == "session_fallback" or failed_regions:
            discovery_status = "PARTIAL"
        else:
            discovery_status = "COMPLETE"

        # 4. Process Each Canonical Trail
        processed_trails: list[dict[str, Any]] = []

        for trail_arn, raw_trail in canonical_trails_raw.items():
            home_region = raw_trail.get("HomeRegion") or self.session_manager.region_name or "us-east-1"
            is_multi_region = bool(raw_trail.get("IsMultiRegionTrail", False))

            # Home region client for selectors and canonical status
            try:
                home_ct_client = (
                    regional_clients.get(home_region)
                    if regional_clients and home_region in regional_clients
                    else self.session_manager.get_client("cloudtrail", region_name=home_region)
                )
            except Exception as exc:
                home_ct_client = None
                collection_errors.append(f"Failed to create home region client for {trail_arn}: {exc}")

            # Regional Status Collection
            regional_status: dict[str, Any] = {}

            if is_multi_region:
                # Query in every enabled region that succeeded discovery
                for region in enabled_regions:
                    if region in failed_regions:
                        regional_status[region] = {
                            "inspected_region": region,
                            "status": "ERROR",
                            "is_logging": None,
                            "latest_delivery_time": None,
                            "latest_delivery_error": None,
                            "latest_digest_delivery_time": None,
                            "latest_digest_delivery_error": None,
                            "latest_cloudwatch_delivery_time": None,
                            "latest_cloudwatch_delivery_error": None,
                            "start_logging_time": None,
                            "stop_logging_time": None,
                            "error": failed_regions[region],
                        }
                    else:
                        try:
                            ct_client = (
                                regional_clients.get(region)
                                if regional_clients and region in regional_clients
                                else self.session_manager.get_client("cloudtrail", region_name=region)
                            )
                            status_dict = self._get_trail_status(ct_client, trail_arn, region)
                            regional_status[region] = status_dict
                        except Exception as exc:
                            regional_status[region] = {
                                "inspected_region": region,
                                "status": "ERROR",
                                "is_logging": None,
                                "latest_delivery_time": None,
                                "latest_delivery_error": None,
                                "latest_digest_delivery_time": None,
                                "latest_digest_delivery_error": None,
                                "latest_cloudwatch_delivery_time": None,
                                "latest_cloudwatch_delivery_error": None,
                                "start_logging_time": None,
                                "stop_logging_time": None,
                                "error": str(exc),
                            }
            else:
                # Single-region trail: query only in home_region
                if home_ct_client is not None:
                    status_dict = self._get_trail_status(home_ct_client, trail_arn, home_region)
                else:
                    status_dict = {
                        "inspected_region": home_region,
                        "status": "ERROR",
                        "is_logging": None,
                        "latest_delivery_time": None,
                        "latest_delivery_error": None,
                        "latest_digest_delivery_time": None,
                        "latest_digest_delivery_error": None,
                        "latest_cloudwatch_delivery_time": None,
                        "latest_cloudwatch_delivery_error": None,
                        "start_logging_time": None,
                        "stop_logging_time": None,
                        "error": "Failed to create home region client",
                    }
                regional_status[home_region] = status_dict

            # Canonical Status (HomeRegion)
            if home_region in regional_status:
                canonical_status = regional_status[home_region]
            else:
                canonical_status = {
                    "inspected_region": home_region,
                    "status": "ERROR",
                    "is_logging": None,
                    "latest_delivery_time": None,
                    "latest_delivery_error": None,
                    "latest_digest_delivery_time": None,
                    "latest_digest_delivery_error": None,
                    "latest_cloudwatch_delivery_time": None,
                    "latest_cloudwatch_delivery_error": None,
                    "start_logging_time": None,
                    "stop_logging_time": None,
                    "error": "Home region status unassessed",
                }

            # Event Selectors Collection (HomeRegion)
            if home_ct_client is not None:
                event_selectors = self._get_trail_event_selectors(home_ct_client, trail_arn)
            else:
                event_selectors = {
                    "status": "ERROR",
                    "selector_type": "none",
                    "read_write_type": "None",
                    "includes_management_events": False,
                    "has_excluded_sources": False,
                    "excluded_sources": [],
                    "is_indeterminate": False,
                    "raw_basic_selectors": [],
                    "raw_advanced_selectors": [],
                    "error": "Failed to create home region client",
                }

            # KMS Key Details Collection
            kms_key_id = raw_trail.get("KmsKeyId")
            target_kms_region = self._parse_kms_target_region(kms_key_id, home_region) if kms_key_id else home_region
            kms_override = kms_clients.get(target_kms_region) if kms_clients else None
            kms_details = self._get_kms_key_details(
                kms_key_id,
                home_region,
                kms_client_override=kms_override,
            )

            processed_trails.append({
                "name": raw_trail.get("Name", "Unknown"),
                "trail_arn": trail_arn,
                "home_region": home_region,
                "is_multi_region": is_multi_region,
                "include_global_service_events": bool(raw_trail.get("IncludeGlobalServiceEvents", False)),
                "is_organization_trail": bool(raw_trail.get("IsOrganizationTrail", False)),
                "log_file_validation_enabled": bool(raw_trail.get("LogFileValidationEnabled", False)),
                "s3_bucket_name": raw_trail.get("S3BucketName"),
                "s3_key_prefix": raw_trail.get("S3KeyPrefix"),
                "sns_topic_name": raw_trail.get("SnsTopicName"),
                "sns_topic_arn": raw_trail.get("SnsTopicARN"),
                "cloudwatch_logs_log_group_arn": raw_trail.get("CloudWatchLogsLogGroupArn"),
                "cloudwatch_logs_role_arn": raw_trail.get("CloudWatchLogsRoleArn"),
                "kms_key_id": kms_key_id,
                "kms_key_details": kms_details,
                "status": canonical_status,
                "regional_status": regional_status,
                "event_selectors": event_selectors,
            })

        return {
            "account_id": account_id,
            "account_arn": account_arn,
            "regional_discovery": {
                "status": discovery_status,
                "attempted_regions": enabled_regions,
                "successful_regions": successful_regions,
                "failed_regions": failed_regions,
                "discovery_method": discovery_method,
            },
            "trails": processed_trails,
            "collection_errors": collection_errors,
        }

    def _get_trail_event_selectors(self, client: Any, trail_arn: str) -> dict[str, Any]:
        """Query event selectors using GetEventSelectors."""
        return self._get_event_selectors(client, trail_arn)
