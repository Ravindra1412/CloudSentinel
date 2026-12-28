"""
Isolated, clearly simulated AWS collector fixtures for CloudSentinel Demo Mode.

SAFETY GUARANTEES:
- Zero real AWS account IDs (uses unmistakable identifier 'DEMO-000000000000').
- Zero credentials, secrets, or tokens.
- Zero AWS API or network calls.
- Produces collector-shaped dictionaries matching the exact contracts expected by
  the existing 19 CloudSentinel rules in `cloudsentinel/rules/`.
"""

from __future__ import annotations

import copy
from typing import Any

DEMO_ACCOUNT_ID = "DEMO-000000000000"
DEMO_ACCOUNT_ARN = "arn:aws:iam::DEMO-000000000000:root"
DEMO_REGION = "us-east-1"
DEMO_BANNER = "DEMO DATA – SIMULATED AWS FINDINGS"
DEMO_REPORT_ID = "demo-simulated-posture-report"


def build_demo_s3_data() -> dict[str, Any]:
    """
    Simulated S3Collector output exercising S3-001, S3-002, and S3-003.

    Includes both insecure and compliant buckets:
    - demo-public-analytics-logs: missing PAB, no explicit encryption, no policy.
    - demo-app-assets: partial PAB, explicit AES256, policy lacking HTTPS Deny.
    - demo-finance-backups: full PAB, explicit SSE-KMS, HTTPS-enforcing Deny policy.
    """
    return {
        "account_level_public_access_block": {
            "status": "NOT_CONFIGURED",
            "config": None,
            "error": None,
        },
        "buckets": [
            {
                "name": "demo-public-analytics-logs",
                "arn": "arn:aws:s3:::demo-public-analytics-logs",
                "creation_date": "2024-03-14T09:15:00+00:00",
                "region": DEMO_REGION,
                "public_access_block": {
                    "status": "NOT_CONFIGURED",
                    "config": None,
                    "error": None,
                },
                "encryption": {
                    "status": "NOT_CONFIGURED",
                    "rules": None,
                    "error": None,
                },
                "policy": {
                    "status": "NOT_CONFIGURED",
                    "document": None,
                    "error": None,
                },
                "policy_status": {
                    "status": "NOT_CONFIGURED",
                    "is_public": False,
                    "error": None,
                },
                "acl": {
                    "status": "CONFIGURED",
                    "grants": [],
                    "owner": {"ID": "demo-owner"},
                    "error": None,
                },
            },
            {
                "name": "demo-app-assets",
                "arn": "arn:aws:s3:::demo-app-assets",
                "creation_date": "2024-08-22T12:00:00+00:00",
                "region": DEMO_REGION,
                "public_access_block": {
                    "status": "CONFIGURED",
                    "config": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": False,
                        "RestrictPublicBuckets": False,
                    },
                    "error": None,
                },
                "encryption": {
                    "status": "CONFIGURED",
                    "rules": [
                        {
                            "ApplyServerSideEncryptionByDefault": {
                                "SSEAlgorithm": "AES256",
                            }
                        }
                    ],
                    "error": None,
                },
                "policy": {
                    "status": "CONFIGURED",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "AllowDemoAppRead",
                                "Effect": "Allow",
                                "Principal": {
                                    "AWS": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:role/demo-web-role"
                                },
                                "Action": ["s3:GetObject"],
                                "Resource": ["arn:aws:s3:::demo-app-assets/*"],
                            }
                        ],
                    },
                    "error": None,
                },
                "policy_status": {
                    "status": "CONFIGURED",
                    "is_public": False,
                    "error": None,
                },
                "acl": {
                    "status": "CONFIGURED",
                    "grants": [],
                    "owner": {"ID": "demo-owner"},
                    "error": None,
                },
            },
            {
                "name": "demo-finance-backups",
                "arn": "arn:aws:s3:::demo-finance-backups",
                "creation_date": "2025-01-10T08:30:00+00:00",
                "region": DEMO_REGION,
                "public_access_block": {
                    "status": "CONFIGURED",
                    "config": {
                        "BlockPublicAcls": True,
                        "IgnorePublicAcls": True,
                        "BlockPublicPolicy": True,
                        "RestrictPublicBuckets": True,
                    },
                    "error": None,
                },
                "encryption": {
                    "status": "CONFIGURED",
                    "rules": [
                        {
                            "ApplyServerSideEncryptionByDefault": {
                                "SSEAlgorithm": "aws:kms",
                                "KMSMasterKeyID": f"arn:aws:kms:{DEMO_REGION}:{DEMO_ACCOUNT_ID}:key/demo-kms-s3-01",
                            }
                        }
                    ],
                    "error": None,
                },
                "policy": {
                    "status": "CONFIGURED",
                    "document": {
                        "Version": "2012-10-17",
                        "Statement": [
                            {
                                "Sid": "EnforceTLS",
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "s3:*",
                                "Resource": [
                                    "arn:aws:s3:::demo-finance-backups",
                                    "arn:aws:s3:::demo-finance-backups/*",
                                ],
                                "Condition": {
                                    "Bool": {"aws:SecureTransport": "false"},
                                },
                            }
                        ],
                    },
                    "error": None,
                },
                "policy_status": {
                    "status": "CONFIGURED",
                    "is_public": False,
                    "error": None,
                },
                "acl": {
                    "status": "CONFIGURED",
                    "grants": [],
                    "owner": {"ID": "demo-owner"},
                    "error": None,
                },
            },
        ],
        "errors": [],
    }


def build_demo_iam_data() -> dict[str, Any]:
    """
    Simulated IAMCollector output exercising IAM-001, IAM-002, IAM-003, and IAM-004.

    Includes both non-compliant and compliant identities.
    """
    admin_policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
    readonly_policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"

    return {
        "account_summary": {
            "status": "CONFIGURED",
            "data": {
                "AccountMFAEnabled": 0,
                "AccountAccessKeysPresent": 1,
            },
            "error": None,
        },
        "users": [
            {
                "UserName": "demo-dev-alice",
                "Arn": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/demo-dev-alice",
                "UserId": "AIDADEMOALICE0001",
                "Path": "/",
                "GroupList": [],
                "UserPolicyList": [],
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "ReadOnlyAccess",
                        "PolicyArn": readonly_policy_arn,
                    }
                ],
            },
            {
                "UserName": "demo-breakglass-admin",
                "Arn": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/demo-breakglass-admin",
                "UserId": "AIDADEMOADMIN0002",
                "Path": "/",
                "GroupList": [],
                "UserPolicyList": [],
                "AttachedManagedPolicies": [
                    {
                        "PolicyName": "AdministratorAccess",
                        "PolicyArn": admin_policy_arn,
                    }
                ],
            },
            {
                "UserName": "demo-auditor-bob",
                "Arn": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:user/demo-auditor-bob",
                "UserId": "AIDADEMOBOB0003",
                "Path": "/",
                "GroupList": ["demo-auditors"],
                "UserPolicyList": [],
                "AttachedManagedPolicies": [],
            },
        ],
        "groups": [
            {
                "GroupName": "demo-auditors",
                "Arn": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:group/demo-auditors",
                "GroupPolicyList": [
                    {
                        "PolicyName": "DemoAuditReadOnly",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": ["s3:ListAllMyBuckets", "s3:GetBucketLocation"],
                                    "Resource": ["*"],
                                }
                            ],
                        },
                    }
                ],
                "AttachedManagedPolicies": [],
            }
        ],
        "roles": [
            {
                "RoleName": "demo-deploy-role",
                "Arn": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:role/demo-deploy-role",
                "Path": "/",
                "is_service_linked": False,
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": ["sts:AssumeRole"],
                        }
                    ],
                },
                "RolePolicyList": [
                    {
                        "PolicyName": "DemoInlineWildcardAdmin",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": ["*"],
                                    "Resource": ["*"],
                                }
                            ],
                        },
                    }
                ],
                "AttachedManagedPolicies": [],
            },
            {
                "RoleName": "demo-web-role",
                "Arn": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:role/demo-web-role",
                "Path": "/",
                "is_service_linked": False,
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": ["sts:AssumeRole"],
                        }
                    ],
                },
                "RolePolicyList": [
                    {
                        "PolicyName": "DemoAppScopedRead",
                        "PolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": ["s3:GetObject"],
                                    "Resource": ["arn:aws:s3:::demo-app-assets/*"],
                                }
                            ],
                        },
                    }
                ],
                "AttachedManagedPolicies": [],
            },
        ],
        "managed_policies": {
            admin_policy_arn: {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["*"],
                        "Resource": ["*"],
                    }
                ],
            },
            readonly_policy_arn: {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["s3:Get*", "s3:List*"],
                        "Resource": ["*"],
                    }
                ],
            },
        },
        "service_linked_roles_count": 2,
        "service_linked_roles_excluded": True,
        "policy_fetch_errors": [],
        "errors": [],
    }


def build_demo_cloudtrail_data() -> dict[str, Any]:
    """
    Simulated CloudTrailCollector output exercising CT-001, CT-002, CT-003, and CT-004.

    Contains:
    - demo-legacy-trail (single-region, no validation, no CloudWatch, no KMS) -> triggers CT-001..CT-004.
    - demo-hardened-regional-trail (single-region, validation + CW + customer KMS) -> passes CT-002..CT-004.
    """
    legacy_arn = f"arn:aws:cloudtrail:us-east-1:{DEMO_ACCOUNT_ID}:trail/demo-legacy-trail"
    hardened_arn = f"arn:aws:cloudtrail:us-west-2:{DEMO_ACCOUNT_ID}:trail/demo-hardened-regional-trail"
    kms_cmk_arn = f"arn:aws:kms:us-west-2:{DEMO_ACCOUNT_ID}:key/demo-kms-ct-01"

    return {
        "account_id": DEMO_ACCOUNT_ID,
        "account_arn": DEMO_ACCOUNT_ARN,
        "regional_discovery": {
            "status": "COMPLETE",
            "attempted_regions": ["us-east-1", "us-west-2", "eu-west-1"],
            "successful_regions": ["us-east-1", "us-west-2", "eu-west-1"],
            "failed_regions": {},
            "discovery_method": "demo_fixture",
        },
        "trails": [
            {
                "name": "demo-legacy-trail",
                "trail_arn": legacy_arn,
                "home_region": "us-east-1",
                "is_multi_region": False,
                "include_global_service_events": True,
                "is_organization_trail": False,
                "log_file_validation_enabled": False,
                "s3_bucket_name": "demo-public-analytics-logs",
                "s3_key_prefix": "cloudtrail/",
                "sns_topic_name": None,
                "sns_topic_arn": None,
                "cloudwatch_logs_log_group_arn": None,
                "cloudwatch_logs_role_arn": None,
                "kms_key_id": None,
                "kms_key_details": {
                    "status": "NOT_CONFIGURED",
                    "key_arn": None,
                    "key_region": None,
                    "key_state": None,
                    "key_manager": None,
                    "error": None,
                },
                "status": {
                    "inspected_region": "us-east-1",
                    "status": "ASSESSED",
                    "is_logging": True,
                    "latest_delivery_time": "2026-12-28T11:00:00+00:00",
                    "latest_delivery_error": None,
                    "latest_digest_delivery_time": None,
                    "latest_digest_delivery_error": None,
                    "latest_cloudwatch_delivery_time": None,
                    "latest_cloudwatch_delivery_error": None,
                    "start_logging_time": "2024-05-01T00:00:00+00:00",
                    "stop_logging_time": None,
                    "error": None,
                },
                "regional_status": {
                    "us-east-1": {
                        "inspected_region": "us-east-1",
                        "status": "ASSESSED",
                        "is_logging": True,
                        "latest_delivery_time": "2026-12-28T11:00:00+00:00",
                        "latest_delivery_error": None,
                        "latest_digest_delivery_time": None,
                        "latest_digest_delivery_error": None,
                        "latest_cloudwatch_delivery_time": None,
                        "latest_cloudwatch_delivery_error": None,
                        "start_logging_time": "2024-05-01T00:00:00+00:00",
                        "stop_logging_time": None,
                        "error": None,
                    }
                },
                "event_selectors": {
                    "status": "ASSESSED",
                    "selector_type": "basic",
                    "read_write_type": "WriteOnly",
                    "includes_management_events": True,
                    "has_excluded_sources": False,
                    "excluded_sources": [],
                    "is_indeterminate": False,
                    "raw_basic_selectors": [
                        {"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True}
                    ],
                    "raw_advanced_selectors": [],
                    "error": None,
                },
            },
            {
                "name": "demo-hardened-regional-trail",
                "trail_arn": hardened_arn,
                "home_region": "us-west-2",
                "is_multi_region": False,
                "include_global_service_events": False,
                "is_organization_trail": False,
                "log_file_validation_enabled": True,
                "s3_bucket_name": "demo-finance-backups",
                "s3_key_prefix": "cloudtrail-hardened/",
                "sns_topic_name": None,
                "sns_topic_arn": None,
                "cloudwatch_logs_log_group_arn": (
                    f"arn:aws:logs:us-west-2:{DEMO_ACCOUNT_ID}:log-group:demo-cloudtrail:*"
                ),
                "cloudwatch_logs_role_arn": (
                    f"arn:aws:iam::{DEMO_ACCOUNT_ID}:role/demo-cloudtrail-cw-role"
                ),
                "kms_key_id": kms_cmk_arn,
                "kms_key_details": {
                    "status": "ASSESSED",
                    "key_arn": kms_cmk_arn,
                    "key_region": "us-west-2",
                    "key_state": "Enabled",
                    "key_manager": "CUSTOMER",
                    "error": None,
                },
                "status": {
                    "inspected_region": "us-west-2",
                    "status": "ASSESSED",
                    "is_logging": True,
                    "latest_delivery_time": "2026-12-28T11:05:00+00:00",
                    "latest_delivery_error": None,
                    "latest_digest_delivery_time": "2026-12-28T11:00:00+00:00",
                    "latest_digest_delivery_error": None,
                    "latest_cloudwatch_delivery_time": "2026-12-28T11:04:00+00:00",
                    "latest_cloudwatch_delivery_error": None,
                    "start_logging_time": "2025-02-01T00:00:00+00:00",
                    "stop_logging_time": None,
                    "error": None,
                },
                "regional_status": {
                    "us-west-2": {
                        "inspected_region": "us-west-2",
                        "status": "ASSESSED",
                        "is_logging": True,
                        "latest_delivery_time": "2026-12-28T11:05:00+00:00",
                        "latest_delivery_error": None,
                        "latest_digest_delivery_time": "2026-12-28T11:00:00+00:00",
                        "latest_digest_delivery_error": None,
                        "latest_cloudwatch_delivery_time": "2026-12-28T11:04:00+00:00",
                        "latest_cloudwatch_delivery_error": None,
                        "start_logging_time": "2025-02-01T00:00:00+00:00",
                        "stop_logging_time": None,
                        "error": None,
                    }
                },
                "event_selectors": {
                    "status": "ASSESSED",
                    "selector_type": "basic",
                    "read_write_type": "All",
                    "includes_management_events": True,
                    "has_excluded_sources": False,
                    "excluded_sources": [],
                    "is_indeterminate": False,
                    "raw_basic_selectors": [
                        {"ReadWriteType": "All", "IncludeManagementEvents": True}
                    ],
                    "raw_advanced_selectors": [],
                    "error": None,
                },
            },
        ],
        "collection_errors": [],
    }


def build_demo_network_data() -> dict[str, Any]:
    """
    Simulated NetworkCollector output exercising NET-001 through NET-008.

    Topology (internally consistent across VPC, IGW, subnets, route tables,
    NACLs, Security Groups, ENIs, and EC2 instances):
    - vpc-demo-0001 (10.20.0.0/16) with active attached IGW igw-demo-0001.
    - subnet-demo-pub-01 (10.20.1.0/24): default route -> igw-demo-0001;
      nacl acl-demo-pub-01 permits inbound 0.0.0.0/0 (triggers NET-008)
      and outbound ephemeral return ports 1024-65535.
    - subnet-demo-priv-01 (10.20.2.0/24): local route only (NO IGW route);
      nacl acl-demo-priv-01 denies public SSH/RDP (passes NET-008).
    - EC2 instances:
      * i-demo-bastion-01 (running, public subnet, public IP 54.210.1.10, sg-demo-bastion, IMDSv1 optional)
        -> triggers NET-005 (HIGH, port 22 reachable across all layers) and NET-006.
      * i-demo-web-01 (running, public subnet, public IP 54.210.1.20, sg-demo-web-public, IMDSv2 required)
        -> triggers NET-005 (MEDIUM, ports 80/443 reachable), passes NET-006.
      * i-demo-private-db-01 (running, private subnet, NO public IP, sg-demo-db-exposed, IMDSv2 required)
        -> sg-demo-db-exposed triggers NET-004, yet NET-005 does NOT falsely flag this instance!
      * i-demo-stopped-01 (stopped, public subnet, public IP 54.210.1.99, sg-demo-bastion, IMDSv2 required)
        -> NOT flagged by NET-005 because lifecycle state is 'stopped'.
    """
    vpc_id = "vpc-demo-0001"
    igw_id = "igw-demo-0001"
    pub_subnet_id = "subnet-demo-pub-01"
    priv_subnet_id = "subnet-demo-priv-01"
    pub_rt_id = "rtb-demo-pub-01"
    priv_rt_id = "rtb-demo-priv-01"
    pub_nacl_id = "acl-demo-pub-01"
    priv_nacl_id = "acl-demo-priv-01"

    return {
        "is_multi_region_scan": False,
        "regional_scope": {"assessed_region": DEMO_REGION},
        "status": "COMPLETE",
        "category_status": {
            "vpcs": "COMPLETE",
            "subnets": "COMPLETE",
            "instances": "COMPLETE",
            "network_interfaces": "COMPLETE",
            "security_groups": "COMPLETE",
            "route_tables": "COMPLETE",
            "internet_gateways": "COMPLETE",
            "network_acls": "COMPLETE",
        },
        "errors": [],
        "vpcs": [
            {
                "vpc_id": vpc_id,
                "cidr_block": "10.20.0.0/16",
                "ipv6_cidr_blocks": [],
                "is_default": False,
                "state": "available",
                "tags": {"Name": "demo-prod-vpc", "Environment": "simulated-demo"},
            }
        ],
        "internet_gateways": [
            {
                "igw_id": igw_id,
                "attachments": [{"vpc_id": vpc_id, "state": "available"}],
                "attached_vpc_ids": [vpc_id],
                "is_attached": True,
                "tags": {"Name": "demo-igw"},
            }
        ],
        "route_tables": [
            {
                "route_table_id": pub_rt_id,
                "vpc_id": vpc_id,
                "is_main": False,
                "associated_subnet_ids": [pub_subnet_id],
                "routes": [
                    {"destination_cidr": "10.20.0.0/16", "gateway_id": "local", "state": "active"},
                    {"destination_cidr": "0.0.0.0/0", "gateway_id": igw_id, "state": "active"},
                ],
                "tags": {"Name": "demo-public-rt"},
            },
            {
                "route_table_id": priv_rt_id,
                "vpc_id": vpc_id,
                "is_main": True,
                "associated_subnet_ids": [priv_subnet_id],
                "routes": [
                    {"destination_cidr": "10.20.0.0/16", "gateway_id": "local", "state": "active"},
                ],
                "tags": {"Name": "demo-private-rt"},
            },
        ],
        "network_acls": [
            {
                "nacl_id": pub_nacl_id,
                "vpc_id": vpc_id,
                "is_default": False,
                "associated_subnet_ids": [pub_subnet_id],
                "ingress_rules": [
                    {
                        "rule_number": 100,
                        "protocol": "6",
                        "rule_action": "allow",
                        "cidr_block": "0.0.0.0/0",
                        "from_port": 22,
                        "to_port": 22,
                    },
                    {
                        "rule_number": 110,
                        "protocol": "6",
                        "rule_action": "allow",
                        "cidr_block": "0.0.0.0/0",
                        "from_port": 80,
                        "to_port": 80,
                    },
                    {
                        "rule_number": 120,
                        "protocol": "6",
                        "rule_action": "allow",
                        "cidr_block": "0.0.0.0/0",
                        "from_port": 443,
                        "to_port": 443,
                    },
                ],
                "egress_rules": [
                    {
                        "rule_number": 100,
                        "protocol": "6",
                        "rule_action": "allow",
                        "cidr_block": "0.0.0.0/0",
                        "from_port": 1024,
                        "to_port": 65535,
                    },
                ],
                "implicit_default_action": "deny",
                "tags": {"Name": "demo-public-nacl"},
            },
            {
                "nacl_id": priv_nacl_id,
                "vpc_id": vpc_id,
                "is_default": False,
                "associated_subnet_ids": [priv_subnet_id],
                "ingress_rules": [
                    {
                        "rule_number": 100,
                        "protocol": "6",
                        "rule_action": "deny",
                        "cidr_block": "0.0.0.0/0",
                        "from_port": 22,
                        "to_port": 22,
                    },
                    {
                        "rule_number": 110,
                        "protocol": "6",
                        "rule_action": "deny",
                        "cidr_block": "0.0.0.0/0",
                        "from_port": 3389,
                        "to_port": 3389,
                    },
                    {
                        "rule_number": 120,
                        "protocol": "6",
                        "rule_action": "allow",
                        "cidr_block": "10.20.0.0/16",
                        "from_port": 5432,
                        "to_port": 5432,
                    },
                ],
                "egress_rules": [
                    {
                        "rule_number": 100,
                        "protocol": "6",
                        "rule_action": "allow",
                        "cidr_block": "10.20.0.0/16",
                        "from_port": 1024,
                        "to_port": 65535,
                    },
                ],
                "implicit_default_action": "deny",
                "tags": {"Name": "demo-private-nacl"},
            },
        ],
        "subnets": [
            {
                "subnet_id": pub_subnet_id,
                "vpc_id": vpc_id,
                "cidr_block": "10.20.1.0/24",
                "ipv6_cidr_blocks": [],
                "availability_zone": "us-east-1a",
                "map_public_ip_on_launch": True,
                "route_table_id": pub_rt_id,
                "route_table_association_type": "EXPLICIT",
                "network_acl_id": pub_nacl_id,
                "network_acl_association_type": "EXPLICIT",
                "tags": {"Name": "demo-public-subnet"},
            },
            {
                "subnet_id": priv_subnet_id,
                "vpc_id": vpc_id,
                "cidr_block": "10.20.2.0/24",
                "ipv6_cidr_blocks": [],
                "availability_zone": "us-east-1b",
                "map_public_ip_on_launch": False,
                "route_table_id": priv_rt_id,
                "route_table_association_type": "EXPLICIT",
                "network_acl_id": priv_nacl_id,
                "network_acl_association_type": "EXPLICIT",
                "tags": {"Name": "demo-private-subnet"},
            },
        ],
        "security_groups": [
            {
                "group_id": "sg-demo-bastion",
                "group_name": "demo-bastion-sg",
                "vpc_id": vpc_id,
                "description": "Simulated bastion SG allowing public SSH (NET-001) and unrestricted egress (NET-007)",
                "inbound_rules": [
                    {
                        "protocol": "6",
                        "from_port": 22,
                        "to_port": 22,
                        "ipv4_cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    }
                ],
                "outbound_rules": [
                    {
                        "protocol": "-1",
                        "from_port": None,
                        "to_port": None,
                        "ipv4_cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    }
                ],
                "tags": {"Name": "demo-bastion-sg"},
            },
            {
                "group_id": "sg-demo-rdp-jump",
                "group_name": "demo-rdp-jump-sg",
                "vpc_id": vpc_id,
                "description": "Simulated Windows jump SG allowing public RDP (NET-002)",
                "inbound_rules": [
                    {
                        "protocol": "6",
                        "from_port": 3389,
                        "to_port": 3389,
                        "ipv4_cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    }
                ],
                "outbound_rules": [
                    {
                        "protocol": "6",
                        "from_port": 443,
                        "to_port": 443,
                        "ipv4_cidrs": ["10.20.0.0/16"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    }
                ],
                "tags": {"Name": "demo-rdp-jump-sg"},
            },
            {
                "group_id": "sg-demo-open-legacy",
                "group_name": "demo-open-legacy-sg",
                "vpc_id": vpc_id,
                "description": "Simulated legacy SG permitting all inbound traffic (NET-003)",
                "inbound_rules": [
                    {
                        "protocol": "-1",
                        "from_port": None,
                        "to_port": None,
                        "ipv4_cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    }
                ],
                "outbound_rules": [],
                "tags": {"Name": "demo-open-legacy-sg"},
            },
            {
                "group_id": "sg-demo-db-exposed",
                "group_name": "demo-db-sg",
                "vpc_id": vpc_id,
                "description": "Simulated DB SG with overly broad ingress rule (NET-004) attached to private DB",
                "inbound_rules": [
                    {
                        "protocol": "6",
                        "from_port": 5432,
                        "to_port": 5432,
                        "ipv4_cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    },
                    {
                        "protocol": "6",
                        "from_port": 3306,
                        "to_port": 3306,
                        "ipv4_cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    },
                ],
                "outbound_rules": [],
                "tags": {"Name": "demo-db-sg"},
            },
            {
                "group_id": "sg-demo-web-public",
                "group_name": "demo-web-public-sg",
                "vpc_id": vpc_id,
                "description": "Simulated web tier SG allowing HTTP/HTTPS from internet",
                "inbound_rules": [
                    {
                        "protocol": "6",
                        "from_port": 80,
                        "to_port": 80,
                        "ipv4_cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    },
                    {
                        "protocol": "6",
                        "from_port": 443,
                        "to_port": 443,
                        "ipv4_cidrs": ["0.0.0.0/0"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    },
                ],
                "outbound_rules": [],
                "tags": {"Name": "demo-web-public-sg"},
            },
            {
                "group_id": "sg-demo-private-app",
                "group_name": "demo-private-app-sg",
                "vpc_id": vpc_id,
                "description": "Compliant internal-only application SG",
                "inbound_rules": [
                    {
                        "protocol": "6",
                        "from_port": 8443,
                        "to_port": 8443,
                        "ipv4_cidrs": ["10.20.0.0/16"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    }
                ],
                "outbound_rules": [
                    {
                        "protocol": "6",
                        "from_port": 5432,
                        "to_port": 5432,
                        "ipv4_cidrs": ["10.20.2.0/24"],
                        "ipv6_cidrs": [],
                        "prefix_list_ids": [],
                        "referenced_group_ids": [],
                    }
                ],
                "tags": {"Name": "demo-private-app-sg"},
            },
        ],
        "instances": [
            {
                "instance_id": "i-demo-bastion-01",
                "vpc_id": vpc_id,
                "subnet_id": pub_subnet_id,
                "state": "running",
                "instance_type": "t3.micro",
                "security_group_ids": ["sg-demo-bastion"],
                "metadata_options": {
                    "state": "applied",
                    "http_tokens": "optional",
                    "http_endpoint": "enabled",
                    "http_put_response_hop_limit": 2,
                },
                "network_interfaces": [
                    {
                        "eni_id": "eni-demo-bastion-01",
                        "subnet_id": pub_subnet_id,
                        "vpc_id": vpc_id,
                        "primary_public_ip": "54.210.1.10",
                        "elastic_ip": None,
                        "private_ip_addresses": ["10.20.1.10"],
                        "assigned_ipv6_addresses": [],
                        "globally_routable_ipv6_addresses": [],
                        "security_group_ids": ["sg-demo-bastion"],
                        "status": "in-use",
                        "tags": {},
                    }
                ],
                "tags": {"Name": "demo-bastion-host", "Role": "bastion"},
            },
            {
                "instance_id": "i-demo-web-01",
                "vpc_id": vpc_id,
                "subnet_id": pub_subnet_id,
                "state": "running",
                "instance_type": "t3.small",
                "security_group_ids": ["sg-demo-web-public"],
                "metadata_options": {
                    "state": "applied",
                    "http_tokens": "required",
                    "http_endpoint": "enabled",
                    "http_put_response_hop_limit": 1,
                },
                "network_interfaces": [
                    {
                        "eni_id": "eni-demo-web-01",
                        "subnet_id": pub_subnet_id,
                        "vpc_id": vpc_id,
                        "primary_public_ip": "54.210.1.20",
                        "elastic_ip": None,
                        "private_ip_addresses": ["10.20.1.20"],
                        "assigned_ipv6_addresses": [],
                        "globally_routable_ipv6_addresses": [],
                        "security_group_ids": ["sg-demo-web-public"],
                        "status": "in-use",
                        "tags": {},
                    }
                ],
                "tags": {"Name": "demo-public-web", "Role": "web"},
            },
            {
                "instance_id": "i-demo-private-db-01",
                "vpc_id": vpc_id,
                "subnet_id": priv_subnet_id,
                "state": "running",
                "instance_type": "r6g.large",
                "security_group_ids": ["sg-demo-db-exposed"],
                "metadata_options": {
                    "state": "applied",
                    "http_tokens": "required",
                    "http_endpoint": "enabled",
                    "http_put_response_hop_limit": 1,
                },
                "network_interfaces": [
                    {
                        "eni_id": "eni-demo-db-01",
                        "subnet_id": priv_subnet_id,
                        "vpc_id": vpc_id,
                        "primary_public_ip": None,
                        "elastic_ip": None,
                        "private_ip_addresses": ["10.20.2.50"],
                        "assigned_ipv6_addresses": [],
                        "globally_routable_ipv6_addresses": [],
                        "security_group_ids": ["sg-demo-db-exposed"],
                        "status": "in-use",
                        "tags": {},
                    }
                ],
                "tags": {"Name": "demo-private-postgres", "Role": "database"},
            },
            {
                "instance_id": "i-demo-stopped-01",
                "vpc_id": vpc_id,
                "subnet_id": pub_subnet_id,
                "state": "stopped",
                "instance_type": "t3.micro",
                "security_group_ids": ["sg-demo-bastion"],
                "metadata_options": {
                    "state": "applied",
                    "http_tokens": "required",
                    "http_endpoint": "enabled",
                    "http_put_response_hop_limit": 1,
                },
                "network_interfaces": [
                    {
                        "eni_id": "eni-demo-stopped-01",
                        "subnet_id": pub_subnet_id,
                        "vpc_id": vpc_id,
                        "primary_public_ip": "54.210.1.99",
                        "elastic_ip": None,
                        "private_ip_addresses": ["10.20.1.99"],
                        "assigned_ipv6_addresses": [],
                        "globally_routable_ipv6_addresses": [],
                        "security_group_ids": ["sg-demo-bastion"],
                        "status": "in-use",
                        "tags": {},
                    }
                ],
                "tags": {"Name": "demo-stopped-host"},
            },
        ],
    }


def build_all_demo_fixtures() -> dict[str, dict[str, Any]]:
    """Return fresh copies of simulated collector payloads for all four domains."""
    return copy.deepcopy(
        {
            "s3": build_demo_s3_data(),
            "iam": build_demo_iam_data(),
            "cloudtrail": build_demo_cloudtrail_data(),
            "network": build_demo_network_data(),
        }
    )
