"""Resource collectors for CloudSentinel."""

from cloudsentinel.collectors.base import BaseCollector, CollectorError, CollectorPermissionError
from cloudsentinel.collectors.s3 import S3Collector
from cloudsentinel.collectors.iam import IAMCollector, normalize_policy_document
from cloudsentinel.collectors.cloudtrail import CloudTrailCollector
from cloudsentinel.collectors.network import NetworkCollector

__all__ = [
    "BaseCollector",
    "CollectorError",
    "CollectorPermissionError",
    "S3Collector",
    "IAMCollector",
    "normalize_policy_document",
    "CloudTrailCollector",
    "NetworkCollector",
]
