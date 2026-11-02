"""AWS CloudTrail security rules for CloudSentinel."""

from cloudsentinel.rules.cloudtrail.cloudtrail_multi_region import (
    CloudTrailMultiRegionRule,
    TrailQualificationState,
)
from cloudsentinel.rules.cloudtrail.cloudtrail_log_validation import (
    CloudTrailLogValidationRule,
)
from cloudsentinel.rules.cloudtrail.cloudtrail_cloudwatch import (
    CloudTrailCloudWatchRule,
)
from cloudsentinel.rules.cloudtrail.cloudtrail_kms_encryption import (
    CloudTrailKMSEncryptionRule,
)

__all__ = [
    "CloudTrailMultiRegionRule",
    "TrailQualificationState",
    "CloudTrailLogValidationRule",
    "CloudTrailCloudWatchRule",
    "CloudTrailKMSEncryptionRule",
]
