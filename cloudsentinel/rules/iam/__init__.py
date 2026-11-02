"""AWS IAM security rules for CloudSentinel."""

from cloudsentinel.rules.iam.iam_root_mfa import IAMRootMFARule
from cloudsentinel.rules.iam.iam_root_access_key import IAMRootAccessKeyRule
from cloudsentinel.rules.iam.iam_user_group_permissions import IAMUserGroupPermissionsRule
from cloudsentinel.rules.iam.iam_admin_access import IAMAdminAccessRule

__all__ = [
    "IAMRootMFARule",
    "IAMRootAccessKeyRule",
    "IAMUserGroupPermissionsRule",
    "IAMAdminAccessRule",
]
