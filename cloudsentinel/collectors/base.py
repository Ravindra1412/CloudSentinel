"""
Base Collector Interface for CloudSentinel.

All service-specific collectors (S3, IAM, CloudTrail, VPC, EC2, KMS, RDS)
inherit from BaseCollector.

READ-ONLY GUARANTEE:
    Collectors are strictly restricted to read-only API calls (Get*, List*, Describe*).
    No resource mutation, creation, or deletion operations are permitted.
"""

from abc import ABC, abstractmethod
from typing import Any
from cloudsentinel.session import SessionManager


class CollectorError(Exception):
    """Base exception for resource collection failures."""
    pass


class CollectorPermissionError(CollectorError):
    """Raised when collector encounters AccessDenied or InsufficientPermissions."""
    pass


class BaseCollector(ABC):
    """
    Abstract Base Class for all AWS resource collectors.

    Attributes:
        session_manager: Active SessionManager providing read-only boto3 clients.
    """

    def __init__(self, session_manager: SessionManager) -> None:
        if not isinstance(session_manager, SessionManager):
            raise TypeError(
                f"session_manager must be an instance of SessionManager, got {type(session_manager).__name__}"
            )
        self.session_manager = session_manager

    @property
    @abstractmethod
    def service_name(self) -> str:
        """Name of the AWS service handled by this collector (e.g. 's3', 'iam')."""
        pass

    def get_client(self) -> Any:
        """Obtain a boto3 client for this collector's target service."""
        return self.session_manager.get_client(self.service_name)

    @abstractmethod
    def collect(self) -> dict[str, Any]:
        """
        Collect resource configurations from AWS.

        Must be implemented by each service-specific collector using only
        read-only operations.

        Returns:
            Dictionary containing collected resource configurations.

        Raises:
            CollectorPermissionError: If required read permissions are missing.
            CollectorError: If API communication or discovery fails.
        """
        pass
