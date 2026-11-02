"""
Finding Model and Severity Enumeration for CloudSentinel.

Represents a standardized, evidence-based security finding generated
by scanning AWS configurations against security rules.
"""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import json
from typing import Any


class Severity(str, Enum):
    """Normalized security severity levels."""
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


def _get_utc_timestamp() -> str:
    """Return the current UTC timestamp formatted as ISO 8601 string."""
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Finding:
    """
    Standardized CloudSentinel Security Finding.

    Attributes:
        rule_id: Unique identifier of the security check (e.g., 'S3-001').
        title: Short human-readable title of the check.
        service: AWS service name in lowercase (e.g., 's3', 'iam', 'cloudtrail').
        resource_id: ARN or unique name of the evaluated AWS resource.
        severity: Severity level (Severity enum or valid string).
        description: Explanation of what this check tests and why it matters.
        evidence: Concrete proof/data discovered during the scan (dict or str).
        remediation: Actionable guidance or command to resolve the risk.
        cis_id: Associated CIS AWS Foundations Benchmark ID, if applicable.
        timestamp: ISO 8601 UTC timestamp of when the finding was detected.
    """
    rule_id: str
    title: str
    service: str
    resource_id: str
    severity: Severity
    description: str
    evidence: dict[str, Any] | str
    remediation: str
    cis_id: str | None = None
    timestamp: str = field(default_factory=_get_utc_timestamp)

    def __post_init__(self) -> None:
        """Validate fields and coerce severity to Severity enum if passed as string."""
        if not self.rule_id or not isinstance(self.rule_id, str):
            raise ValueError("rule_id must be a non-empty string.")
        if not self.title or not isinstance(self.title, str):
            raise ValueError("title must be a non-empty string.")
        if not self.service or not isinstance(self.service, str):
            raise ValueError("service must be a non-empty string.")
        if not self.resource_id or not isinstance(self.resource_id, str):
            raise ValueError("resource_id must be a non-empty string.")

        # Normalize severity string if provided as string
        if isinstance(self.severity, str):
            try:
                self.severity = Severity(self.severity.upper())
            except ValueError:
                valid_severities = [s.value for s in Severity]
                raise ValueError(
                    f"Invalid severity '{self.severity}'. Must be one of: {valid_severities}"
                )
        elif not isinstance(self.severity, Severity):
            raise TypeError(
                f"severity must be an instance of Severity enum, got {type(self.severity).__name__}"
            )

    def to_dict(self) -> dict[str, Any]:
        """Convert finding into a JSON-serializable dictionary."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "service": self.service.lower(),
            "resource_id": self.resource_id,
            "severity": self.severity.value,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
            "cis_id": self.cis_id,
            "timestamp": self.timestamp,
        }

    def to_json(self, indent: int = 2) -> str:
        """Serialize finding directly to a formatted JSON string."""
        return json.dumps(self.to_dict(), indent=indent)
