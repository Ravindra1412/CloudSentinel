"""
Base Security Rule Interface for CloudSentinel.

All security checks across all AWS services inherit from BaseRule.
"""

from abc import ABC, abstractmethod
from typing import Any
from cloudsentinel.models.finding import Finding, Severity


class BaseRule(ABC):
    """
    Abstract Base Class for all security posture checks.

    Subclasses define specific rule metadata (rule_id, title, severity, etc.)
    and implement deterministic evaluation logic against collected resource data.
    """

    rule_id: str
    title: str
    service: str
    severity: Severity
    description: str
    remediation: str
    cis_id: str | None = None

    def __init__(self) -> None:
        if not getattr(self, "rule_id", None):
            raise ValueError(f"Rule class {self.__class__.__name__} must define 'rule_id'.")
        if not getattr(self, "title", None):
            raise ValueError(f"Rule class {self.__class__.__name__} must define 'title'.")
        if not getattr(self, "service", None):
            raise ValueError(f"Rule class {self.__class__.__name__} must define 'service'.")
        if not getattr(self, "severity", None) or not isinstance(self.severity, Severity):
            raise ValueError(
                f"Rule class {self.__class__.__name__} must define 'severity' as a Severity enum."
            )
        if not getattr(self, "description", None):
            raise ValueError(f"Rule class {self.__class__.__name__} must define 'description'.")
        if not getattr(self, "remediation", None):
            raise ValueError(f"Rule class {self.__class__.__name__} must define 'remediation'.")

    def build_finding(
        self,
        resource_id: str,
        evidence: dict[str, Any] | str,
        title_override: str | None = None,
        description_override: str | None = None,
        remediation_override: str | None = None,
        severity_override: Severity | None = None,
    ) -> Finding:
        """
        Helper method to construct a standardized Finding object using rule metadata.

        Args:
            resource_id: ARN or unique name of the affected AWS resource.
            evidence: Concrete evidence demonstrating why this rule triggered.
            title_override: Optional title override.
            description_override: Optional description override.
            remediation_override: Optional remediation override.
            severity_override: Optional severity override.

        Returns:
            A populated Finding dataclass instance.
        """
        return Finding(
            rule_id=self.rule_id,
            title=title_override or self.title,
            service=self.service,
            resource_id=resource_id,
            severity=severity_override or self.severity,
            description=description_override or self.description,
            evidence=evidence,
            remediation=remediation_override or self.remediation,
            cis_id=self.cis_id,
        )

    @abstractmethod
    def evaluate(self, collected_data: dict[str, Any]) -> list[Finding]:
        """
        Evaluate security rules against collected resource metadata.

        Args:
            collected_data: Dictionary of resource data collected for this service.

        Returns:
            List of Finding objects for any non-compliant resources (empty list if compliant).
        """
        pass
