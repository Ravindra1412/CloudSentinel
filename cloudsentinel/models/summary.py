"""
Scan Execution Summary Data Models for CloudSentinel.

Tracks total checks, successes, failures, skips, and scan completeness
to prevent false claims of full account compliance when errors occur.
"""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ScanStatus(str, Enum):
    """Overall execution status of a scan."""
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"


@dataclass
class ExecutionSummary:
    """
    Tracks check execution statistics and status.

    Attributes:
        total_checks: Total number of security checks scheduled or evaluated.
        successful_checks: Number of checks that ran to completion without API/permission error.
        failed_checks: Number of checks that failed due to AccessDenied or API errors.
        skipped_checks: Number of checks skipped due to unsupported configurations or missing prerequisites.
        status: ScanStatus.COMPLETE if all checks ran cleanly, or ScanStatus.PARTIAL if any check failed/skipped.
        errors: List of descriptive error messages encountered during collection or evaluation.
    """
    total_checks: int = 0
    successful_checks: int = 0
    failed_checks: int = 0
    skipped_checks: int = 0
    status: ScanStatus = ScanStatus.COMPLETE
    errors: list[str] = field(default_factory=list)

    def add_success(self) -> None:
        """Record a successfully completed check."""
        self.total_checks += 1
        self.successful_checks += 1

    def add_failure(self, error_message: str) -> None:
        """Record a failed check and switch status to PARTIAL."""
        self.total_checks += 1
        self.failed_checks += 1
        self.status = ScanStatus.PARTIAL
        self.errors.append(error_message)

    def add_skipped(self, reason: str) -> None:
        """Record a skipped check and switch status to PARTIAL."""
        self.total_checks += 1
        self.skipped_checks += 1
        self.status = ScanStatus.PARTIAL
        self.errors.append(f"SKIPPED: {reason}")

    def to_dict(self) -> dict[str, Any]:
        """Convert summary to dictionary."""
        return {
            "status": self.status.value,
            "total_checks": self.total_checks,
            "successful_checks": self.successful_checks,
            "failed_checks": self.failed_checks,
            "skipped_checks": self.skipped_checks,
            "errors": list(self.errors),
        }
