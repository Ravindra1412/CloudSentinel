"""
Thread-safe in-memory scan job and results store (no database).

Enforces single active live scan execution at a time and keeps live scan state
explicitly separate from any future demo data namespace.
"""

from __future__ import annotations

import threading
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from backend.schemas import (
    DataSource,
    ExecutionSummaryResponse,
    FindingResponse,
    ScanJobState,
    ScanMetadataResponse,
    ScanResultsResponse,
    ScanStatusResponse,
)


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


class ScanConflictError(Exception):
    """Raised when a live scan is requested while another live scan is active."""


class ScanNotFoundError(Exception):
    """Raised when a scan_id does not exist in the in-memory store."""


@dataclass
class ScanJobRecord:
    """Internal in-memory representation of a single live scan job."""

    scan_id: str
    domains: list[str]
    region: str | None
    profile_used: bool
    created_at: str
    data_source: DataSource = DataSource.LIVE
    is_demo: bool = False
    state: ScanJobState = ScanJobState.WAITING
    started_at: str | None = None
    completed_at: str | None = None
    account_id: str | None = None
    resolved_region: str | None = None
    error_code: str | None = None
    error_message: str | None = None
    report_id: str | None = None
    execution: dict[str, Any] | None = None
    summary: dict[str, Any] = field(default_factory=dict)
    findings: list[FindingResponse] = field(default_factory=list)
    scan_timestamp: str | None = None

    def to_status_response(self) -> ScanStatusResponse:
        exec_model = ExecutionSummaryResponse(**self.execution) if self.execution else None
        return ScanStatusResponse(
            scan_id=self.scan_id,
            state=self.state,
            data_source=self.data_source,
            is_demo=self.is_demo,
            domains=list(self.domains),
            region=self.resolved_region or self.region,
            profile_used=self.profile_used,
            created_at=self.created_at,
            started_at=self.started_at,
            completed_at=self.completed_at,
            total_findings=len(self.findings),
            error_code=self.error_code,
            error_message=self.error_message,
            report_id=self.report_id,
            execution=exec_model,
        )

    def to_results_response(self, scanner_version: str) -> ScanResultsResponse:
        metadata = ScanMetadataResponse(
            scanner="CloudSentinel",
            version=scanner_version,
            account_id=self.account_id,
            region=self.resolved_region or self.region,
            timestamp=self.scan_timestamp or self.completed_at or self.created_at,
            domains=list(self.domains),
        )
        return ScanResultsResponse(
            scan_id=self.scan_id,
            state=self.state,
            data_source=self.data_source,
            is_demo=self.is_demo,
            scan_metadata=metadata,
            summary=dict(self.summary),
            findings=list(self.findings),
            report_id=self.report_id,
            error_code=self.error_code,
            error_message=self.error_message,
        )


class ScanStore:
    """Thread-safe in-memory store managing live scan jobs and latest completed results."""

    def __init__(self, max_history: int = 20) -> None:
        self._lock = threading.Lock()
        self._jobs: OrderedDict[str, ScanJobRecord] = OrderedDict()
        self._active_scan_id: str | None = None
        self._latest_completed_live_id: str | None = None
        self._max_history = max(1, max_history)

    def create_live_job(
        self,
        domains: list[str],
        region: str | None,
        profile_used: bool,
    ) -> ScanJobRecord:
        """
        Atomically register a new WAITING live scan job if no live scan is active.

        Raises:
            ScanConflictError: If another live scan is currently WAITING or RUNNING.
        """
        with self._lock:
            if self._active_scan_id is not None:
                active = self._jobs.get(self._active_scan_id)
                if active and active.state in (ScanJobState.WAITING, ScanJobState.RUNNING):
                    raise ScanConflictError(
                        f"A live scan is already in progress (scan_id: {active.scan_id})."
                    )
                self._active_scan_id = None

            scan_id = f"scan-{uuid.uuid4().hex[:12]}"
            record = ScanJobRecord(
                scan_id=scan_id,
                domains=list(domains),
                region=region,
                profile_used=profile_used,
                created_at=utc_now_iso(),
            )
            self._jobs[scan_id] = record
            self._active_scan_id = scan_id
            self._trim_history_locked()
            return record

    def _trim_history_locked(self) -> None:
        while len(self._jobs) > self._max_history:
            oldest_id, oldest = next(iter(self._jobs.items()))
            if oldest_id == self._active_scan_id:
                break
            self._jobs.pop(oldest_id)
            if self._latest_completed_live_id == oldest_id:
                self._latest_completed_live_id = None

    def mark_running(self, scan_id: str) -> None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return
            job.state = ScanJobState.RUNNING
            job.started_at = utc_now_iso()

    def mark_completed(
        self,
        scan_id: str,
        *,
        state: ScanJobState,
        account_id: str | None,
        resolved_region: str | None,
        scan_timestamp: str,
        execution: dict[str, Any],
        summary: dict[str, Any],
        findings: list[FindingResponse],
        report_id: str | None = None,
    ) -> None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return
            job.state = state
            job.account_id = account_id
            job.resolved_region = resolved_region
            job.scan_timestamp = scan_timestamp
            job.execution = execution
            job.summary = summary
            job.findings = findings
            job.report_id = report_id
            job.completed_at = utc_now_iso()
            if self._active_scan_id == scan_id:
                self._active_scan_id = None
            if state in (ScanJobState.COMPLETE, ScanJobState.PARTIAL):
                self._latest_completed_live_id = scan_id

    def mark_failed(
        self,
        scan_id: str,
        *,
        error_code: str,
        error_message: str,
    ) -> None:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                return
            job.state = ScanJobState.FAILED
            job.error_code = error_code
            job.error_message = error_message
            job.completed_at = utc_now_iso()
            if self._active_scan_id == scan_id:
                self._active_scan_id = None

    def get_job(self, scan_id: str) -> ScanJobRecord:
        with self._lock:
            job = self._jobs.get(scan_id)
            if job is None:
                raise ScanNotFoundError(f"Scan '{scan_id}' was not found.")
            return job

    def get_active_scan(self) -> ScanJobRecord | None:
        with self._lock:
            if not self._active_scan_id:
                return None
            return self._jobs.get(self._active_scan_id)

    def get_latest_completed_live(self) -> ScanJobRecord | None:
        with self._lock:
            if not self._latest_completed_live_id:
                return None
            return self._jobs.get(self._latest_completed_live_id)

    def get_latest_live(self) -> ScanJobRecord | None:
        with self._lock:
            if self._latest_completed_live_id:
                return self._jobs.get(self._latest_completed_live_id)
            if self._jobs:
                return next(reversed(self._jobs.values()))
            return None
