"""
Safe JSON report storage and retrieval scoped strictly to the backend reports/ directory.

Protects against path traversal and explicitly excludes root-level report files
that may exist outside `settings.reports_dir`.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from backend.schemas import DataSource, ReportDetailResponse, ReportListItem, ReportsListResponse

# Strict allowlist for report IDs (URL-safe alphanumerics, hyphens, underscores)
_REPORT_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$")
_MAX_REPORT_BYTES = 25 * 1024 * 1024  # 25 MiB safety cap


class ReportError(Exception):
    """Base error for report access failures."""


class InvalidReportIdError(ReportError):
    """Raised when a report ID fails strict validation."""


class ReportNotFoundError(ReportError):
    """Raised when a requested report does not exist inside reports/."""


class ReportRepository:
    """Manages safe read/write access to JSON reports inside a single controlled directory."""

    def __init__(self, reports_dir: Path) -> None:
        self.reports_dir = reports_dir.resolve()

    def _validate_report_id(self, report_id: str) -> str:
        if not report_id or not _REPORT_ID_PATTERN.fullmatch(report_id):
            raise InvalidReportIdError("Invalid report identifier.")
        return report_id

    def _resolve_report_path(self, report_id: str) -> Path:
        safe_id = self._validate_report_id(report_id)
        candidate = (self.reports_dir / f"{safe_id}.json").resolve()
        # Enforce strict containment inside reports_dir (blocks traversal & symlink escapes)
        if not candidate.is_relative_to(self.reports_dir) or candidate.parent != self.reports_dir:
            raise InvalidReportIdError("Invalid report identifier.")
        return candidate

    def ensure_directory(self) -> None:
        """Create the dedicated reports directory if it does not yet exist."""
        self.reports_dir.mkdir(parents=True, exist_ok=True)

    def path_for_new_report(self, report_id: str) -> Path:
        """Return a validated destination Path inside reports/ for saving a new JSON report."""
        self.ensure_directory()
        return self._resolve_report_path(report_id)

    def _infer_data_source(self, payload: dict[str, Any]) -> tuple[DataSource, bool]:
        metadata = payload.get("scan_metadata") or {}
        raw_source = str(metadata.get("data_source", "")).strip().lower()
        is_demo = bool(metadata.get("is_demo", False)) or raw_source == DataSource.DEMO.value
        if is_demo:
            return DataSource.DEMO, True
        return DataSource.LIVE, False

    def _load_json_file(self, path: Path) -> dict[str, Any]:
        if not path.is_file():
            raise ReportNotFoundError("Report not found.")
        if path.stat().st_size > _MAX_REPORT_BYTES:
            raise ReportError("Report file exceeds maximum allowed size.")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ReportError("Unable to read report JSON.") from exc
        if not isinstance(data, dict):
            raise ReportError("Report file does not contain a valid JSON object.")
        return data

    def _build_list_item(self, report_id: str, path: Path, payload: dict[str, Any]) -> ReportListItem:
        metadata = payload.get("scan_metadata") or {}
        summary = payload.get("summary") or {}
        execution = summary.get("execution") or {}
        data_source, is_demo = self._infer_data_source(payload)

        severity_counts = summary.get("severity_counts")
        if not isinstance(severity_counts, dict):
            severity_counts = {}
        services_affected = summary.get("services_affected")
        if not isinstance(services_affected, list):
            services_affected = []

        return ReportListItem(
            report_id=report_id,
            filename=path.name,
            data_source=data_source,
            is_demo=is_demo,
            scanner=metadata.get("scanner"),
            version=metadata.get("version"),
            account_id=metadata.get("account_id"),
            region=metadata.get("region"),
            timestamp=metadata.get("timestamp"),
            scan_status=execution.get("status"),
            total_findings=int(summary.get("total_findings", len(payload.get("findings", [])))),
            severity_counts={str(k): int(v) for k, v in severity_counts.items()},
            services_affected=[str(s) for s in services_affected],
            size_bytes=path.stat().st_size,
        )

    def list_reports(self) -> ReportsListResponse:
        """List valid JSON reports residing directly inside reports_dir."""
        if not self.reports_dir.exists() or not self.reports_dir.is_dir():
            return ReportsListResponse(total=0, reports=[])

        items: list[ReportListItem] = []
        for entry in sorted(self.reports_dir.iterdir(), key=lambda p: p.name, reverse=True):
            if not entry.is_file() or entry.suffix.lower() != ".json":
                continue
            resolved = entry.resolve()
            if not resolved.is_relative_to(self.reports_dir) or resolved.parent != self.reports_dir:
                continue
            report_id = entry.stem
            if not _REPORT_ID_PATTERN.fullmatch(report_id):
                continue
            try:
                payload = self._load_json_file(resolved)
                items.append(self._build_list_item(report_id, resolved, payload))
            except ReportError:
                # Skip unreadable/invalid files safely without crashing report listing
                continue

        # Sort newest timestamp first when available, falling back to report_id
        items.sort(key=lambda item: (item.timestamp or "", item.report_id), reverse=True)
        return ReportsListResponse(total=len(items), reports=items)

    def get_report(self, report_id: str) -> ReportDetailResponse:
        """Load a single validated JSON report by report_id."""
        path = self._resolve_report_path(report_id)
        payload = self._load_json_file(path)
        data_source, is_demo = self._infer_data_source(payload)
        return ReportDetailResponse(
            report_id=report_id,
            filename=path.name,
            data_source=data_source,
            is_demo=is_demo,
            report=payload,
        )

    def get_report_download_path(self, report_id: str) -> Path:
        """Return the resolved, validated path for downloading an existing report."""
        path = self._resolve_report_path(report_id)
        if not path.is_file():
            raise ReportNotFoundError("Report not found.")
        return path
