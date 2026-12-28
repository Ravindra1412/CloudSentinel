"""
Pydantic API schemas for the CloudSentinel FastAPI backend.

Field names mirror the existing CloudSentinel models (Finding, ExecutionSummary,
ScanStatus, Severity) and JsonReporter output schema. The only API-layer
additions are deterministic `finding_id` (since Finding has no ID field),
normalized `domain` (mapping service 'ec2' -> domain 'network'), and explicit
`data_source` / `is_demo` provenance markers.
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cloudsentinel.cli import SUPPORTED_DOMAINS


class DataSource(str, Enum):
    """Explicit origin of security posture data."""

    NONE = "none"
    LIVE = "live"
    DEMO = "demo"


class ScanJobState(str, Enum):
    """Truthful lifecycle states for backend scan jobs (no fake percentages)."""

    WAITING = "WAITING"
    RUNNING = "RUNNING"
    COMPLETE = "COMPLETE"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"


class HealthResponse(BaseModel):
    """Response payload for GET /api/health."""

    status: Literal["ok"] = "ok"
    service: str = "CloudSentinel API"
    scanner_version: str
    supported_domains: list[str]
    total_security_checks: int
    active_scan_id: str | None = None
    active_scan_running: bool = False
    demo_mode_available: bool = False


class ExecutionSummaryResponse(BaseModel):
    """Mirrors cloudsentinel.models.summary.ExecutionSummary.to_dict()."""

    status: str
    total_checks: int
    successful_checks: int
    failed_checks: int
    skipped_checks: int
    errors: list[str] = Field(default_factory=list)


class FindingResponse(BaseModel):
    """
    Mirrors cloudsentinel.models.finding.Finding.to_dict() plus API metadata.

    `finding_id` is deterministically computed in the API layer from
    (rule_id, resource_id). `domain` maps AWS service names (e.g. 'ec2')
    to CloudSentinel assessment domains (e.g. 'network').
    """

    finding_id: str
    rule_id: str
    title: str
    service: str
    domain: str
    resource_id: str
    severity: str
    description: str
    evidence: dict[str, Any] | str
    remediation: str
    cis_id: str | None = None
    timestamp: str
    data_source: DataSource = DataSource.LIVE
    is_demo: bool = False


class FindingsListResponse(BaseModel):
    """Filtered findings collection response."""

    data_source: DataSource
    is_demo: bool
    scan_id: str | None = None
    total: int
    findings: list[FindingResponse] = Field(default_factory=list)


class RuleCatalogItem(BaseModel):
    """Metadata for a single CloudSentinel security rule loaded from DOMAIN_REGISTRY."""

    rule_id: str
    title: str
    service: str
    domain: str
    default_severity: str
    cis_id: str | None = None
    description: str
    remediation: str
    caveat: str | None = None


class DomainCatalogItem(BaseModel):
    """Metadata for one of the four CloudSentinel assessment domains."""

    domain: str
    display_name: str
    description: str
    service_names: list[str]
    collector_name: str
    check_count: int
    rules: list[RuleCatalogItem] = Field(default_factory=list)


class DomainsCatalogResponse(BaseModel):
    """Response payload for GET /api/domains."""

    total_domains: int
    total_checks: int
    domains: list[DomainCatalogItem]


class DomainFindingsBreakdown(BaseModel):
    """Per-domain summary counts for overview charts."""

    domain: str
    display_name: str
    total_checks: int
    findings_count: int
    severity_counts: dict[str, int]


class ScanMetadataResponse(BaseModel):
    """Mirrors JsonReporter scan_metadata section."""

    scanner: str
    version: str
    account_id: str | None = None
    region: str | None = None
    timestamp: str | None = None
    domains: list[str] = Field(default_factory=list)


class DashboardOverviewResponse(BaseModel):
    """Response payload for GET /api/dashboard/overview."""

    has_scan_data: bool
    data_source: DataSource
    is_demo: bool
    scan_id: str | None = None
    scan_status: str
    last_scan_timestamp: str | None = None
    account_id: str | None = None
    region: str | None = None
    total_catalog_checks: int
    completed_checks: int
    failed_checks: int
    skipped_checks: int
    total_findings: int
    severity_counts: dict[str, int]
    domain_breakdown: list[DomainFindingsBreakdown]
    execution: ExecutionSummaryResponse | None = None
    recent_findings: list[FindingResponse] = Field(default_factory=list)
    rule_finding_counts: dict[str, int] = Field(default_factory=dict)
    evaluated_rules: list[str] = Field(default_factory=list)
    message: str | None = None


class CreateScanRequest(BaseModel):
    """
    Request payload for POST /api/scans.

    Only non-secret selection options are accepted. Credentials must come from
    the server's standard AWS credential provider chain via SessionManager.
    """

    model_config = ConfigDict(extra="forbid")

    domains: list[str] = Field(
        default_factory=lambda: list(SUPPORTED_DOMAINS),
        description="Assessment domains to scan: s3, iam, cloudtrail, network, or ['all'].",
    )
    region: str | None = Field(
        default=None,
        max_length=64,
        description="Optional AWS region (e.g. us-east-1).",
    )
    profile: str | None = Field(
        default=None,
        max_length=64,
        description="Optional AWS CLI named profile from the host environment.",
    )
    save_report: bool = Field(
        default=False,
        description="Save a structured JSON report into the server reports/ directory.",
    )

    @field_validator("domains")
    @classmethod
    def validate_domains(cls, value: list[str]) -> list[str]:
        if not value:
            raise ValueError("At least one domain must be specified.")
        normalized = [item.strip().lower() for item in value if isinstance(item, str) and item.strip()]
        if not normalized:
            raise ValueError("Domain list cannot contain only empty values.")
        if "all" in normalized:
            if len(set(normalized)) > 1:
                raise ValueError("Cannot combine 'all' with specific domains.")
            return list(SUPPORTED_DOMAINS)
        invalid = [d for d in normalized if d not in SUPPORTED_DOMAINS]
        if invalid:
            raise ValueError(
                f"Unsupported domain(s): {', '.join(invalid)}. "
                f"Supported domains: {', '.join(SUPPORTED_DOMAINS)}, all."
            )
        return list(dict.fromkeys(normalized))

    @field_validator("region")
    @classmethod
    def validate_region(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not all(ch.isalnum() or ch == "-" for ch in cleaned):
            raise ValueError("Region must contain only alphanumeric characters and hyphens.")
        return cleaned

    @field_validator("profile")
    @classmethod
    def validate_profile(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            return None
        if not all(ch.isalnum() or ch in ("-", "_", ".", "@") for ch in cleaned):
            raise ValueError("Profile name contains unsupported characters.")
        return cleaned


class ScanStatusResponse(BaseModel):
    """Response payload for POST /api/scans and GET /api/scans/{scan_id}."""

    scan_id: str
    state: ScanJobState
    data_source: DataSource = DataSource.LIVE
    is_demo: bool = False
    domains: list[str]
    region: str | None = None
    profile_used: bool = False
    created_at: str
    started_at: str | None = None
    completed_at: str | None = None
    total_findings: int = 0
    error_code: str | None = None
    error_message: str | None = None
    report_id: str | None = None
    execution: ExecutionSummaryResponse | None = None


class ScanResultsResponse(BaseModel):
    """Response payload for GET /api/scans/{scan_id}/results."""

    scan_id: str
    state: ScanJobState
    data_source: DataSource = DataSource.LIVE
    is_demo: bool = False
    scan_metadata: ScanMetadataResponse
    summary: dict[str, Any]
    findings: list[FindingResponse] = Field(default_factory=list)
    report_id: str | None = None
    error_code: str | None = None
    error_message: str | None = None


class ReportListItem(BaseModel):
    """Summary metadata for a single JSON report in the controlled reports/ directory."""

    report_id: str
    filename: str
    data_source: DataSource
    is_demo: bool
    scanner: str | None = None
    version: str | None = None
    account_id: str | None = None
    region: str | None = None
    timestamp: str | None = None
    scan_status: str | None = None
    total_findings: int = 0
    severity_counts: dict[str, int] = Field(default_factory=dict)
    services_affected: list[str] = Field(default_factory=list)
    size_bytes: int = 0


class ReportsListResponse(BaseModel):
    """Response payload for GET /api/reports."""

    total: int
    reports: list[ReportListItem] = Field(default_factory=list)


class ReportDetailResponse(BaseModel):
    """Response payload for GET /api/reports/{report_id}."""

    report_id: str
    filename: str
    data_source: DataSource
    is_demo: bool
    report: dict[str, Any]
