"""
FastAPI integration layer for CloudSentinel — AWS Cloud Security Posture Analyzer.

Provides REST endpoints that wrap the existing read-only CloudSentinel Python
engine without duplicating collectors, security rules, or reporting logic.
No database is used; scan state is stored safely in memory and JSON reports are
scoped strictly to the configured `reports/` directory.
"""

from __future__ import annotations

import json
from typing import Literal

from fastapi import BackgroundTasks, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response

from cloudsentinel import __version__
from cloudsentinel.cli import SUPPORTED_DOMAINS
from cloudsentinel.models.finding import Severity

from backend.config import BackendSettings, get_settings
from backend.schemas import (
    CreateScanRequest,
    DashboardOverviewResponse,
    DataSource,
    DomainFindingsBreakdown,
    DomainsCatalogResponse,
    ExecutionSummaryResponse,
    FindingResponse,
    FindingsListResponse,
    HealthResponse,
    ReportDetailResponse,
    ReportsListResponse,
    ScanJobState,
    ScanResultsResponse,
    ScanStatusResponse,
)
from backend.services.catalog import build_domains_catalog, get_total_check_count
from backend.services.demo_fixtures import DEMO_REPORT_ID
from backend.services.demo_runner import DemoService
from backend.services.reports import (
    InvalidReportIdError,
    ReportError,
    ReportNotFoundError,
    ReportRepository,
)
from backend.services.scan_store import ScanConflictError, ScanNotFoundError, ScanStore
from backend.services.scanner import ScanOrchestrator, SessionManagerFactory

SEVERITY_SORT_RANK: dict[str, int] = {
    Severity.CRITICAL.value: 1,
    Severity.HIGH.value: 2,
    Severity.MEDIUM.value: 3,
    Severity.LOW.value: 4,
    Severity.INFO.value: 5,
}

_VALID_SEVERITIES: set[str] = set(SEVERITY_SORT_RANK.keys())


def _empty_severity_counts() -> dict[str, int]:
    return {
        Severity.CRITICAL.value: 0,
        Severity.HIGH.value: 0,
        Severity.MEDIUM.value: 0,
        Severity.LOW.value: 0,
        Severity.INFO.value: 0,
    }


def _filter_and_sort_findings(
    findings: list[FindingResponse],
    *,
    severity: str | None = None,
    domain: str | None = None,
    resource_id: str | None = None,
    search: str | None = None,
    sort_by: Literal["severity", "title"] = "severity",
    sort_order: Literal["asc", "desc"] = "asc",
) -> list[FindingResponse]:
    result = list(findings)

    if severity:
        sev_upper = severity.strip().upper()
        if sev_upper not in _VALID_SEVERITIES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid severity '{severity}'. Allowed values: {', '.join(SEVERITY_SORT_RANK.keys())}.",
            )
        result = [f for f in result if f.severity == sev_upper]

    if domain:
        dom_lower = domain.strip().lower()
        if dom_lower not in SUPPORTED_DOMAINS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid domain '{domain}'. Allowed values: {', '.join(SUPPORTED_DOMAINS)}.",
            )
        result = [f for f in result if f.domain == dom_lower]

    if resource_id:
        res_query = resource_id.strip().lower()
        result = [f for f in result if res_query in f.resource_id.lower()]

    if search:
        search_query = search.strip().lower()
        result = [
            f for f in result
            if search_query in f.title.lower()
            or search_query in f.rule_id.lower()
            or search_query in f.resource_id.lower()
        ]

    reverse = sort_order == "desc"
    if sort_by == "title":
        result.sort(key=lambda f: (f.title.lower(), f.rule_id, f.resource_id), reverse=reverse)
    else:
        result.sort(
            key=lambda f: (
                SEVERITY_SORT_RANK.get(f.severity, 99),
                f.domain,
                f.rule_id,
                f.resource_id,
            ),
            reverse=reverse,
        )
    return result


def create_app(
    settings: BackendSettings | None = None,
    session_manager_factory: SessionManagerFactory | None = None,
) -> FastAPI:
    """Create and configure a CloudSentinel FastAPI application instance."""
    resolved_settings = settings or get_settings()
    scan_store = ScanStore(max_history=resolved_settings.max_scan_history)
    report_repo = ReportRepository(reports_dir=resolved_settings.reports_dir)
    orchestrator = ScanOrchestrator(
        scan_store=scan_store,
        report_repo=report_repo,
        session_manager_factory=session_manager_factory,
    )
    catalog = build_domains_catalog()
    total_checks = get_total_check_count()
    demo_service = DemoService()

    app = FastAPI(
        title=resolved_settings.app_name,
        version=resolved_settings.api_version,
        description=(
            "Read-only REST integration layer wrapping the CloudSentinel AWS Cloud Security "
            "Posture Analyzer engine."
        ),
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
    )

    # Restrict CORS explicitly to configured frontend dev origins.
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(resolved_settings.cors_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type", "Accept"],
    )

    # Expose components on app.state for inspection in tests if needed.
    app.state.settings = resolved_settings
    app.state.scan_store = scan_store
    app.state.report_repo = report_repo
    app.state.orchestrator = orchestrator
    app.state.demo_service = demo_service

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        # Never expose raw tracebacks, internal paths, or sensitive env details.
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected server error occurred."},
        )

    def _resolve_mode(mode: str) -> Literal["live", "demo"]:
        normalized = mode.strip().lower()
        if normalized == "demo":
            return "demo"
        if normalized == "live":
            return "live"
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid mode. Supported values: live, demo.",
        )

    @app.get("/api/health", response_model=HealthResponse, tags=["System"])
    def health_check() -> HealthResponse:
        active = scan_store.get_active_scan()
        return HealthResponse(
            status="ok",
            service=resolved_settings.app_name,
            scanner_version=__version__,
            supported_domains=list(SUPPORTED_DOMAINS),
            total_security_checks=total_checks,
            active_scan_id=active.scan_id if active else None,
            active_scan_running=active is not None,
            demo_mode_available=True,
        )

    @app.get("/api/domains", response_model=DomainsCatalogResponse, tags=["Catalog"])
    def get_domains() -> DomainsCatalogResponse:
        return catalog

    @app.get("/api/dashboard/overview", response_model=DashboardOverviewResponse, tags=["Dashboard"])
    def get_dashboard_overview(
        mode: str = Query(default="live", description="Data mode: live or demo."),
    ) -> DashboardOverviewResponse:
        resolved_mode = _resolve_mode(mode)
        if resolved_mode == "demo":
            return demo_service.get_result().to_overview()

        latest = scan_store.get_latest_completed_live()

        if latest is None:
            latest_any = scan_store.get_latest_live()
            current_status = latest_any.state.value if latest_any else "NO_SCAN"
            message = (
                latest_any.error_message
                if latest_any and latest_any.state == ScanJobState.FAILED
                else "No completed live scan results are available yet."
            )
            breakdown = [
                DomainFindingsBreakdown(
                    domain=dom.domain,
                    display_name=dom.display_name,
                    total_checks=dom.check_count,
                    findings_count=0,
                    severity_counts=_empty_severity_counts(),
                )
                for dom in catalog.domains
            ]
            return DashboardOverviewResponse(
                has_scan_data=False,
                data_source=DataSource.NONE,
                is_demo=False,
                scan_id=latest_any.scan_id if latest_any else None,
                scan_status=current_status,
                last_scan_timestamp=None,
                account_id=None,
                region=latest_any.region if latest_any else None,
                total_catalog_checks=total_checks,
                completed_checks=0,
                failed_checks=0,
                skipped_checks=0,
                total_findings=0,
                severity_counts=_empty_severity_counts(),
                domain_breakdown=breakdown,
                execution=None,
                recent_findings=[],
                message=message,
            )

        severity_counts = _empty_severity_counts()
        per_domain_counts: dict[str, dict[str, int]] = {
            dom.domain: _empty_severity_counts() for dom in catalog.domains
        }
        per_domain_totals: dict[str, int] = {dom.domain: 0 for dom in catalog.domains}

        for finding in latest.findings:
            if finding.severity in severity_counts:
                severity_counts[finding.severity] += 1
            if finding.domain in per_domain_counts:
                per_domain_totals[finding.domain] += 1
                if finding.severity in per_domain_counts[finding.domain]:
                    per_domain_counts[finding.domain][finding.severity] += 1

        breakdown = [
            DomainFindingsBreakdown(
                domain=dom.domain,
                display_name=dom.display_name,
                total_checks=dom.check_count,
                findings_count=per_domain_totals[dom.domain],
                severity_counts=per_domain_counts[dom.domain],
            )
            for dom in catalog.domains
        ]

        exec_model = ExecutionSummaryResponse(**latest.execution) if latest.execution else None
        live_rule_counts: dict[str, int] = {}
        for finding in latest.findings:
            live_rule_counts[finding.rule_id] = live_rule_counts.get(finding.rule_id, 0) + 1

        return DashboardOverviewResponse(
            has_scan_data=True,
            data_source=DataSource.LIVE,
            is_demo=False,
            scan_id=latest.scan_id,
            scan_status=latest.state.value,
            last_scan_timestamp=latest.scan_timestamp or latest.completed_at,
            account_id=latest.account_id,
            region=latest.resolved_region or latest.region,
            total_catalog_checks=total_checks,
            completed_checks=exec_model.successful_checks if exec_model else 0,
            failed_checks=exec_model.failed_checks if exec_model else 0,
            skipped_checks=exec_model.skipped_checks if exec_model else 0,
            total_findings=len(latest.findings),
            severity_counts=severity_counts,
            domain_breakdown=breakdown,
            execution=exec_model,
            recent_findings=latest.findings[:10],
            rule_finding_counts=live_rule_counts,
            evaluated_rules=[],
            message=None,
        )

    @app.get("/api/findings", response_model=FindingsListResponse, tags=["Findings"])
    def list_findings(
        mode: str = Query(default="live", description="Data mode: live or demo."),
        severity: str | None = Query(default=None),
        domain: str | None = Query(default=None),
        resource_id: str | None = Query(default=None),
        search: str | None = Query(default=None),
        sort_by: Literal["severity", "title"] = Query(default="severity"),
        sort_order: Literal["asc", "desc"] = Query(default="asc"),
    ) -> FindingsListResponse:
        resolved_mode = _resolve_mode(mode)
        if resolved_mode == "demo":
            demo_run = demo_service.get_result()
            filtered_demo = _filter_and_sort_findings(
                demo_run.findings,
                severity=severity,
                domain=domain,
                resource_id=resource_id,
                search=search,
                sort_by=sort_by,
                sort_order=sort_order,
            )
            return FindingsListResponse(
                data_source=DataSource.DEMO,
                is_demo=True,
                scan_id="demo-session",
                total=len(filtered_demo),
                findings=filtered_demo,
            )

        latest = scan_store.get_latest_completed_live()
        if latest is None:
            # Validate filter inputs even when no findings exist yet
            _filter_and_sort_findings(
                [],
                severity=severity,
                domain=domain,
                resource_id=resource_id,
                search=search,
                sort_by=sort_by,
                sort_order=sort_order,
            )
            return FindingsListResponse(
                data_source=DataSource.NONE,
                is_demo=False,
                scan_id=None,
                total=0,
                findings=[],
            )

        filtered = _filter_and_sort_findings(
            latest.findings,
            severity=severity,
            domain=domain,
            resource_id=resource_id,
            search=search,
            sort_by=sort_by,
            sort_order=sort_order,
        )
        return FindingsListResponse(
            data_source=DataSource.LIVE,
            is_demo=False,
            scan_id=latest.scan_id,
            total=len(filtered),
            findings=filtered,
        )

    @app.get("/api/findings/{finding_id}", response_model=FindingResponse, tags=["Findings"])
    def get_finding(
        finding_id: str,
        mode: str = Query(default="live", description="Data mode: live or demo."),
    ) -> FindingResponse:
        resolved_mode = _resolve_mode(mode)
        if resolved_mode == "demo":
            for finding in demo_service.get_result().findings:
                if finding.finding_id == finding_id:
                    return finding
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Demo finding not found.",
            )

        latest = scan_store.get_latest_completed_live()
        if latest is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Finding not found.",
            )
        for finding in latest.findings:
            if finding.finding_id == finding_id:
                return finding
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Finding not found.",
        )

    @app.get("/api/reports", response_model=ReportsListResponse, tags=["Reports"])
    def list_reports(
        mode: str = Query(default="live", description="Data mode: live or demo."),
    ) -> ReportsListResponse:
        resolved_mode = _resolve_mode(mode)
        if resolved_mode == "demo":
            demo_item = demo_service.get_result().to_report_list_item()
            return ReportsListResponse(total=1, reports=[demo_item])
        live_reports = report_repo.list_reports()
        # Extra defense-in-depth: never return demo-flagged reports inside live mode.
        non_demo = [r for r in live_reports.reports if not r.is_demo and r.data_source == DataSource.LIVE]
        return ReportsListResponse(total=len(non_demo), reports=non_demo)

    @app.get("/api/reports/{report_id}", response_model=ReportDetailResponse, tags=["Reports"])
    def get_report(
        report_id: str,
        mode: str = Query(default="live", description="Data mode: live or demo."),
    ) -> ReportDetailResponse:
        resolved_mode = _resolve_mode(mode)
        if resolved_mode == "demo":
            if report_id != DEMO_REPORT_ID:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demo report not found.")
            return demo_service.get_result().to_report_detail()

        if report_id == DEMO_REPORT_ID:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
        try:
            detail = report_repo.get_report(report_id)
        except InvalidReportIdError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except ReportNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ReportError as exc:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
        if detail.is_demo or detail.data_source == DataSource.DEMO:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
        return detail

    @app.get("/api/reports/{report_id}/download", tags=["Reports"])
    def download_report(
        report_id: str,
        mode: str = Query(default="live", description="Data mode: live or demo."),
    ) -> Response:
        resolved_mode = _resolve_mode(mode)
        if resolved_mode == "demo":
            if report_id != DEMO_REPORT_ID:
                raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Demo report not found.")
            demo_report = demo_service.get_result().report
            payload = json.dumps(demo_report, indent=2)
            return Response(
                content=payload,
                media_type="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="{DEMO_REPORT_ID}.json"',
                    "X-CloudSentinel-Data-Source": "demo",
                },
            )

        if report_id == DEMO_REPORT_ID:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
        try:
            detail = report_repo.get_report(report_id)
            path = report_repo.get_report_download_path(report_id)
        except InvalidReportIdError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except ReportNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ReportError as exc:
            raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc)) from exc
        if detail.is_demo or detail.data_source == DataSource.DEMO:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
        return FileResponse(
            path=path,
            media_type="application/json",
            filename=path.name,
            headers={"X-CloudSentinel-Data-Source": "live"},
        )

    @app.post(
        "/api/scans",
        response_model=ScanStatusResponse,
        status_code=status.HTTP_202_ACCEPTED,
        tags=["Scans"],
    )
    def create_scan(
        payload: CreateScanRequest,
        background_tasks: BackgroundTasks,
    ) -> ScanStatusResponse:
        try:
            job = scan_store.create_live_job(
                domains=payload.domains,
                region=payload.region,
                profile_used=bool(payload.profile),
            )
        except ScanConflictError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc

        # FastAPI executes synchronous background tasks in Starlette's threadpool,
        # keeping the async event loop unblocked.
        background_tasks.add_task(
            orchestrator.execute_live_scan,
            scan_id=job.scan_id,
            domains=payload.domains,
            region=payload.region,
            profile=payload.profile,
            save_report=payload.save_report,
        )
        return job.to_status_response()

    @app.get("/api/scans/{scan_id}", response_model=ScanStatusResponse, tags=["Scans"])
    def get_scan_status(scan_id: str) -> ScanStatusResponse:
        try:
            job = scan_store.get_job(scan_id)
        except ScanNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        return job.to_status_response()

    @app.get("/api/scans/{scan_id}/results", response_model=ScanResultsResponse, tags=["Scans"])
    def get_scan_results(scan_id: str) -> ScanResultsResponse:
        try:
            job = scan_store.get_job(scan_id)
        except ScanNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        if job.state in (ScanJobState.WAITING, ScanJobState.RUNNING):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Scan '{scan_id}' is still {job.state.value}. Results are not ready yet.",
            )
        return job.to_results_response(scanner_version=__version__)

    return app


app = create_app()
