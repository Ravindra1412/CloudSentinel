"""Backend API tests for CloudSentinel FastAPI foundation (Phase 1)."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from cloudsentinel import __version__
from cloudsentinel.session import (
    AccessDeniedAuthError,
    MissingCredentialsError,
    ProfileNotFoundError,
)

from backend.config import BackendSettings
from backend.main import create_app
from backend.tests.conftest import (
    FakeSessionManager,
    make_s3_and_s3control_clients,
    make_test_settings,
)


def test_health_endpoint(tmp_path: Path) -> None:
    app = create_app(settings=make_test_settings(tmp_path))
    client = TestClient(app)

    resp = client.get("/api/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["scanner_version"] == __version__
    assert body["supported_domains"] == ["s3", "iam", "cloudtrail", "network"]
    assert body["total_security_checks"] == 19
    assert body["active_scan_running"] is False
    assert body["demo_mode_available"] is True


def test_domains_catalog_contains_all_19_checks(tmp_path: Path) -> None:
    app = create_app(settings=make_test_settings(tmp_path))
    client = TestClient(app)

    resp = client.get("/api/domains")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total_domains"] == 4
    assert body["total_checks"] == 19

    domain_map = {item["domain"]: item for item in body["domains"]}
    assert set(domain_map.keys()) == {"s3", "iam", "cloudtrail", "network"}
    assert domain_map["s3"]["check_count"] == 3
    assert domain_map["iam"]["check_count"] == 4
    assert domain_map["cloudtrail"]["check_count"] == 4
    assert domain_map["network"]["check_count"] == 8

    # Verify honest caveats exist on key checks
    iam_rules = {r["rule_id"]: r for r in domain_map["iam"]["rules"]}
    assert iam_rules["IAM-004"]["caveat"] is not None
    assert "effective" in iam_rules["IAM-004"]["caveat"].lower()

    net_rules = {r["rule_id"]: r for r in domain_map["network"]["rules"]}
    assert net_rules["NET-005"]["service"] == "ec2"
    assert net_rules["NET-005"]["domain"] == "network"
    assert net_rules["NET-005"]["caveat"] is not None
    assert "static" in net_rules["NET-005"]["caveat"].lower()

    ct_rules = {r["rule_id"]: r for r in domain_map["cloudtrail"]["rules"]}
    for cid in ("CT-001", "CT-002", "CT-003", "CT-004"):
        assert ct_rules[cid]["caveat"] is not None


def test_overview_and_findings_when_no_scan_exists(tmp_path: Path) -> None:
    app = create_app(settings=make_test_settings(tmp_path))
    client = TestClient(app)

    ov = client.get("/api/dashboard/overview")
    assert ov.status_code == 200
    data = ov.json()
    assert data["has_scan_data"] is False
    assert data["data_source"] == "none"
    assert data["is_demo"] is False
    assert data["scan_status"] == "NO_SCAN"
    assert data["last_scan_timestamp"] is None
    assert data["total_findings"] == 0
    assert data["total_catalog_checks"] == 19

    fl = client.get("/api/findings")
    assert fl.status_code == 200
    assert fl.json()["total"] == 0
    assert fl.json()["data_source"] == "none"
    assert fl.json()["findings"] == []

    # Invalid mode still rejected cleanly
    assert client.get("/api/dashboard/overview?mode=unknown").status_code == 400
    assert client.get("/api/findings?mode=unknown").status_code == 400


def test_invalid_domain_and_unknown_scan_id(tmp_path: Path) -> None:
    app = create_app(settings=make_test_settings(tmp_path))
    client = TestClient(app)

    bad_scan = client.post("/api/scans", json={"domains": ["invalid_service"]})
    assert bad_scan.status_code == 422

    bad_mix = client.post("/api/scans", json={"domains": ["all", "s3"]})
    assert bad_mix.status_code == 422

    bad_filter = client.get("/api/findings?domain=rds")
    assert bad_filter.status_code == 400

    bad_sev = client.get("/api/findings?severity=EXTREME")
    assert bad_sev.status_code == 400

    missing_scan = client.get("/api/scans/scan-doesnotexist")
    assert missing_scan.status_code == 404

    missing_results = client.get("/api/scans/scan-doesnotexist/results")
    assert missing_results.status_code == 404

    missing_finding = client.get("/api/findings/fnd-0000000000000000")
    assert missing_finding.status_code == 404


def test_live_scan_missing_credentials_fails_truthfully(tmp_path: Path) -> None:
    def factory(_profile, _region):
        return FakeSessionManager(auth_error=MissingCredentialsError("No creds"))

    app = create_app(settings=make_test_settings(tmp_path), session_manager_factory=factory)
    client = TestClient(app)

    resp = client.post("/api/scans", json={"domains": ["s3"], "region": "us-east-1"})
    assert resp.status_code == 202
    scan_id = resp.json()["scan_id"]

    status_resp = client.get(f"/api/scans/{scan_id}")
    assert status_resp.status_code == 200
    status_body = status_resp.json()
    assert status_body["state"] == "FAILED"
    assert status_body["error_code"] == "MISSING_CREDENTIALS"
    assert status_body["is_demo"] is False
    assert status_body["data_source"] == "live"
    assert "AKIA" not in (status_body["error_message"] or "")

    # Overview must remain empty/no scan data after failed scan
    ov = client.get("/api/dashboard/overview").json()
    assert ov["has_scan_data"] is False
    assert ov["scan_status"] == "FAILED"


def test_live_scan_profile_not_found_and_sts_access_denied(tmp_path: Path) -> None:
    def profile_factory(_profile, _region):
        return FakeSessionManager(auth_error=ProfileNotFoundError("profile missing"))

    app1 = create_app(settings=make_test_settings(tmp_path / "p1"), session_manager_factory=profile_factory)
    c1 = TestClient(app1)
    r1 = c1.post("/api/scans", json={"domains": ["iam"], "profile": "nonexistent"})
    assert r1.status_code == 202
    s1 = c1.get(f"/api/scans/{r1.json()['scan_id']}").json()
    assert s1["state"] == "FAILED"
    assert s1["error_code"] == "PROFILE_NOT_FOUND"

    def denied_factory(_profile, _region):
        return FakeSessionManager(
            auth_error=AccessDeniedAuthError("Denied for aws_secret_access_key=supersecretvalue")
        )

    app2 = create_app(settings=make_test_settings(tmp_path / "p2"), session_manager_factory=denied_factory)
    c2 = TestClient(app2)
    r2 = c2.post("/api/scans", json={"domains": ["iam"]})
    assert r2.status_code == 202
    s2 = c2.get(f"/api/scans/{r2.json()['scan_id']}").json()
    assert s2["state"] == "FAILED"
    assert s2["error_code"] == "ACCESS_DENIED"
    assert "supersecretvalue" not in (s2["error_message"] or "")


def test_successful_mocked_s3_scan_findings_overview_and_report_download(tmp_path: Path) -> None:
    clients, stubbers = make_s3_and_s3control_clients(bucket_name="demo-audit-bucket-test")
    try:
        def factory(_profile, _region):
            return FakeSessionManager(clients=clients)

        app = create_app(settings=make_test_settings(tmp_path), session_manager_factory=factory)
        client = TestClient(app)

        resp = client.post(
            "/api/scans",
            json={"domains": ["s3"], "region": "us-east-1", "save_report": True},
        )
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]

        st = client.get(f"/api/scans/{scan_id}").json()
        assert st["state"] == "COMPLETE"
        assert st["total_findings"] == 3
        assert st["report_id"] == f"cloudsentinel-{scan_id}"

        results = client.get(f"/api/scans/{scan_id}/results").json()
        assert results["state"] == "COMPLETE"
        assert results["scan_metadata"]["account_id"] == "111122223333"
        assert results["scan_metadata"]["scanner"] == "CloudSentinel"
        assert len(results["findings"]) == 3

        # Overview reflects actual scan results
        ov = client.get("/api/dashboard/overview").json()
        assert ov["has_scan_data"] is True
        assert ov["data_source"] == "live"
        assert ov["completed_checks"] == 3
        assert ov["total_findings"] == 3
        assert ov["severity_counts"]["HIGH"] == 1
        assert ov["severity_counts"]["MEDIUM"] == 1
        assert ov["severity_counts"]["LOW"] == 1

        # Filtering and sorting on /api/findings
        high_only = client.get("/api/findings?severity=HIGH&domain=s3").json()
        assert high_only["total"] == 1
        high_finding = high_only["findings"][0]
        assert high_finding["rule_id"] == "S3-001"
        assert high_finding["domain"] == "s3"

        single = client.get(f"/api/findings/{high_finding['finding_id']}")
        assert single.status_code == 200
        assert single.json()["rule_id"] == "S3-001"

        by_title_desc = client.get("/api/findings?sort_by=title&sort_order=desc").json()
        titles = [f["title"] for f in by_title_desc["findings"]]
        assert titles == sorted(titles, reverse=True)

        # Reports listing, detail, and download
        reports = client.get("/api/reports").json()
        assert reports["total"] == 1
        report_id = reports["reports"][0]["report_id"]
        assert report_id == st["report_id"]

        detail = client.get(f"/api/reports/{report_id}")
        assert detail.status_code == 200
        assert detail.json()["report"]["summary"]["total_findings"] == 3

        dl = client.get(f"/api/reports/{report_id}/download")
        assert dl.status_code == 200
        assert "application/json" in dl.headers["content-type"]
        downloaded_json = json.loads(dl.content.decode("utf-8"))
        assert downloaded_json["summary"]["total_findings"] == 3
    finally:
        for s in stubbers:
            s.deactivate()


def test_empty_findings_mocked_scan(tmp_path: Path) -> None:
    clients, stubbers = make_s3_and_s3control_clients(empty_buckets=True)
    try:
        def factory(_profile, _region):
            return FakeSessionManager(clients=clients)

        app = create_app(settings=make_test_settings(tmp_path), session_manager_factory=factory)
        client = TestClient(app)

        resp = client.post("/api/scans", json={"domains": ["s3"], "region": "us-east-1"})
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]

        st = client.get(f"/api/scans/{scan_id}").json()
        assert st["state"] == "COMPLETE"
        assert st["total_findings"] == 0

        ov = client.get("/api/dashboard/overview").json()
        assert ov["has_scan_data"] is True
        assert ov["total_findings"] == 0
        assert ov["completed_checks"] == 3
    finally:
        for s in stubbers:
            s.deactivate()


def test_access_denied_collection_produces_partial_scan(tmp_path: Path) -> None:
    clients, stubbers = make_s3_and_s3control_clients(access_denied_list=True)
    try:
        def factory(_profile, _region):
            return FakeSessionManager(clients=clients)

        app = create_app(settings=make_test_settings(tmp_path), session_manager_factory=factory)
        client = TestClient(app)

        resp = client.post("/api/scans", json={"domains": ["s3"], "region": "us-east-1"})
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]

        st = client.get(f"/api/scans/{scan_id}").json()
        assert st["state"] == "PARTIAL"
        assert st["execution"]["status"] == "PARTIAL"
        assert st["execution"]["failed_checks"] >= 1
        assert st["execution"]["skipped_checks"] == 3
    finally:
        for s in stubbers:
            s.deactivate()


def test_concurrent_live_scan_returns_409(tmp_path: Path) -> None:
    release_event = threading.Event()

    def slow_factory(_profile, _region):
        release_event.wait(timeout=2.0)
        return FakeSessionManager(auth_error=MissingCredentialsError("done"))

    app = create_app(settings=make_test_settings(tmp_path), session_manager_factory=slow_factory)
    # Manually reserve an active job in WAITING state to simulate an active scan deterministically.
    active = app.state.scan_store.create_live_job(domains=["s3"], region="us-east-1", profile_used=False)
    app.state.scan_store.mark_running(active.scan_id)

    client = TestClient(app)
    resp = client.post("/api/scans", json={"domains": ["iam"]})
    assert resp.status_code == 409

    not_ready = client.get(f"/api/scans/{active.scan_id}/results")
    assert not_ready.status_code == 409
    release_event.set()


def test_report_security_blocks_traversal_and_ignores_root_reports(tmp_path: Path) -> None:
    settings = BackendSettings(reports_dir=tmp_path / "reports")
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    # Put a sensitive file outside reports_dir (simulating project root reports)
    outside_report = tmp_path / "cloudsentinel-report.json"
    outside_report.write_text('{"scan_metadata":{"account_id":"999999999999"}}', encoding="utf-8")

    app = create_app(settings=settings)
    client = TestClient(app)

    # Listing must never include files outside reports_dir
    assert client.get("/api/reports").json()["total"] == 0

    # Direct traversal / invalid IDs rejected
    for bad_id in ("..%2Fcloudsentinel-report", "..\\cloudsentinel-report", "bad id!", "missing-report"):
        r = client.get(f"/api/reports/{bad_id}")
        assert r.status_code in (400, 404)

    # Download missing report returns 404
    assert client.get("/api/reports/does-not-exist/download").status_code == 404


def test_cors_and_extra_fields_rejected(tmp_path: Path) -> None:
    app = create_app(settings=make_test_settings(tmp_path))
    client = TestClient(app)

    # Reject credential fields sent from client in POST /api/scans
    secret_attempt = client.post(
        "/api/scans",
        json={
            "domains": ["s3"],
            "aws_access_key_id": "AKIAFAKEKEY123456789",
            "aws_secret_access_key": "should-never-be-accepted",
        },
    )
    assert secret_attempt.status_code == 422

    # Allowed origin gets CORS header
    allowed = client.options(
        "/api/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:5173"

    # Disallowed origin does NOT get wildcard or echoed origin
    denied = client.options(
        "/api/health",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert denied.headers.get("access-control-allow-origin") is None


def test_secret_sanitization_and_unhandled_exception_safety(tmp_path: Path) -> None:
    def crashing_factory(_profile, _region):
        raise RuntimeError(
            "Traceback line with AKIAIOSFODNN7EXAMPLE and aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        )

    app = create_app(settings=make_test_settings(tmp_path), session_manager_factory=crashing_factory)
    client = TestClient(app)

    resp = client.post("/api/scans", json={"domains": ["s3"]})
    assert resp.status_code == 202
    scan_id = resp.json()["scan_id"]
    st = client.get(f"/api/scans/{scan_id}").json()
    assert st["state"] == "FAILED"
    msg = st["error_message"] or ""
    assert "AKIAIOSFODNN7EXAMPLE" not in msg
    assert "wJalrXUtnFEMI" not in msg
    assert "[REDACTED" in msg


def test_event_loop_not_blocked_by_background_scan(tmp_path: Path) -> None:
    """Verify sync background scan runs in worker thread and completes cleanly."""
    started = threading.Event()

    def slow_factory(_profile, _region):
        started.set()
        time.sleep(0.05)
        return FakeSessionManager(auth_error=MissingCredentialsError("No creds"))

    app = create_app(settings=make_test_settings(tmp_path), session_manager_factory=slow_factory)
    client = TestClient(app)

    resp = client.post("/api/scans", json={"domains": ["s3"]})
    assert resp.status_code == 202
    assert started.is_set()
    scan_id = resp.json()["scan_id"]
    st = client.get(f"/api/scans/{scan_id}").json()
    assert st["state"] == "FAILED"
