"""
Comprehensive tests for CloudSentinel Demo Mode (Phase 2).

Covers all 14 required verification scenarios:
1. Works without AWS credentials.
2. Makes zero AWS network calls (verified under outbound socket guard).
3. All four domains represented.
4. All 19 existing rule categories exercised.
5. Findings originate from actual rule evaluation.
6. Evidence and remediation match rule-generated output.
7. Demo results carry is_demo=True and data_source="demo".
8. Demo results never appear in live mode.
9. Live auth failure never falls back to demo.
10. Demo reports are explicitly labeled.
11. Demo and live reports cannot be confused.
12. NET-005 simulated topology produces logically consistent results.
13. Empty / secure configurations return clean zero-finding evaluations.
14. Existing live API behavior remains intact.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from fastapi.testclient import TestClient

from cloudsentinel.cli import DOMAIN_REGISTRY
from cloudsentinel.session import MissingCredentialsError

from backend.config import BackendSettings
from backend.main import create_app
from backend.services.demo_fixtures import (
    DEMO_ACCOUNT_ID,
    DEMO_BANNER,
    DEMO_REPORT_ID,
    build_all_demo_fixtures,
)
from backend.services.demo_runner import run_demo_evaluation
from backend.tests.conftest import FakeSessionManager, make_test_settings


def test_demo_works_without_aws_credentials_and_makes_no_network_calls(
    tmp_path: Path, monkeypatch
) -> None:
    # Remove even dummy AWS credentials to confirm zero credential dependency.
    for env_key in (
        "AWS_ACCESS_KEY_ID",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_SECURITY_TOKEN",
        "AWS_PROFILE",
    ):
        monkeypatch.delenv(env_key, raising=False)

    app = create_app(settings=make_test_settings(tmp_path))
    client = TestClient(app)

    ov = client.get("/api/dashboard/overview?mode=demo")
    assert ov.status_code == 200
    body = ov.json()
    assert body["has_scan_data"] is True
    assert body["is_demo"] is True
    assert body["data_source"] == "demo"
    assert body["scan_status"] == "DEMO_SIMULATED"
    assert body["account_id"] == DEMO_ACCOUNT_ID
    assert body["message"] == DEMO_BANNER
    assert body["total_findings"] > 0


def test_demo_exercises_all_4_domains_and_all_19_real_rules(tmp_path: Path) -> None:
    expected_rule_ids = [
        rule_cls().rule_id
        for _, rule_classes in DOMAIN_REGISTRY.values()
        for rule_cls in rule_classes
    ]
    assert len(expected_rule_ids) == 19

    app = create_app(settings=make_test_settings(tmp_path))
    client = TestClient(app)

    ov = client.get("/api/dashboard/overview?mode=demo").json()
    assert ov["total_catalog_checks"] == 19
    assert ov["completed_checks"] == 19
    assert ov["failed_checks"] == 0
    assert ov["skipped_checks"] == 0
    assert sorted(ov["evaluated_rules"]) == sorted(expected_rule_ids)

    # All four domains represented with non-zero findings
    domains_map = {d["domain"]: d for d in ov["domain_breakdown"]}
    assert set(domains_map.keys()) == {"s3", "iam", "cloudtrail", "network"}
    for domain_key in ("s3", "iam", "cloudtrail", "network"):
        assert domains_map[domain_key]["findings_count"] > 0

    # Severity counts add up mathematically to total_findings
    assert sum(ov["severity_counts"].values()) == ov["total_findings"]
    assert sum(d["findings_count"] for d in ov["domain_breakdown"]) == ov["total_findings"]

    # Every single one of the 19 rules produced >= 1 demo finding
    for rule_id in expected_rule_ids:
        assert ov["rule_finding_counts"][rule_id] >= 1


def test_demo_findings_originate_from_real_rules_with_evidence_and_remediation(
    tmp_path: Path,
) -> None:
    app = create_app(settings=make_test_settings(tmp_path))
    client = TestClient(app)

    resp = client.get("/api/findings?mode=demo")
    assert resp.status_code == 200
    body = resp.json()
    assert body["is_demo"] is True
    assert body["data_source"] == "demo"
    assert body["total"] == len(body["findings"])
    assert body["total"] > 0

    # Spot-check real rule outputs (evidence dicts, remediation, labels)
    by_rule: dict[str, list[dict]] = {}
    for f in body["findings"]:
        assert f["is_demo"] is True
        assert f["data_source"] == "demo"
        assert f["description"]
        assert f["remediation"]
        assert f["evidence"]
        by_rule.setdefault(f["rule_id"], []).append(f)

    # S3-001 finding retains real rule evidence structure
    s3_001 = by_rule["S3-001"][0]
    assert "bucket_name" in s3_001["evidence"]
    assert "demo-finance-backups" not in [f["evidence"]["bucket_name"] for f in by_rule["S3-001"]]

    # IAM-003 excludes compliant group-only user demo-auditor-bob
    iam_003_users = [f["evidence"]["user_name"] for f in by_rule["IAM-003"]]
    assert "demo-dev-alice" in iam_003_users
    assert "demo-auditor-bob" not in iam_003_users

    # Single-finding lookup works in demo mode and fails in live mode
    sample_id = s3_001["finding_id"]
    single_demo = client.get(f"/api/findings/{sample_id}?mode=demo")
    assert single_demo.status_code == 200
    assert single_demo.json()["is_demo"] is True

    single_live = client.get(f"/api/findings/{sample_id}?mode=live")
    assert single_live.status_code == 404


def test_demo_findings_filters_and_sorting(tmp_path: Path) -> None:
    app = create_app(settings=make_test_settings(tmp_path))
    client = TestClient(app)

    net_only = client.get("/api/findings?mode=demo&domain=network").json()
    assert net_only["total"] > 0
    assert all(f["domain"] == "network" and f["service"] == "ec2" for f in net_only["findings"])

    crit_only = client.get("/api/findings?mode=demo&severity=CRITICAL").json()
    assert crit_only["total"] >= 1
    assert all(f["severity"] == "CRITICAL" for f in crit_only["findings"])

    search_res = client.get("/api/findings?mode=demo&search=IMDSv2").json()
    assert search_res["total"] == 1
    assert search_res["findings"][0]["rule_id"] == "NET-006"

    by_title = client.get("/api/findings?mode=demo&sort_by=title&sort_order=asc").json()
    titles = [f["title"] for f in by_title["findings"]]
    assert titles == sorted(titles, key=str.lower)


def test_demo_net_005_topology_correlation_is_consistent() -> None:
    result = run_demo_evaluation()
    net_005 = [f for f in result.findings if f.rule_id == "NET-005"]
    assert len(net_005) == 2

    exposed_by_eni = {f.evidence["eni_id"]: f for f in net_005}
    # Running public bastion on port 22 -> HIGH exposure
    bastion = exposed_by_eni["eni-demo-bastion-01"]
    assert bastion.severity == "HIGH"
    assert 22 in bastion.evidence["exposed_service_ports"]

    # Running public web server on ports 80/443 -> MEDIUM exposure
    web = exposed_by_eni["eni-demo-web-01"]
    assert web.severity == "MEDIUM"
    assert 80 in web.evidence["exposed_service_ports"]
    assert 443 in web.evidence["exposed_service_ports"]

    # Private DB (open SG, no public IP, private subnet) and stopped host are NOT flagged
    assert "eni-demo-db-01" not in exposed_by_eni
    assert "eni-demo-stopped-01" not in exposed_by_eni

    # Meanwhile NET-004 still flags sg-demo-db-exposed at the SG layer (shows why NET-005 matters!)
    net_004_sgs = [f.resource_id for f in result.findings if f.rule_id == "NET-004"]
    assert any("sg-demo-db-exposed" in rid for rid in net_004_sgs)


def test_demo_never_leaks_into_live_and_live_auth_failure_does_not_fallback(
    tmp_path: Path,
) -> None:
    def factory(_profile, _region):
        return FakeSessionManager(auth_error=MissingCredentialsError("No creds"))

    app = create_app(settings=make_test_settings(tmp_path), session_manager_factory=factory)
    client = TestClient(app)

    # Trigger demo endpoints first
    assert client.get("/api/dashboard/overview?mode=demo").json()["total_findings"] > 0

    # Live overview and findings must stay empty
    live_ov = client.get("/api/dashboard/overview").json()
    assert live_ov["has_scan_data"] is False
    assert live_ov["data_source"] == "none"
    assert live_ov["is_demo"] is False
    assert live_ov["total_findings"] == 0

    live_fl = client.get("/api/findings").json()
    assert live_fl["total"] == 0
    assert live_fl["data_source"] == "none"

    # Trigger failing live scan -> must NOT fall back to demo
    scan_resp = client.post("/api/scans", json={"domains": ["s3"]})
    assert scan_resp.status_code == 202
    scan_status = client.get(f"/api/scans/{scan_resp.json()['scan_id']}").json()
    assert scan_status["state"] == "FAILED"
    assert scan_status["error_code"] == "MISSING_CREDENTIALS"
    assert scan_status["is_demo"] is False

    live_ov_after = client.get("/api/dashboard/overview").json()
    assert live_ov_after["has_scan_data"] is False
    assert live_ov_after["is_demo"] is False
    assert live_ov_after["scan_status"] == "FAILED"


def test_demo_and_live_reports_are_strictly_separated_and_labeled(tmp_path: Path) -> None:
    settings = BackendSettings(reports_dir=tmp_path / "reports")
    settings.reports_dir.mkdir(parents=True, exist_ok=True)
    # Plant a demo-marked JSON file inside reports/ to verify live listing excludes it too
    rogue_demo = settings.reports_dir / "fake-live-demo.json"
    rogue_demo.write_text(
        json.dumps(
            {
                "scan_metadata": {"is_demo": True, "data_source": "demo", "account_id": DEMO_ACCOUNT_ID},
                "summary": {"total_findings": 0, "severity_counts": {}, "services_affected": []},
                "findings": [],
            }
        ),
        encoding="utf-8",
    )
    # Plant a genuine live-shaped report inside reports/
    live_file = settings.reports_dir / "real-shape-report.json"
    live_file.write_text(
        json.dumps(
            {
                "scan_metadata": {
                    "scanner": "CloudSentinel",
                    "version": "0.1.0",
                    "data_source": "live",
                    "is_demo": False,
                    "account_id": "111122223333",
                },
                "summary": {"total_findings": 0, "severity_counts": {}, "services_affected": []},
                "findings": [],
            }
        ),
        encoding="utf-8",
    )

    app = create_app(settings=settings)
    client = TestClient(app)

    # Demo report listing shows ONLY the labeled demo report
    demo_list = client.get("/api/reports?mode=demo").json()
    assert demo_list["total"] == 1
    assert demo_list["reports"][0]["report_id"] == DEMO_REPORT_ID
    assert demo_list["reports"][0]["is_demo"] is True
    assert demo_list["reports"][0]["data_source"] == "demo"

    # Live report listing shows ONLY real-shape-report (excludes both DEMO_REPORT_ID and rogue demo file)
    live_list = client.get("/api/reports?mode=live").json()
    assert live_list["total"] == 1
    assert live_list["reports"][0]["report_id"] == "real-shape-report"
    assert live_list["reports"][0]["is_demo"] is False

    # Cross-mode report lookups are blocked
    assert client.get(f"/api/reports/{DEMO_REPORT_ID}?mode=live").status_code == 404
    assert client.get(f"/api/reports/{DEMO_REPORT_ID}/download?mode=live").status_code == 404
    assert client.get("/api/reports/real-shape-report?mode=demo").status_code == 404
    assert client.get("/api/reports/fake-live-demo?mode=live").status_code == 404

    # Demo report detail & download carry explicit markers
    detail = client.get(f"/api/reports/{DEMO_REPORT_ID}?mode=demo")
    assert detail.status_code == 200
    assert detail.json()["is_demo"] is True
    assert detail.json()["report"]["scan_metadata"]["demo_notice"] == DEMO_BANNER
    assert all(f["is_demo"] is True for f in detail.json()["report"]["findings"])

    dl = client.get(f"/api/reports/{DEMO_REPORT_ID}/download?mode=demo")
    assert dl.status_code == 200
    assert dl.headers.get("x-cloudsentinel-data-source") == "demo"
    dl_json = json.loads(dl.content.decode("utf-8"))
    assert dl_json["scan_metadata"]["is_demo"] is True
    assert dl_json["scan_metadata"]["account_id"] == DEMO_ACCOUNT_ID


def test_secure_empty_fixtures_produce_zero_findings() -> None:
    fixtures = {
        "s3": {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
                "error": None,
            },
            "buckets": [],
            "errors": [],
        },
        "iam": {
            "account_summary": {
                "status": "CONFIGURED",
                "data": {"AccountMFAEnabled": 1, "AccountAccessKeysPresent": 0},
                "error": None,
            },
            "users": [],
            "groups": [],
            "roles": [],
            "managed_policies": {},
            "service_linked_roles_count": 0,
            "service_linked_roles_excluded": True,
            "policy_fetch_errors": [],
            "errors": [],
        },
        "cloudtrail": {
            "account_id": DEMO_ACCOUNT_ID,
            "account_arn": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:root",
            "regional_discovery": {
                "status": "COMPLETE",
                "attempted_regions": ["us-east-1"],
                "successful_regions": ["us-east-1"],
                "failed_regions": {},
                "discovery_method": "demo_fixture",
            },
            "trails": [
                {
                    "name": "demo-compliant-org-trail",
                    "trail_arn": f"arn:aws:cloudtrail:us-east-1:{DEMO_ACCOUNT_ID}:trail/demo-compliant-org-trail",
                    "home_region": "us-east-1",
                    "is_multi_region": True,
                    "log_file_validation_enabled": True,
                    "cloudwatch_logs_log_group_arn": f"arn:aws:logs:us-east-1:{DEMO_ACCOUNT_ID}:log-group:ct:*",
                    "cloudwatch_logs_role_arn": f"arn:aws:iam::{DEMO_ACCOUNT_ID}:role/ct-role",
                    "kms_key_id": f"arn:aws:kms:us-east-1:{DEMO_ACCOUNT_ID}:key/demo-cmk",
                    "kms_key_details": {
                        "status": "ASSESSED",
                        "key_arn": f"arn:aws:kms:us-east-1:{DEMO_ACCOUNT_ID}:key/demo-cmk",
                        "key_region": "us-east-1",
                        "key_state": "Enabled",
                        "key_manager": "CUSTOMER",
                        "error": None,
                    },
                    "status": {"inspected_region": "us-east-1", "status": "ASSESSED", "is_logging": True, "error": None},
                    "regional_status": {
                        "us-east-1": {"inspected_region": "us-east-1", "status": "ASSESSED", "is_logging": True, "error": None}
                    },
                    "event_selectors": {
                        "status": "ASSESSED",
                        "selector_type": "basic",
                        "read_write_type": "All",
                        "includes_management_events": True,
                        "has_excluded_sources": False,
                        "excluded_sources": [],
                        "is_indeterminate": False,
                        "raw_basic_selectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}],
                        "raw_advanced_selectors": [],
                        "error": None,
                    },
                }
            ],
            "collection_errors": [],
        },
        "network": {
            "is_multi_region_scan": False,
            "regional_scope": {"assessed_region": "us-east-1"},
            "status": "COMPLETE",
            "category_status": {
                "vpcs": "COMPLETE",
                "subnets": "COMPLETE",
                "instances": "COMPLETE",
                "network_interfaces": "COMPLETE",
                "security_groups": "COMPLETE",
                "route_tables": "COMPLETE",
                "internet_gateways": "COMPLETE",
                "network_acls": "COMPLETE",
            },
            "errors": [],
            "vpcs": [],
            "subnets": [],
            "instances": [],
            "security_groups": [],
            "route_tables": [],
            "internet_gateways": [],
            "network_acls": [],
        },
    }

    res = run_demo_evaluation(fixtures=fixtures)
    assert res.execution["status"] == "COMPLETE"
    assert res.execution["successful_checks"] == 19
    assert len(res.findings) == 0


def test_demo_fixtures_contain_no_secrets_or_real_account_ids() -> None:
    fixtures_serialized = json.dumps(build_all_demo_fixtures())
    report_serialized = json.dumps(run_demo_evaluation().report)

    for payload in (fixtures_serialized, report_serialized):
        assert "AKIA" not in payload
        assert "ASIA" not in payload
        assert DEMO_ACCOUNT_ID in payload
        # Reject any non-demo standalone 12-digit AWS account ID (e.g. inside ARNs or fields).
        # Excludes synthetic DEMO-000000000000 via negative lookbehind.
        non_demo_account_ids = re.findall(r"(?<!DEMO-)(?<![A-Za-z0-9])\d{12}(?![A-Za-z0-9])", payload)
        assert non_demo_account_ids == []
