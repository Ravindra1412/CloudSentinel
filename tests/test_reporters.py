"""
Unit tests for CloudSentinel TerminalReporter and JsonReporter.
"""

import json
from pathlib import Path
import pytest

from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.reporters.json_reporter import JsonReporter, ReportFileError
from cloudsentinel.reporters.terminal import TerminalReporter


@pytest.fixture
def sample_findings():
    """Return a representative sample list of security findings."""
    return [
        Finding(
            rule_id="S3-001",
            title="S3 Public Access Block Disabled",
            service="s3",
            resource_id="arn:aws:s3:::customer-data",
            severity=Severity.CRITICAL,
            description="Bucket has Public Access Block disabled.",
            evidence={"BlockPublicAcls": False},
            remediation="Enable S3 Public Access Block.",
            cis_id="CIS 2.1.4",
        ),
        Finding(
            rule_id="IAM-001",
            title="AdministratorAccess Attached to User",
            service="iam",
            resource_id="arn:aws:iam::123456789012:user/admin-jane",
            severity=Severity.HIGH,
            description="User has full administrator privileges.",
            evidence="AttachedPolicy: AdministratorAccess",
            remediation="Apply least-privilege IAM policies.",
            cis_id="CIS 1.16",
        ),
        Finding(
            rule_id="TRAIL-001",
            title="Multi-Region Logging Disabled",
            service="cloudtrail",
            resource_id="arn:aws:cloudtrail:us-east-1:123456789012:trail/default-trail",
            severity=Severity.MEDIUM,
            description="CloudTrail is not capturing multi-region events.",
            evidence={"IsMultiRegionTrail": False},
            remediation="Enable multi-region trail logging.",
            cis_id="CIS 3.1",
        ),
    ]


class TestTerminalReporter:
    """Tests for TerminalReporter."""

    def test_terminal_report_with_findings(self, sample_findings):
        """Verify report contains header, summary counts, and all findings."""
        reporter = TerminalReporter()
        report = reporter.generate_report(
            findings=sample_findings,
            account_id="123456789012",
            region="us-east-1",
        )

        assert "CLOUDSENTINEL SECURITY POSTURE REPORT" in report
        assert "Account ID   : 123456789012" in report
        assert "Region       : us-east-1" in report
        assert "3 Finding(s) Detected" in report
        assert "[CRITICAL]: 1" in report
        assert "[HIGH]: 1" in report
        assert "[MEDIUM]: 1" in report
        assert "[LOW]: 0" in report
        assert "[S3-001]" in report
        assert "[IAM-001]" in report
        assert "[TRAIL-001]" in report
        assert "CIS 2.1.4" in report

    def test_terminal_report_with_zero_findings_complete_scan(self):
        """Verify report displays accurate messaging when zero findings are detected on a complete scan."""
        reporter = TerminalReporter()
        summary = ExecutionSummary(
            total_checks=5,
            successful_checks=5,
            failed_checks=0,
            skipped_checks=0,
            status=ScanStatus.COMPLETE,
        )
        report = reporter.generate_report(
            findings=[],
            account_id="123456789012",
            region="us-east-1",
            execution_summary=summary,
        )

        assert "Scan Status  : COMPLETE" in report
        assert "Checks Total : 5 | Successful: 5 | Failed: 0 | Skipped: 0" in report
        assert "SUCCESS: No findings detected by completed checks." in report
        assert "All completed checks evaluated successfully." in report

    def test_terminal_report_with_partial_scan_and_zero_findings(self):
        """Verify warning message when zero findings detected on a partial scan with errors."""
        reporter = TerminalReporter()
        summary = ExecutionSummary(
            total_checks=5,
            successful_checks=3,
            failed_checks=1,
            skipped_checks=1,
            status=ScanStatus.PARTIAL,
            errors=["[s3] AccessDenied when retrieving bucket policy for 'prod-data'"],
        )
        report = reporter.generate_report(
            findings=[],
            account_id="123456789012",
            region="us-east-1",
            execution_summary=summary,
        )

        assert "Scan Status  : PARTIAL (WARNING: Incomplete scan due to errors/skips)" in report
        assert "Checks Total : 5 | Successful: 3 | Failed: 1 | Skipped: 1" in report
        assert "NOTICE: No findings detected by completed checks." in report
        assert "WARNING: Scan was PARTIAL. 1 check(s) failed and 1 check(s) were skipped." in report
        assert "This AWS account cannot be assumed compliant without full scan coverage." in report
        assert "SCAN WARNINGS / ERRORS:" in report
        assert "AccessDenied when retrieving bucket policy" in report

    def test_terminal_report_with_partial_scan_and_findings(self, sample_findings):
        """Verify report displays execution summary and errors along with findings."""
        reporter = TerminalReporter()
        summary = ExecutionSummary(
            total_checks=10,
            successful_checks=8,
            failed_checks=2,
            skipped_checks=0,
            status=ScanStatus.PARTIAL,
            errors=["[iam] ClientError: Rate exceeded"],
        )
        report = reporter.generate_report(
            findings=sample_findings,
            account_id="123456789012",
            region="us-east-1",
            execution_summary=summary,
        )

        assert "Scan Status  : PARTIAL" in report
        assert "Checks Total : 10 | Successful: 8 | Failed: 2 | Skipped: 0" in report
        assert "SCAN WARNINGS / ERRORS:" in report
        assert "Rate exceeded" in report

    def test_print_report_execution(self, sample_findings, capsys):
        """Verify print_report writes to stdout."""
        reporter = TerminalReporter()
        reporter.print_report(sample_findings, account_id="123456789012")
        captured = capsys.readouterr()
        assert "CLOUDSENTINEL SECURITY POSTURE REPORT" in captured.out


class TestJsonReporter:
    """Tests for JsonReporter."""

    def test_generate_report_structure_and_metadata(self, sample_findings):
        """Verify JSON report dictionary has metadata, summary, and findings."""
        reporter = JsonReporter()
        summary = ExecutionSummary(
            total_checks=3,
            successful_checks=3,
            failed_checks=0,
            skipped_checks=0,
            status=ScanStatus.COMPLETE,
        )
        report = reporter.generate_report(
            findings=sample_findings,
            account_id="123456789012",
            region="us-east-1",
            scan_time="2026-10-31T18:00:00Z",
            execution_summary=summary,
        )

        # 1. Metadata assertions
        metadata = report["scan_metadata"]
        assert metadata["scanner"] == "CloudSentinel"
        assert metadata["account_id"] == "123456789012"
        assert metadata["region"] == "us-east-1"
        assert metadata["timestamp"] == "2026-10-31T18:00:00Z"

        # 2. Summary assertions
        summary_data = report["summary"]
        assert summary_data["total_findings"] == 3
        assert summary_data["severity_counts"]["CRITICAL"] == 1
        assert summary_data["severity_counts"]["HIGH"] == 1
        assert summary_data["severity_counts"]["MEDIUM"] == 1
        assert summary_data["severity_counts"]["LOW"] == 0
        assert summary_data["services_affected"] == ["cloudtrail", "iam", "s3"]

        # 3. Execution statistics assertions
        exec_data = summary_data["execution"]
        assert exec_data["status"] == "COMPLETE"
        assert exec_data["total_checks"] == 3
        assert exec_data["successful_checks"] == 3
        assert exec_data["failed_checks"] == 0
        assert exec_data["skipped_checks"] == 0

        # 4. Findings list assertions
        findings = report["findings"]
        assert len(findings) == 3
        assert findings[0]["rule_id"] == "S3-001"
        assert findings[0]["severity"] == "CRITICAL"

    def test_generate_report_with_partial_execution_summary(self):
        """Verify JSON report records partial scan status and error logs."""
        reporter = JsonReporter()
        summary = ExecutionSummary(
            total_checks=6,
            successful_checks=4,
            failed_checks=1,
            skipped_checks=1,
            status=ScanStatus.PARTIAL,
            errors=["[s3] AccessDenied on bucket 'confidential'"],
        )
        report = reporter.generate_report(
            findings=[],
            account_id="123456789012",
            execution_summary=summary,
        )

        exec_data = report["summary"]["execution"]
        assert exec_data["status"] == "PARTIAL"
        assert exec_data["total_checks"] == 6
        assert exec_data["successful_checks"] == 4
        assert exec_data["failed_checks"] == 1
        assert exec_data["skipped_checks"] == 1
        assert len(exec_data["errors"]) == 1

    def test_to_json_string_produces_valid_json(self, sample_findings):
        """Verify to_json_string returns parseable JSON string."""
        reporter = JsonReporter()
        json_str = reporter.to_json_string(
            findings=sample_findings,
            account_id="123456789012",
        )

        assert isinstance(json_str, str)
        parsed = json.loads(json_str)
        assert parsed["scan_metadata"]["account_id"] == "123456789012"
        assert len(parsed["findings"]) == 3

    def test_save_report_to_disk(self, sample_findings, tmp_path):
        """Verify save_report writes report file to specified path in temporary directory."""
        reporter = JsonReporter()
        output_file = tmp_path / "reports" / "test_report.json"

        saved_path = reporter.save_report(
            report_data=sample_findings,
            file_path=output_file,
            account_id="123456789012",
            region="us-east-1",
        )

        assert saved_path.exists()
        assert saved_path.is_file()

        with open(saved_path, "r", encoding="utf-8") as f:
            data = json.load(f)

        assert data["scan_metadata"]["account_id"] == "123456789012"
        assert data["summary"]["total_findings"] == 3

    def test_save_report_file_error(self, sample_findings, monkeypatch):
        """Verify ReportFileError is raised when file writing fails."""
        reporter = JsonReporter()

        def mock_open(*args, **kwargs):
            raise OSError("Disk permission denied")

        monkeypatch.setattr("builtins.open", mock_open)

        with pytest.raises(ReportFileError, match="Failed to write JSON report"):
            reporter.save_report(sample_findings, "some/path/report.json")
