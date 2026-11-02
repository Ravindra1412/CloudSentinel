"""
Unit tests for CloudSentinel Base Collector and Base Rule interfaces.
"""

from typing import Any
import pytest

from cloudsentinel.collectors.base import BaseCollector, CollectorError, CollectorPermissionError
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.rules.base import BaseRule
from cloudsentinel.session import SessionManager


# Sample Mock Collector for testing
class MockS3Collector(BaseCollector):
    @property
    def service_name(self) -> str:
        return "s3"

    def collect(self) -> dict[str, Any]:
        return {"buckets": ["bucket-alpha", "bucket-beta"]}


# Sample Incomplete Collector (missing abstract method)
class IncompleteCollector(BaseCollector):
    @property
    def service_name(self) -> str:
        return "s3"


# Sample Mock Rule for testing
class MockS3PublicAccessRule(BaseRule):
    rule_id = "S3-TEST-001"
    title = "Test S3 Public Access"
    service = "s3"
    severity = Severity.HIGH
    description = "Test rule for S3 public access."
    remediation = "Enable Block Public Access."
    cis_id = "CIS 2.1.4"

    def evaluate(self, collected_data: dict[str, Any]) -> list[Finding]:
        findings = []
        for bucket in collected_data.get("buckets", []):
            if "public" in bucket:
                findings.append(
                    self.build_finding(
                        resource_id=f"arn:aws:s3:::{bucket}",
                        evidence={"bucket_name": bucket, "is_public": True},
                    )
                )
        return findings


class TestBaseCollector:
    """Tests for BaseCollector interface."""

    def test_collector_requires_session_manager(self):
        """Verify TypeError when initializing collector without SessionManager."""
        with pytest.raises(TypeError, match="session_manager must be an instance of SessionManager"):
            MockS3Collector(session_manager="invalid-session-string")  # type: ignore

    def test_collector_cannot_be_instantiated_directly(self):
        """Verify abstract BaseCollector cannot be instantiated."""
        session_mgr = SessionManager(region_name="us-east-1")
        with pytest.raises(TypeError):
            BaseCollector(session_manager=session_mgr)  # type: ignore

    def test_incomplete_collector_cannot_be_instantiated(self):
        """Verify collector missing collect() cannot be instantiated."""
        session_mgr = SessionManager(region_name="us-east-1")
        with pytest.raises(TypeError):
            IncompleteCollector(session_manager=session_mgr)  # type: ignore

    def test_concrete_collector_collects_data(self):
        """Verify concrete collector executes collect() and returns expected dictionary."""
        session_mgr = SessionManager(region_name="us-east-1")
        collector = MockS3Collector(session_manager=session_mgr)
        assert collector.service_name == "s3"
        data = collector.collect()
        assert "buckets" in data
        assert len(data["buckets"]) == 2


class TestBaseRule:
    """Tests for BaseRule interface."""

    def test_concrete_rule_initialization_and_metadata(self):
        """Verify valid concrete rule initializes with proper attributes."""
        rule = MockS3PublicAccessRule()
        assert rule.rule_id == "S3-TEST-001"
        assert rule.title == "Test S3 Public Access"
        assert rule.service == "s3"
        assert rule.severity == Severity.HIGH
        assert rule.cis_id == "CIS 2.1.4"

    def test_missing_rule_id_raises_value_error(self):
        """Verify that a rule class missing rule_id raises ValueError."""
        class InvalidRule(BaseRule):
            rule_id = ""
            title = "Title"
            service = "s3"
            severity = Severity.LOW
            description = "Desc"
            remediation = "Fix"

            def evaluate(self, collected_data):
                return []

        with pytest.raises(ValueError, match="must define 'rule_id'"):
            InvalidRule()

    def test_missing_severity_raises_value_error(self):
        """Verify that a rule class missing severity raises ValueError."""
        class InvalidRule(BaseRule):
            rule_id = "TEST-002"
            title = "Title"
            service = "s3"
            severity = "NOT_AN_ENUM"  # type: ignore
            description = "Desc"
            remediation = "Fix"

            def evaluate(self, collected_data):
                return []

        with pytest.raises(ValueError, match="must define 'severity' as a Severity enum"):
            InvalidRule()

    def test_build_finding_helper(self):
        """Verify build_finding creates a correctly populated Finding."""
        rule = MockS3PublicAccessRule()
        finding = rule.build_finding(
            resource_id="arn:aws:s3:::test-bucket",
            evidence={"PublicAccess": True},
        )
        assert finding.rule_id == "S3-TEST-001"
        assert finding.resource_id == "arn:aws:s3:::test-bucket"
        assert finding.severity == Severity.HIGH
        assert finding.cis_id == "CIS 2.1.4"

    def test_rule_evaluation_generates_findings(self):
        """Verify evaluate() runs logic against collected data and returns findings."""
        rule = MockS3PublicAccessRule()
        test_data = {"buckets": ["safe-bucket", "insecure-public-bucket"]}

        findings = rule.evaluate(test_data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "S3-TEST-001"
        assert "insecure-public-bucket" in finding.resource_id
        assert finding.severity == Severity.HIGH

    def test_rule_evaluation_with_compliant_data_returns_empty_list(self):
        """Verify evaluate() returns empty list when no violations exist."""
        rule = MockS3PublicAccessRule()
        test_data = {"buckets": ["safe-bucket-1", "secure-bucket-2"]}

        findings = rule.evaluate(test_data)
        assert findings == []
