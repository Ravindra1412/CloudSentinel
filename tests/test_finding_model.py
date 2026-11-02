"""
Unit tests for CloudSentinel Finding Model and Severity Enum.
"""

from datetime import datetime
import json
import pytest

from cloudsentinel.models.finding import Finding, Severity


class TestSeverityEnum:
    """Tests for the Severity enumeration."""

    def test_severity_values(self):
        """Verify all standard severity levels are present with correct string values."""
        assert Severity.CRITICAL.value == "CRITICAL"
        assert Severity.HIGH.value == "HIGH"
        assert Severity.MEDIUM.value == "MEDIUM"
        assert Severity.LOW.value == "LOW"
        assert Severity.INFO.value == "INFO"

    def test_severity_string_comparison(self):
        """Verify that Severity enum values can be compared directly as strings."""
        assert Severity.CRITICAL == "CRITICAL"
        assert Severity.HIGH == "HIGH"


class TestFindingModel:
    """Tests for the Finding dataclass."""

    def test_valid_finding_creation(self):
        """Test creating a valid finding with all required and optional fields."""
        finding = Finding(
            rule_id="S3-001",
            title="S3 Bucket Public Access Block Disabled",
            service="s3",
            resource_id="arn:aws:s3:::customer-sensitive-data",
            severity=Severity.HIGH,
            description="The S3 bucket does not have Public Access Block enabled.",
            evidence={"BlockPublicAcls": False, "BlockPublicPolicy": False},
            remediation="Enable S3 Public Access Block using the AWS CLI or Console.",
            cis_id="CIS 2.1.4",
        )

        assert finding.rule_id == "S3-001"
        assert finding.title == "S3 Bucket Public Access Block Disabled"
        assert finding.service == "s3"
        assert finding.resource_id == "arn:aws:s3:::customer-sensitive-data"
        assert finding.severity == Severity.HIGH
        assert finding.severity.value == "HIGH"
        assert finding.evidence == {"BlockPublicAcls": False, "BlockPublicPolicy": False}
        assert finding.remediation == "Enable S3 Public Access Block using the AWS CLI or Console."
        assert finding.cis_id == "CIS 2.1.4"
        assert isinstance(finding.timestamp, str)
        # Verify timestamp is a valid ISO 8601 string
        parsed_dt = datetime.fromisoformat(finding.timestamp)
        assert parsed_dt is not None

    def test_severity_string_coercion(self):
        """Test that string severity is automatically normalized to a Severity enum."""
        finding = Finding(
            rule_id="IAM-001",
            title="AdministratorAccess Attached to User",
            service="iam",
            resource_id="arn:aws:iam::123456789012:user/admin-bob",
            severity="critical",  # Lowercase string
            description="Direct attachment of AdministratorAccess policy violates least privilege.",
            evidence="AttachedPolicy: arn:aws:iam::aws:policy/AdministratorAccess",
            remediation="Remove AdministratorAccess and grant scoped least-privilege permissions.",
        )
        assert finding.severity == Severity.CRITICAL
        assert finding.severity.value == "CRITICAL"

    def test_custom_timestamp(self):
        """Test that a custom timestamp can be explicitly provided."""
        custom_time = "2026-10-31T18:00:00+00:00"
        finding = Finding(
            rule_id="TRAIL-001",
            title="CloudTrail Multi-Region Disabled",
            service="cloudtrail",
            resource_id="arn:aws:cloudtrail:us-east-1:123456789012:trail/main-trail",
            severity=Severity.MEDIUM,
            description="Trail is not configured to collect multi-region events.",
            evidence={"IsMultiRegionTrail": False},
            remediation="Enable multi-region collection for CloudTrail.",
            timestamp=custom_time,
        )
        assert finding.timestamp == custom_time

    def test_to_dict_serialization(self):
        """Test that to_dict returns a JSON-serializable dictionary."""
        finding = Finding(
            rule_id="S3-002",
            title="S3 Bucket Default Encryption Disabled",
            service="s3",
            resource_id="arn:aws:s3:::unencrypted-logs",
            severity=Severity.HIGH,
            description="Bucket does not enforce server-side encryption.",
            evidence={"ServerSideEncryptionConfiguration": None},
            remediation="Apply default SSE-S3 or SSE-KMS encryption.",
            cis_id="CIS 2.1.1",
        )

        finding_dict = finding.to_dict()
        assert isinstance(finding_dict, dict)
        assert finding_dict["rule_id"] == "S3-002"
        assert finding_dict["severity"] == "HIGH"
        assert finding_dict["cis_id"] == "CIS 2.1.1"

        # Verify json.dumps succeeds without error
        serialized = json.dumps(finding_dict)
        assert "S3-002" in serialized

    def test_to_json_method(self):
        """Test that to_json returns valid, loadable JSON string."""
        finding = Finding(
            rule_id="VPC-001",
            title="Open Security Group Ingress on Port 22",
            service="vpc",
            resource_id="sg-0123456789abcdef0",
            severity=Severity.CRITICAL,
            description="Security group allows SSH from 0.0.0.0/0.",
            evidence={"FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0"},
            remediation="Restrict port 22 access to specific trusted IP ranges.",
            cis_id="CIS 5.2",
        )

        json_str = finding.to_json()
        assert isinstance(json_str, str)
        parsed = json.loads(json_str)
        assert parsed["rule_id"] == "VPC-001"
        assert parsed["severity"] == "CRITICAL"
        assert parsed["evidence"]["FromPort"] == 22

    def test_empty_required_field_raises_error(self):
        """Test that empty or non-string required fields raise ValueError."""
        with pytest.raises(ValueError, match="rule_id must be a non-empty string"):
            Finding(
                rule_id="",
                title="Valid Title",
                service="s3",
                resource_id="arn:aws:s3:::bucket",
                severity=Severity.LOW,
                description="desc",
                evidence="proof",
                remediation="fix",
            )

        with pytest.raises(ValueError, match="title must be a non-empty string"):
            Finding(
                rule_id="S3-001",
                title="",
                service="s3",
                resource_id="arn:aws:s3:::bucket",
                severity=Severity.LOW,
                description="desc",
                evidence="proof",
                remediation="fix",
            )

    def test_invalid_severity_raises_error(self):
        """Test that providing an invalid severity raises ValueError."""
        with pytest.raises(ValueError, match="Invalid severity 'EXTREME'"):
            Finding(
                rule_id="S3-001",
                title="Public Bucket",
                service="s3",
                resource_id="arn:aws:s3:::bucket",
                severity="EXTREME",  # Invalid level
                description="desc",
                evidence="proof",
                remediation="fix",
            )

    def test_invalid_severity_type_raises_type_error(self):
        """Test that passing a non-string and non-Severity object raises TypeError."""
        with pytest.raises(TypeError, match="severity must be an instance of Severity enum"):
            Finding(
                rule_id="S3-001",
                title="Public Bucket",
                service="s3",
                resource_id="arn:aws:s3:::bucket",
                severity=12345,  # type: ignore
                description="desc",
                evidence="proof",
                remediation="fix",
            )
