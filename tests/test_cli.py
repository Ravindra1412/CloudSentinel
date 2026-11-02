"""
Offline unit tests for CloudSentinel CLI argument parsing, validation, and scan orchestration.

Verifies command syntax, domain resolution, output mode validation, error handling,
exit codes, --help, --version, and end-to-end scan orchestration using mocks
and offline isolation guards.

Copyright (c) 2026 Ravindra Swami. All rights reserved.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from cloudsentinel import __version__
from cloudsentinel.cli import (
    DOMAIN_REGISTRY,
    EXIT_AUTH_ERROR,
    EXIT_INVALID_ARGS,
    EXIT_PARTIAL_SCAN,
    EXIT_RUNTIME_ERROR,
    EXIT_SECURITY_FINDINGS,
    EXIT_SUCCESS,
    SUPPORTED_DOMAINS,
    VALID_OUTPUT_MODES,
    build_parser,
    deduplicate_findings,
    invoke_rule,
    main,
    parse_args,
    sort_findings,
)
from cloudsentinel.collectors.base import CollectorError, CollectorPermissionError
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.reporters.json_reporter import ReportFileError
from cloudsentinel.rules.s3 import (
    S3DefaultEncryptionRule,
    S3PublicAccessBlockRule,
    S3SecureTransportRule,
)
from cloudsentinel.session import (
    AccessDeniedAuthError,
    CallerIdentity,
    MissingCredentialsError,
    ProfileNotFoundError,
    SessionManager,
)


# -----------------------------------------------------------------------------
# Synthetic Data Fixtures for Offline Testing
# -----------------------------------------------------------------------------

@pytest.fixture
def mock_identity():
    """Return standard synthetic CallerIdentity."""
    return CallerIdentity(
        account_id="123456789012",
        arn="arn:aws:iam::123456789012:root",
        user_id="AIDAEXAMPLE123456789",
    )


@pytest.fixture
def clean_s3_data():
    """Compliant S3 collector output."""
    return {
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
    }


@pytest.fixture
def clean_iam_data():
    """Compliant IAM collector output."""
    return {
        "account_summary": {
            "status": "CONFIGURED",
            "data": {
                "AccountMFAEnabled": 1,
                "AccountAccessKeysPresent": 0,
            },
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
    }


@pytest.fixture
def compliant_trail():
    """Return a single fully compliant CloudTrail trail dictionary."""
    return {
        "name": "test-trail",
        "trail_arn": "arn:aws:cloudtrail:us-east-1:123456789012:trail/test-trail",
        "home_region": "us-east-1",
        "is_multi_region": True,
        "include_global_service_events": True,
        "is_organization_trail": False,
        "log_file_validation_enabled": True,
        "s3_bucket_name": "test-bucket",
        "s3_key_prefix": None,
        "sns_topic_name": None,
        "sns_topic_arn": None,
        "cloudwatch_logs_log_group_arn": "arn:aws:logs:us-east-1:123456789012:log-group:cloudtrail:*",
        "cloudwatch_logs_role_arn": "arn:aws:iam::123456789012:role/CloudTrail_CW_Role",
        "kms_key_id": "arn:aws:kms:us-east-1:123456789012:key/test-cmk-id",
        "kms_key_details": {
            "status": "ASSESSED",
            "key_arn": "arn:aws:kms:us-east-1:123456789012:key/test-cmk-id",
            "key_region": "us-east-1",
            "key_state": "Enabled",
            "key_manager": "CUSTOMER",
            "error": None,
        },
        "status": {
            "inspected_region": "us-east-1",
            "status": "ASSESSED",
            "is_logging": True,
            "latest_delivery_time": "2026-10-31T12:00:00Z",
            "latest_delivery_error": None,
            "latest_digest_delivery_time": "2026-10-31T12:00:00Z",
            "latest_digest_delivery_error": None,
            "latest_cloudwatch_delivery_time": "2026-10-31T12:00:00Z",
            "latest_cloudwatch_delivery_error": None,
            "start_logging_time": "2026-10-01T00:00:00Z",
            "stop_logging_time": None,
            "error": None,
        },
        "regional_status": {
            "us-east-1": {
                "inspected_region": "us-east-1",
                "status": "ASSESSED",
                "is_logging": True,
                "latest_delivery_time": "2026-10-31T12:00:00Z",
                "latest_delivery_error": None,
                "latest_digest_delivery_time": "2026-10-31T12:00:00Z",
                "latest_digest_delivery_error": None,
                "latest_cloudwatch_delivery_time": "2026-10-31T12:00:00Z",
                "latest_cloudwatch_delivery_error": None,
                "start_logging_time": "2026-10-01T00:00:00Z",
                "stop_logging_time": None,
                "error": None,
            }
        },
        "event_selectors": {
            "status": "ASSESSED",
            "selector_type": "basic",
            "read_write_type": "All",
            "includes_management_events": True,
            "has_excluded_sources": False,
            "excluded_sources": [],
            "is_indeterminate": False,
            "raw_basic_selectors": [],
            "raw_advanced_selectors": [],
            "error": None,
        },
    }


@pytest.fixture
def clean_cloudtrail_data(compliant_trail):
    """Compliant CloudTrail collector output with 1 multi-region trail."""
    return {
        "account_id": "123456789012",
        "account_arn": "arn:aws:iam::123456789012:root",
        "regional_discovery": {
            "status": "COMPLETE",
            "attempted_regions": ["us-east-1"],
            "successful_regions": ["us-east-1"],
            "failed_regions": {},
            "discovery_method": "ec2:DescribeRegions",
        },
        "trails": [compliant_trail],
        "collection_errors": [],
    }


@pytest.fixture
def clean_network_data():
    """Compliant Network collector output."""
    return {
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
        "network_interfaces": [],
        "security_groups": [],
        "route_tables": [],
        "internet_gateways": [],
        "network_acls": [],
    }


@pytest.fixture
def mock_clean_scan(
    monkeypatch,
    mock_identity,
    clean_s3_data,
    clean_iam_data,
    clean_cloudtrail_data,
    clean_network_data,
):
    """
    Configure SessionManager and all 4 collectors to return clean, compliant data.
    Ensures zero live network calls or credential lookups.
    """
    monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
    monkeypatch.setattr(
        "cloudsentinel.cli.S3Collector.collect",
        lambda self, account_id=None: clean_s3_data,
    )
    monkeypatch.setattr(
        "cloudsentinel.cli.IAMCollector.collect",
        lambda self: clean_iam_data,
    )
    monkeypatch.setattr(
        "cloudsentinel.cli.CloudTrailCollector.collect",
        lambda self, **k: clean_cloudtrail_data,
    )
    monkeypatch.setattr(
        "cloudsentinel.cli.NetworkCollector.collect",
        lambda self, **k: clean_network_data,
    )


# =============================================================================
# 1. Parser and Argument Validation Tests
# =============================================================================

class TestCLIParserBasics:
    """Tests for basic parser operations, help, version, and command structure."""

    def test_valid_scan_command(self):
        """1. Valid 'scan' command with default parameters parses correctly."""
        args = parse_args(["scan"])
        assert args.command == "scan"
        assert args.domains == list(SUPPORTED_DOMAINS)

    def test_default_output_mode(self):
        """2. Default output mode is 'terminal'."""
        args = parse_args(["scan"])
        assert args.output == "terminal"

    def test_profile_and_region_parsing(self):
        """3. Profile and region arguments are captured accurately."""
        args = parse_args(["scan", "--profile", "audit-profile", "--region", "eu-west-1"])
        assert args.profile == "audit-profile"
        assert args.region == "eu-west-1"

    def test_fail_on_findings_flag(self):
        """13. --fail-on-findings flag sets boolean attribute."""
        args_default = parse_args(["scan"])
        assert args_default.fail_on_findings is False

        args_flag = parse_args(["scan", "--fail-on-findings"])
        assert args_flag.fail_on_findings is True

    def test_no_color_flag(self):
        """14. --no-color flag sets boolean attribute."""
        args_default = parse_args(["scan"])
        assert args_default.no_color is False

        args_flag = parse_args(["scan", "--no-color"])
        assert args_flag.no_color is True

    def test_help_returns_code_zero(self, capsys):
        """16. --help outputs usage manual and exits with code 0."""
        with pytest.raises(SystemExit) as exc_root:
            main(["--help"])
        assert exc_root.value.code == 0
        captured_root = capsys.readouterr()
        assert "cloudsentinel" in captured_root.out
        assert "scan" in captured_root.out

        with pytest.raises(SystemExit) as exc_scan:
            main(["scan", "--help"])
        assert exc_scan.value.code == 0
        captured_scan = capsys.readouterr()
        assert "--profile" in captured_scan.out
        assert "--domain" in captured_scan.out

    def test_version_returns_code_zero_and_uses_authoritative_source(self, capsys):
        """17. --version outputs authoritative package version and exits with code 0."""
        with pytest.raises(SystemExit) as exc_root:
            main(["--version"])
        assert exc_root.value.code == 0
        captured_root = capsys.readouterr()
        assert f"cloudsentinel {__version__}" in captured_root.out or f"cloudsentinel {__version__}" in captured_root.err

        with pytest.raises(SystemExit) as exc_scan:
            main(["scan", "--version"])
        assert exc_scan.value.code == 0
        captured_scan = capsys.readouterr()
        assert f"cloudsentinel {__version__}" in captured_scan.out or f"cloudsentinel {__version__}" in captured_scan.err


class TestCLIDomainValidation:
    """Tests for --domain validation, defaults, repetition, and error cases."""

    def test_repeated_domain_options(self):
        """4. Repeated --domain options build a list of domains."""
        args = parse_args(["scan", "--domain", "s3", "--domain", "iam"])
        assert args.domains == ["s3", "iam"]
        assert args.domain == ["s3", "iam"]

    def test_default_all_domain_behavior(self):
        """5. Default behavior without --domain resolves to all supported domains."""
        args = parse_args(["scan"])
        assert args.domains == list(SUPPORTED_DOMAINS)
        assert set(args.domains) == {"s3", "iam", "cloudtrail", "network"}

    def test_explicit_all_domain(self):
        """6. Explicit '--domain all' resolves to all supported domains."""
        args = parse_args(["scan", "--domain", "all"])
        assert args.domains == list(SUPPORTED_DOMAINS)

    def test_rejection_of_all_mixed_with_individual_domains(self, capsys):
        """7. Reject mixing 'all' with individual domains with exit code 4."""
        with pytest.raises(SystemExit) as exc_info:
            main(["scan", "--domain", "all", "--domain", "s3"])
        assert exc_info.value.code == EXIT_INVALID_ARGS
        captured = capsys.readouterr()
        assert "Cannot combine '--domain all' with specific domains" in captured.err

        with pytest.raises(SystemExit) as exc_info2:
            main(["scan", "--domain", "network", "--domain", "all"])
        assert exc_info2.value.code == EXIT_INVALID_ARGS

    def test_rejection_of_unknown_domains(self, capsys):
        """8. Reject unknown domains with clear error message and exit code 4."""
        with pytest.raises(SystemExit) as exc_info:
            main(["scan", "--domain", "rds"])
        assert exc_info.value.code == EXIT_INVALID_ARGS
        captured = capsys.readouterr()
        assert "Unknown domain 'rds'" in captured.err

    def test_domain_case_insensitivity_and_deduplication(self):
        """Domain names are case-insensitive and duplicates are deduplicated."""
        args = parse_args(["scan", "--domain", "S3", "--domain", "s3", "--domain", "IAM"])
        assert args.domains == ["s3", "iam"]


class TestCLIOutputModeValidation:
    """Tests for --output and --report-file dependencies and validation."""

    @pytest.mark.parametrize("mode", VALID_OUTPUT_MODES)
    def test_valid_output_modes_accepted(self, mode):
        """9. All valid output modes ('terminal', 'json', 'both') are recognized."""
        if mode == "both":
            args = parse_args(["scan", "--output", mode, "--report-file", "report.json"])
        else:
            args = parse_args(["scan", "--output", mode])
        assert args.output == mode

    def test_rejection_of_both_without_report_file(self, capsys):
        """10. Rejection of '--output both' without '--report-file' with exit code 4."""
        with pytest.raises(SystemExit) as exc_info:
            main(["scan", "--output", "both"])
        assert exc_info.value.code == EXIT_INVALID_ARGS
        captured = capsys.readouterr()
        assert "--output both requires --report-file" in captured.err

    def test_acceptance_of_terminal_with_report_file(self):
        """11. Acceptance of '--output terminal' with '--report-file'."""
        args = parse_args(["scan", "--output", "terminal", "--report-file", "out.json"])
        assert args.output == "terminal"
        assert args.report_file == "out.json"

    def test_acceptance_of_json_with_report_file(self):
        """12. Acceptance of '--output json' with '--report-file'."""
        args = parse_args(["scan", "--output", "json", "--report-file", "out.json"])
        assert args.output == "json"
        assert args.report_file == "out.json"


class TestCLIErrorHandlingAndExitCodes:
    """Tests verifying exit code 4 for invalid CLI arguments."""

    def test_invalid_arguments_return_code_four(self, capsys):
        """15. Invalid arguments return code 4 instead of default argparse code 2."""
        with pytest.raises(SystemExit) as exc_info:
            main(["scan", "--nonexistent-option"])
        assert exc_info.value.code == EXIT_INVALID_ARGS
        captured = capsys.readouterr()
        assert "unrecognized arguments" in captured.err

    def test_invalid_command_returns_code_four(self, capsys):
        """Invalid subcommand returns code 4."""
        with pytest.raises(SystemExit) as exc_info:
            main(["invalid_cmd"])
        assert exc_info.value.code == EXIT_INVALID_ARGS

    def test_missing_command_returns_code_four(self, capsys):
        """No command provided returns code 4."""
        with pytest.raises(SystemExit) as exc_info:
            main([])
        assert exc_info.value.code == EXIT_INVALID_ARGS
        captured = capsys.readouterr()
        assert "A command must be specified" in captured.err

    def test_invalid_output_choice_returns_code_four(self, capsys):
        """Invalid choice for --output returns code 4."""
        with pytest.raises(SystemExit) as exc_info:
            main(["scan", "--output", "html"])
        assert exc_info.value.code == EXIT_INVALID_ARGS
        captured = capsys.readouterr()
        assert "invalid choice: 'html'" in captured.err


# =============================================================================
# 2. Domain Registry and Rule Mapping Tests
# =============================================================================

class TestCLIRegistryAndMapping:
    """Tests verifying complete, exact mapping of 4 collectors and 19 rules."""

    def test_domain_registry_contains_all_four_domains(self):
        """Domain registry maps exactly 's3', 'iam', 'cloudtrail', and 'network'."""
        assert set(DOMAIN_REGISTRY.keys()) == {"s3", "iam", "cloudtrail", "network"}

    def test_all_19_rules_mapped_exactly_once(self):
        """Every security rule across all domains is registered with zero duplication."""
        all_rules: list[type] = []
        for domain, (_collector, rules) in DOMAIN_REGISTRY.items():
            all_rules.extend(rules)

        assert len(all_rules) == 19
        assert len(set(all_rules)) == 19

        # Verify domain breakdown
        assert len(DOMAIN_REGISTRY["s3"][1]) == 3
        assert len(DOMAIN_REGISTRY["iam"][1]) == 4
        assert len(DOMAIN_REGISTRY["cloudtrail"][1]) == 4
        assert len(DOMAIN_REGISTRY["network"][1]) == 8

    def test_rule_signature_compatibility(self):
        """invoke_rule handles rules with and without execution_summary parameter."""
        summary = ExecutionSummary()

        # Rule WITHOUT execution_summary
        rule_no_summary = S3DefaultEncryptionRule()
        res_no_summary = invoke_rule(rule_no_summary, {"buckets": []}, summary)
        assert res_no_summary == []

        # Rule WITH execution_summary
        rule_with_summary = S3PublicAccessBlockRule()
        res_with_summary = invoke_rule(
            rule_with_summary,
            {"account_level_public_access_block": {}, "buckets": []},
            summary,
        )
        assert isinstance(res_with_summary, list)


# =============================================================================
# 3. Authentication and Failure Tests
# =============================================================================

class TestCLIAuthenticationFailures:
    """Tests verifying exit code 3 on AWS authentication or STS failures."""

    def test_missing_credentials_returns_code_three(self, monkeypatch, capsys):
        """Missing credentials returns exit code 3 with diagnostic on stderr."""
        def raise_missing(self, *a, **k):
            raise MissingCredentialsError("Unable to locate credentials.")

        monkeypatch.setattr(SessionManager, "verify_caller_identity", raise_missing)
        ret = main(["scan"])
        assert ret == EXIT_AUTH_ERROR
        captured = capsys.readouterr()
        assert "AWS authentication failed" in captured.err

    def test_profile_not_found_returns_code_three(self, monkeypatch, capsys):
        """Non-existent profile returns exit code 3 with diagnostic on stderr."""
        def raise_profile(self, *a, **k):
            raise ProfileNotFoundError("Profile 'invalid' not found.")

        monkeypatch.setattr(SessionManager, "verify_caller_identity", raise_profile)
        ret = main(["scan", "--profile", "invalid"])
        assert ret == EXIT_AUTH_ERROR
        captured = capsys.readouterr()
        assert "Profile 'invalid' not found" in captured.err

    def test_access_denied_caller_identity_returns_code_three(self, monkeypatch, capsys):
        """STS GetCallerIdentity AccessDenied returns exit code 3."""
        def raise_denied(self, *a, **k):
            raise AccessDeniedAuthError("sts:GetCallerIdentity denied.")

        monkeypatch.setattr(SessionManager, "verify_caller_identity", raise_denied)
        ret = main(["scan"])
        assert ret == EXIT_AUTH_ERROR
        captured = capsys.readouterr()
        assert "sts:GetCallerIdentity denied" in captured.err


# =============================================================================
# 4. Scan Orchestration and Domain Execution Tests
# =============================================================================

class TestCLIScanOrchestration:
    """Tests verifying end-to-end orchestration, domain scoping, and summary accounting."""

    def test_complete_scan_all_domains_clean(self, mock_clean_scan, capsys):
        """Complete clean scan across all 4 domains returns 0 with full check accounting."""
        ret = main(["scan"])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()
        assert "CLOUDSENTINEL SECURITY POSTURE REPORT" in captured.out
        assert "Scan Status  : COMPLETE" in captured.out
        assert "Checks Total : 19" in captured.out
        assert "Successful: 19" in captured.out

    def test_s3_only_domain_scan(self, monkeypatch, mock_identity, clean_s3_data, capsys):
        """--domain s3 instantiates only S3 collector and evaluates only 3 S3 rules."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)

        s3_mock = MagicMock(return_value=clean_s3_data)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", s3_mock)

        iam_mock = MagicMock()
        monkeypatch.setattr("cloudsentinel.cli.IAMCollector.collect", iam_mock)

        ret = main(["scan", "--domain", "s3"])
        assert ret == EXIT_SUCCESS
        assert s3_mock.called
        assert not iam_mock.called
        captured = capsys.readouterr()
        assert "Checks Total : 3" in captured.out

    def test_iam_only_domain_scan(self, monkeypatch, mock_identity, clean_iam_data, capsys):
        """--domain iam instantiates only IAM collector and evaluates 4 IAM rules."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.IAMCollector.collect", lambda self: clean_iam_data)

        ret = main(["scan", "--domain", "iam"])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()
        assert "Checks Total : 4" in captured.out

    def test_cloudtrail_only_domain_scan(self, monkeypatch, mock_identity, clean_cloudtrail_data, capsys):
        """--domain cloudtrail evaluates 4 CloudTrail rules."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.CloudTrailCollector.collect", lambda self, **k: clean_cloudtrail_data)

        ret = main(["scan", "--domain", "cloudtrail"])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()
        assert "Checks Total : 4" in captured.out

    def test_network_only_domain_scan(self, monkeypatch, mock_identity, clean_network_data, capsys):
        """--domain network evaluates 8 Network rules."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.NetworkCollector.collect", lambda self, **k: clean_network_data)

        ret = main(["scan", "--domain", "network", "--region", "us-east-1"])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()
        assert "Checks Total : 8" in captured.out

    def test_multiple_selected_domains_scoping(self, monkeypatch, mock_identity, clean_s3_data, clean_iam_data, capsys):
        """Multiple domains (--domain s3 --domain iam) execute only requested domains."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, account_id=None: clean_s3_data)
        monkeypatch.setattr("cloudsentinel.cli.IAMCollector.collect", lambda self: clean_iam_data)

        ret = main(["scan", "--domain", "s3", "--domain", "iam"])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()
        assert "Checks Total : 7" in captured.out

    def test_findings_without_fail_on_findings_returns_zero(self, monkeypatch, mock_identity, clean_s3_data, capsys):
        """Scan with findings returns 0 when --fail-on-findings is omitted."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, account_id=None: clean_s3_data)

        finding = Finding(
            rule_id="S3-002",
            title="S3 Bucket Default Server-Side Encryption",
            service="s3",
            resource_id="arn:aws:s3:::unencrypted-bucket",
            severity=Severity.LOW,
            description="Bucket lacks default encryption.",
            evidence={"encryption": "None"},
            remediation="Enable default encryption.",
        )
        monkeypatch.setattr("cloudsentinel.cli.S3DefaultEncryptionRule.evaluate", lambda self, data: [finding])

        ret = main(["scan", "--domain", "s3"])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()
        assert "[LOW]: 1" in captured.out

    def test_findings_with_fail_on_findings_returns_one(self, monkeypatch, mock_identity, clean_s3_data, capsys):
        """Scan with findings returns exit code 1 when --fail-on-findings is passed."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, account_id=None: clean_s3_data)

        finding = Finding(
            rule_id="S3-002",
            title="S3 Bucket Default Server-Side Encryption",
            service="s3",
            resource_id="arn:aws:s3:::unencrypted-bucket",
            severity=Severity.LOW,
            description="Bucket lacks default encryption.",
            evidence={"encryption": "None"},
            remediation="Enable default encryption.",
        )
        monkeypatch.setattr("cloudsentinel.cli.S3DefaultEncryptionRule.evaluate", lambda self, data: [finding])

        ret = main(["scan", "--domain", "s3", "--fail-on-findings"])
        assert ret == EXIT_SECURITY_FINDINGS
        captured = capsys.readouterr()
        assert "[LOW]: 1" in captured.out

    def test_partial_scan_priority_over_findings_returns_two(self, monkeypatch, mock_identity, clean_s3_data, capsys):
        """Partial scan returns exit code 2 even if findings exist and --fail-on-findings is set."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)

        # S3 collection reports non-fatal error -> PARTIAL
        partial_s3 = dict(clean_s3_data)
        partial_s3["errors"] = ["s3control: Access denied to GetPublicAccessBlock"]
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, account_id=None: partial_s3)

        finding = Finding(
            rule_id="S3-002",
            title="S3 Bucket Default Server-Side Encryption",
            service="s3",
            resource_id="arn:aws:s3:::unencrypted-bucket",
            severity=Severity.LOW,
            description="Bucket lacks default encryption.",
            evidence={"encryption": "None"},
            remediation="Enable default encryption.",
        )
        monkeypatch.setattr("cloudsentinel.cli.S3DefaultEncryptionRule.evaluate", lambda self, data: [finding])

        ret = main(["scan", "--domain", "s3", "--fail-on-findings"])
        assert ret == EXIT_PARTIAL_SCAN
        captured = capsys.readouterr()
        assert "Scan Status  : PARTIAL" in captured.out

    def test_collector_permission_error_marks_partial_and_returns_two(
        self, monkeypatch, mock_identity, capsys
    ):
        """CollectorPermissionError is caught, marks scan PARTIAL, skips rules, returns 2."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)

        def raise_permission(self, account_id=None):
            raise CollectorPermissionError("s3:ListAllMyBuckets denied.")

        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", raise_permission)

        ret = main(["scan", "--domain", "s3"])
        assert ret == EXIT_PARTIAL_SCAN
        captured = capsys.readouterr()
        assert "Warning: s3 collection failed" in captured.err
        assert "Scan Status  : PARTIAL" in captured.out
        assert "Skipped: 3" in captured.out

    def test_collector_generic_error_marks_partial_and_returns_two(
        self, monkeypatch, mock_identity, capsys
    ):
        """CollectorError is caught, marks scan PARTIAL, skips rules, returns 2."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)

        def raise_error(self, account_id=None):
            raise CollectorError("Unexpected connection timeout during collection.")

        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", raise_error)

        ret = main(["scan", "--domain", "s3"])
        assert ret == EXIT_PARTIAL_SCAN
        captured = capsys.readouterr()
        assert "Warning: s3 collection failed" in captured.err
        assert "Scan Status  : PARTIAL" in captured.out

    def test_rule_evaluation_exception_resilience(
        self, monkeypatch, mock_clean_scan, capsys
    ):
        """Unhandled rule crash is isolated, recorded in summary, and returns 2."""
        def crash_rule(self, data, execution_summary=None):
            raise RuntimeError("Unexpected synthetic rule crash")

        monkeypatch.setattr("cloudsentinel.cli.NetworkSSHExposureRule.evaluate", crash_rule)

        ret = main(["scan", "--domain", "network", "--region", "us-east-1"])
        assert ret == EXIT_PARTIAL_SCAN
        captured = capsys.readouterr()
        assert "Rule NET-001 crashed during evaluation" in captured.err
        assert "Failed: 1" in captured.out
        assert "Successful: 7" in captured.out

    def test_missing_network_region_handled_safely(
        self, monkeypatch, mock_identity, capsys
    ):
        """When network region cannot be resolved, scan marks PARTIAL and returns 2."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)
        monkeypatch.delenv("AWS_REGION", raising=False)

        # Force session region to None
        monkeypatch.setattr("boto3.Session.region_name", None)

        ret = main(["scan", "--domain", "network"])
        assert ret == EXIT_PARTIAL_SCAN
        captured = capsys.readouterr()
        assert "No target region could be resolved" in captured.err
        assert "Skipped: 8" in captured.out


# =============================================================================
# 5. Reporting and Output Mode Tests
# =============================================================================

class TestCLIReportingAndOutput:
    """Tests verifying stdout and file reporting behaviors across output modes."""

    def test_terminal_output_mode(self, mock_clean_scan, capsys):
        """--output terminal emits formatted terminal tables."""
        ret = main(["scan", "--output", "terminal"])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()
        assert "CLOUDSENTINEL SECURITY POSTURE REPORT" in captured.out
        assert "Account ID   : 123456789012" in captured.out

    def test_pure_json_stdout_mode(self, mock_clean_scan, capsys):
        """--output json emits pure, valid JSON on stdout."""
        ret = main(["scan", "--output", "json"])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()

        # stdout must parse cleanly as valid JSON
        data = json.loads(captured.out)
        assert data["scan_metadata"]["version"] == __version__
        assert data["scan_metadata"]["account_id"] == "123456789012"
        assert "summary" in data
        assert "findings" in data
        assert data["summary"]["execution"]["status"] == "COMPLETE"

    def test_both_output_modes_with_report_file(self, mock_clean_scan, tmp_path, capsys):
        """--output both prints terminal to stdout and saves structured JSON to disk."""
        target_file = tmp_path / "reports" / "audit.json"
        ret = main(["scan", "--output", "both", "--report-file", str(target_file)])
        assert ret == EXIT_SUCCESS
        captured = capsys.readouterr()

        # Terminal output on stdout
        assert "CLOUDSENTINEL SECURITY POSTURE REPORT" in captured.out

        # JSON file saved to disk
        assert target_file.exists()
        file_data = json.loads(target_file.read_text(encoding="utf-8"))
        assert file_data["scan_metadata"]["account_id"] == "123456789012"
        assert file_data["summary"]["total_findings"] == 0

    def test_report_file_io_error_returns_five(self, monkeypatch, mock_clean_scan, capsys):
        """ReportFileError during file saving returns exit code 5."""
        def raise_io(*a, **k):
            raise ReportFileError("Simulated disk write failure")

        monkeypatch.setattr("cloudsentinel.cli.JsonReporter.save_report", raise_io)

        ret = main(["scan", "--report-file", "dummy.json"])
        assert ret == EXIT_RUNTIME_ERROR
        captured = capsys.readouterr()
        assert "Failed to write report file" in captured.err

    def test_finding_deduplication_and_deterministic_sorting(self):
        """Deduplication preserves first occurrence and sorts by Severity, Service, Rule, Resource."""
        f1 = Finding(
            rule_id="NET-001",
            title="SSH Exposure",
            service="network",
            resource_id="sg-111",
            severity=Severity.HIGH,
            description="desc",
            evidence="ev1",
            remediation="rem",
        )
        f1_dup = Finding(
            rule_id="NET-001",
            title="SSH Exposure Duplicate",
            service="network",
            resource_id="sg-111",
            severity=Severity.HIGH,
            description="desc",
            evidence="ev_dup",
            remediation="rem",
        )
        f2 = Finding(
            rule_id="IAM-002",
            title="Root Access Key",
            service="iam",
            resource_id="root",
            severity=Severity.CRITICAL,
            description="desc",
            evidence="ev2",
            remediation="rem",
        )
        f3 = Finding(
            rule_id="S3-002",
            title="S3 Encryption",
            service="s3",
            resource_id="arn:aws:s3:::b1",
            severity=Severity.LOW,
            description="desc",
            evidence="ev3",
            remediation="rem",
        )

        deduped = deduplicate_findings([f1, f1_dup, f2, f3])
        assert len(deduped) == 3
        assert deduped[0].evidence == "ev1"  # First occurrence preserved

        sorted_f = sort_findings(deduped)
        # CRITICAL (f2) -> HIGH (f1) -> LOW (f3)
        assert [f.rule_id for f in sorted_f] == ["IAM-002", "NET-001", "S3-002"]


# =============================================================================
# 8. Rule Exception Accounting Tests (Stage 3.2.6 / Defect CS-REL-01)
# =============================================================================

class TestCLIRuleExceptionAccounting:
    """
    Tests verifying that rules crashing during evaluation contribute exactly
    one failed check, cleanly reverting any partial mutations without double-counting.
    """

    def test_rule_crash_before_modifying_summary(
        self, monkeypatch, mock_identity, clean_s3_data, tmp_path, capsys
    ):
        """Rule crashes before modifying summary -> exactly 1 failed check, total checks preserved."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, *a, **k: clean_s3_data)

        def crash_before(self, data, execution_summary=None):
            raise RuntimeError("Crash before modifying summary")

        monkeypatch.setattr("cloudsentinel.cli.S3PublicAccessBlockRule.evaluate", crash_before)

        report_file = tmp_path / "report_crash_before.json"
        ret = main(["scan", "--domain", "s3", "--output", "both", "--report-file", str(report_file)])
        assert ret == EXIT_PARTIAL_SCAN

        captured = capsys.readouterr()
        assert "Rule S3-001 crashed during evaluation: Crash before modifying summary" in captured.err

        with open(report_file, encoding="utf-8") as f:
            data = json.load(f)

        exec_summary = data["summary"]["execution"]
        assert exec_summary["status"] == "PARTIAL"
        assert exec_summary["total_checks"] == 3
        assert exec_summary["successful_checks"] == 2
        assert exec_summary["failed_checks"] == 1
        assert exec_summary["skipped_checks"] == 0
        assert any("[S3-001] Evaluation error: Crash before modifying summary" in err for err in exec_summary["errors"])

    def test_rule_crash_after_add_success(
        self, monkeypatch, mock_identity, clean_s3_data, tmp_path, capsys
    ):
        """Rule calls add_success() and subsequently crashes -> phantom success reverted, exactly 1 failed check."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, *a, **k: clean_s3_data)

        def crash_after_success(self, data, execution_summary=None):
            if execution_summary:
                execution_summary.add_success()
            raise RuntimeError("Crash after add_success")

        monkeypatch.setattr("cloudsentinel.cli.S3PublicAccessBlockRule.evaluate", crash_after_success)

        report_file = tmp_path / "report_crash_after_success.json"
        ret = main(["scan", "--domain", "s3", "--output", "both", "--report-file", str(report_file)])
        assert ret == EXIT_PARTIAL_SCAN

        captured = capsys.readouterr()
        assert "Rule S3-001 crashed during evaluation: Crash after add_success" in captured.err

        with open(report_file, encoding="utf-8") as f:
            data = json.load(f)

        exec_summary = data["summary"]["execution"]
        assert exec_summary["status"] == "PARTIAL"
        assert exec_summary["total_checks"] == 3
        assert exec_summary["successful_checks"] == 2  # Reverted: S3-002 and S3-003, no phantom success
        assert exec_summary["failed_checks"] == 1
        assert exec_summary["skipped_checks"] == 0
        assert any("[S3-001] Evaluation error: Crash after add_success" in err for err in exec_summary["errors"])

    def test_rule_crash_after_add_failure(
        self, monkeypatch, mock_identity, clean_s3_data, tmp_path, capsys
    ):
        """Rule calls add_failure() and subsequently crashes -> failure counter reverted, pre-crash error preserved."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, *a, **k: clean_s3_data)

        def crash_after_failure(self, data, execution_summary=None):
            if execution_summary:
                execution_summary.add_failure("Pre-crash internal failure notice")
            raise RuntimeError("Crash after add_failure")

        monkeypatch.setattr("cloudsentinel.cli.S3PublicAccessBlockRule.evaluate", crash_after_failure)

        report_file = tmp_path / "report_crash_after_failure.json"
        ret = main(["scan", "--domain", "s3", "--output", "both", "--report-file", str(report_file)])
        assert ret == EXIT_PARTIAL_SCAN

        captured = capsys.readouterr()
        assert "Rule S3-001 crashed during evaluation: Crash after add_failure" in captured.err

        with open(report_file, encoding="utf-8") as f:
            data = json.load(f)

        exec_summary = data["summary"]["execution"]
        assert exec_summary["status"] == "PARTIAL"
        assert exec_summary["total_checks"] == 3
        assert exec_summary["successful_checks"] == 2
        assert exec_summary["failed_checks"] == 1  # Reverted duplicate failure: exactly 1 failed check
        assert exec_summary["skipped_checks"] == 0
        # Both the pre-crash failure error and the evaluation crash error must be preserved
        assert "Pre-crash internal failure notice" in exec_summary["errors"]
        assert any("[S3-001] Evaluation error: Crash after add_failure" in err for err in exec_summary["errors"])

    def test_rule_crash_after_add_skipped(
        self, monkeypatch, mock_identity, clean_s3_data, tmp_path, capsys
    ):
        """Rule modifies skipped counter and subsequently crashes -> phantom skip reverted, skip reason preserved."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, *a, **k: clean_s3_data)

        def crash_after_skipped(self, data, execution_summary=None):
            if execution_summary:
                execution_summary.add_skipped("Pre-crash internal skip notice")
            raise RuntimeError("Crash after add_skipped")

        monkeypatch.setattr("cloudsentinel.cli.S3PublicAccessBlockRule.evaluate", crash_after_skipped)

        report_file = tmp_path / "report_crash_after_skipped.json"
        ret = main(["scan", "--domain", "s3", "--output", "both", "--report-file", str(report_file)])
        assert ret == EXIT_PARTIAL_SCAN

        captured = capsys.readouterr()
        assert "Rule S3-001 crashed during evaluation: Crash after add_skipped" in captured.err

        with open(report_file, encoding="utf-8") as f:
            data = json.load(f)

        exec_summary = data["summary"]["execution"]
        assert exec_summary["status"] == "PARTIAL"
        assert exec_summary["total_checks"] == 3
        assert exec_summary["successful_checks"] == 2
        assert exec_summary["failed_checks"] == 1
        assert exec_summary["skipped_checks"] == 0  # Reverted: no phantom skipped check
        assert "SKIPPED: Pre-crash internal skip notice" in exec_summary["errors"]
        assert any("[S3-001] Evaluation error: Crash after add_skipped" in err for err in exec_summary["errors"])

    def test_rule_crash_after_error_append(
        self, monkeypatch, mock_identity, clean_s3_data, tmp_path, capsys
    ):
        """Rule appends error directly and crashes -> pre-crash error and crash error both preserved in summary."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, *a, **k: clean_s3_data)

        def crash_after_error_append(self, data, execution_summary=None):
            if execution_summary:
                execution_summary.errors.append("Pre-crash diagnostic notice")
            raise RuntimeError("Crash after error append")

        monkeypatch.setattr("cloudsentinel.cli.S3PublicAccessBlockRule.evaluate", crash_after_error_append)

        report_file = tmp_path / "report_crash_after_error.json"
        ret = main(["scan", "--domain", "s3", "--output", "both", "--report-file", str(report_file)])
        assert ret == EXIT_PARTIAL_SCAN

        captured = capsys.readouterr()
        assert "Rule S3-001 crashed during evaluation: Crash after error append" in captured.err

        with open(report_file, encoding="utf-8") as f:
            data = json.load(f)

        exec_summary = data["summary"]["execution"]
        assert exec_summary["status"] == "PARTIAL"
        assert exec_summary["total_checks"] == 3
        assert exec_summary["successful_checks"] == 2
        assert exec_summary["failed_checks"] == 1
        assert exec_summary["skipped_checks"] == 0
        assert "Pre-crash diagnostic notice" in exec_summary["errors"]
        assert any("[S3-001] Evaluation error: Crash after error append" in err for err in exec_summary["errors"])

    def test_subsequent_rules_execute_after_first_rule_crashes(
        self, monkeypatch, mock_identity, clean_s3_data, capsys
    ):
        """Subsequent rules in the domain still evaluate to completion when an earlier rule crashes."""
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, *a, **k: clean_s3_data)

        # Rule 1 crashes
        def crash_rule_1(self, data, execution_summary=None):
            raise RuntimeError("S3-001 crash")

        monkeypatch.setattr("cloudsentinel.cli.S3PublicAccessBlockRule.evaluate", crash_rule_1)

        # Spy on Rule 2 and Rule 3 evaluate calls
        orig_eval_2 = S3DefaultEncryptionRule.evaluate
        spy_eval_2 = MagicMock(side_effect=lambda data, *a, **k: orig_eval_2(self=S3DefaultEncryptionRule(), collected_data=data))
        monkeypatch.setattr("cloudsentinel.cli.S3DefaultEncryptionRule.evaluate", spy_eval_2)

        orig_eval_3 = S3SecureTransportRule.evaluate
        spy_eval_3 = MagicMock(side_effect=lambda data, *a, **k: orig_eval_3(self=S3SecureTransportRule(), collected_data=data))
        monkeypatch.setattr("cloudsentinel.cli.S3SecureTransportRule.evaluate", spy_eval_3)

        ret = main(["scan", "--domain", "s3"])
        assert ret == EXIT_PARTIAL_SCAN

        # Both subsequent rules must have executed
        assert spy_eval_2.called
        assert spy_eval_3.called

        captured = capsys.readouterr()
        assert "Checks Total : 3" in captured.out
        assert "Successful: 2" in captured.out
        assert "Failed: 1" in captured.out
        assert "Skipped: 0" in captured.out
