"""
Unit tests for CloudSentinel Amazon S3 security rules (S3-001, S3-002, S3-003).

Verifies accurate cloud security logic, distinction between effective protection
and bucket-level CIS compliance, scan completeness reporting, and verified CIS v3.0.0 mappings.
"""

import pytest
from cloudsentinel.cli import EXIT_PARTIAL_SCAN, EXIT_SUCCESS, main
from cloudsentinel.models.finding import Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.reporters.json_reporter import JsonReporter
from cloudsentinel.reporters.terminal import TerminalReporter
from cloudsentinel.rules.s3.s3_default_encryption import S3DefaultEncryptionRule
from cloudsentinel.rules.s3.s3_public_access_block import S3PublicAccessBlockRule
from cloudsentinel.rules.s3.s3_secure_transport import S3SecureTransportRule
from cloudsentinel.session import CallerIdentity, SessionManager


class TestS3PublicAccessBlockRule:
    """Tests for S3-001 Public Access Block rule across Scenarios A through E."""

    def test_scenario_a_both_account_and_bucket_fully_configured(self):
        """Scenario A: Account full and bucket full -> Effective: PROTECTED, CIS: COMPLIANT (0 findings)."""
        rule = S3PublicAccessBlockRule()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            },
            "buckets": [
                {
                    "name": "scenario-a-bucket",
                    "arn": "arn:aws:s3:::scenario-a-bucket",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        },
                    },
                }
            ],
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_scenario_b_account_full_bucket_missing_or_partial(self):
        """Scenario B: Account full, bucket missing -> Effective: PROTECTED, CIS: NON_COMPLIANT (1 LOW finding)."""
        rule = S3PublicAccessBlockRule()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            },
            "buckets": [
                {
                    "name": "scenario-b-bucket",
                    "arn": "arn:aws:s3:::scenario-b-bucket",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                }
            ],
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "S3-001"
        assert finding.title == "S3 Bucket Block Public Access Disabled at Bucket Level"
        assert finding.severity == Severity.LOW
        assert finding.cis_id == "CIS 2.1.4"
        assert finding.evidence["effective_protection"] == "PROTECTED"
        assert finding.evidence["bucket_level_cis_compliant"] is False
        assert finding.evidence["protection_source"] == "ACCOUNT_OVERRIDE"

    def test_scenario_b_account_full_bucket_partial(self):
        """Scenario B: Account full, bucket partial -> Effective: PROTECTED, CIS: NON_COMPLIANT (1 LOW finding)."""
        rule = S3PublicAccessBlockRule()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            },
            "buckets": [
                {
                    "name": "scenario-b-partial-bucket",
                    "arn": "arn:aws:s3:::scenario-b-partial-bucket",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": False,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": False,
                        },
                    },
                }
            ],
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.severity == Severity.LOW
        assert finding.evidence["effective_protection"] == "PROTECTED"
        assert finding.evidence["bucket_level_cis_compliant"] is False

    def test_scenario_c_account_missing_bucket_fully_configured(self):
        """Scenario C: Account unconfigured, bucket full -> Effective: PROTECTED, CIS: COMPLIANT (0 findings)."""
        rule = S3PublicAccessBlockRule()
        collected_data = {
            "account_level_public_access_block": {"status": "NOT_CONFIGURED", "config": None},
            "buckets": [
                {
                    "name": "scenario-c-bucket",
                    "arn": "arn:aws:s3:::scenario-c-bucket",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        },
                    },
                }
            ],
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_scenario_d_both_account_and_bucket_missing(self):
        """Scenario D: Account missing, bucket missing -> Wording states incomplete protection, avoids implying confirmed public exposure."""
        rule = S3PublicAccessBlockRule()
        collected_data = {
            "account_level_public_access_block": {"status": "NOT_CONFIGURED", "config": None},
            "buckets": [
                {
                    "name": "scenario-d-exposed-bucket",
                    "arn": "arn:aws:s3:::scenario-d-exposed-bucket",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                }
            ],
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "S3-001"
        assert finding.title == "Effective S3 Block Public Access Protection Incomplete"
        assert finding.severity == Severity.HIGH
        assert finding.cis_id == "CIS 2.1.4"
        assert finding.evidence["effective_protection"] == "UNPROTECTED"
        assert finding.evidence["bucket_level_cis_compliant"] is False
        assert finding.evidence["risk_type"] == "PREVENTIVE_CONTROL_GAP"
        assert len(finding.evidence["disabled_effective_settings"]) == 4

        # Wording validation: must state that missing settings do NOT independently prove public exposure
        details = finding.evidence["details"]
        assert "Effective Block Public Access protection is incomplete" in details
        assert "do not independently prove that the bucket is actively publicly accessible" in details

    def test_scenario_d_both_partial_with_unprotected_settings(self):
        """Scenario D: Account partial, bucket partial -> Identifies remaining disabled effective settings."""
        rule = S3PublicAccessBlockRule()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                },
            },
            "buckets": [
                {
                    "name": "scenario-d-partial-bucket",
                    "arn": "arn:aws:s3:::scenario-d-partial-bucket",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {
                            "BlockPublicAcls": False,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": False,
                            "RestrictPublicBuckets": False,
                        },
                    },
                }
            ],
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.severity == Severity.HIGH
        assert finding.evidence["effective_protection"] == "UNPROTECTED"
        assert finding.evidence["disabled_effective_settings"] == ["BlockPublicPolicy", "RestrictPublicBuckets"]

    def test_scenario_e_account_access_denied_bucket_fully_configured_preserves_limitation(self):
        """Scenario E1: Account AccessDenied, but bucket alone is fully configured -> 0 findings, limitation recorded."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()

        collected_data = {
            "account_level_public_access_block": {"status": "ACCESS_DENIED", "config": None},
            "buckets": [
                {
                    "name": "scenario-e1-protected-bucket",
                    "arn": "arn:aws:s3:::scenario-e1-protected-bucket",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {
                            "BlockPublicAcls": True,
                            "IgnorePublicAcls": True,
                            "BlockPublicPolicy": True,
                            "RestrictPublicBuckets": True,
                        },
                    },
                }
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        # Bucket settings alone establish full protection: no false exposure finding
        assert findings == []
        # Preserves evidence that account-level was not assessed
        assert len(summary.errors) == 1
        assert "Account-level Public Access Block was not assessed (AccessDenied)" in summary.errors[0]
        assert summary.status == ScanStatus.COMPLETE  # Bucket was fully protected

    def test_scenario_e_account_access_denied_bucket_incomplete_updates_scan_completeness(self):
        """Scenario E2: Account AccessDenied, bucket incomplete -> Effective: INDETERMINATE, scan marked PARTIAL."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary(total_checks=1, successful_checks=1)

        collected_data = {
            "account_level_public_access_block": {"status": "ACCESS_DENIED", "config": None},
            "buckets": [
                {
                    "name": "scenario-e2-indeterminate-bucket",
                    "arn": "arn:aws:s3:::scenario-e2-indeterminate-bucket",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                }
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "S3-001"
        assert finding.title == "S3 Public Access Block Effective Protection Indeterminate"
        assert finding.severity == Severity.MEDIUM
        assert finding.evidence["effective_protection"] == "INDETERMINATE"
        assert finding.evidence["bucket_level_cis_compliant"] is False
        assert "Account-level Public Access Block query returned AccessDenied" in finding.evidence["assessment_limitation"]

        # Verify scan completeness updated to PARTIAL
        assert summary.status == ScanStatus.PARTIAL
        assert summary.failed_checks == 1
        assert any("Account-level Public Access Block query returned AccessDenied" in err for err in summary.errors)

    def test_scenario_e2_partial_scan_with_findings_reporters_representation(self):
        """Verify that a partial scan with INDETERMINATE findings is accurately represented by Terminal and JSON reporters."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()

        collected_data = {
            "account_level_public_access_block": {"status": "ACCESS_DENIED", "config": None},
            "buckets": [
                {
                    "name": "audit-bucket",
                    "arn": "arn:aws:s3:::audit-bucket",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                }
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)

        # 1. Terminal Reporter representation
        terminal_reporter = TerminalReporter()
        term_report = terminal_reporter.generate_report(
            findings=findings,
            account_id="123456789012",
            execution_summary=summary,
        )
        assert "Scan Status  : PARTIAL (WARNING: Incomplete scan due to errors/skips)" in term_report
        assert "Checks Total : 1 | Successful: 0 | Failed: 1 | Skipped: 0" in term_report
        assert "S3 Public Access Block Effective Protection Indeterminate" in term_report
        assert "SCAN WARNINGS / ERRORS:" in term_report

        # 2. JSON Reporter representation
        json_reporter = JsonReporter()
        json_report = json_reporter.generate_report(
            findings=findings,
            account_id="123456789012",
            execution_summary=summary,
        )
        exec_data = json_report["summary"]["execution"]
        assert exec_data["status"] == "PARTIAL"
        assert exec_data["failed_checks"] == 1
        assert len(exec_data["errors"]) == 1
        assert "AccessDenied" in exec_data["errors"][0]

    def test_bucket_access_denied_does_not_produce_false_positive(self):
        """Verify AccessDenied on bucket PAB skips finding generation."""
        rule = S3PublicAccessBlockRule()
        collected_data = {
            "account_level_public_access_block": {"status": "NOT_CONFIGURED", "config": None},
            "buckets": [
                {
                    "name": "restricted-bucket",
                    "arn": "arn:aws:s3:::restricted-bucket",
                    "public_access_block": {"status": "ACCESS_DENIED", "config": None},
                }
            ],
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_one_fully_protected_bucket_summary_accounting(self):
        """Single fully protected bucket records exactly 1 check, 1 success, 0 failures, and COMPLETE status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
            },
            "buckets": [
                {
                    "name": "protected-bucket",
                    "arn": "arn:aws:s3:::protected-bucket",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                    },
                }
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert findings == []
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_five_fully_protected_buckets_summary_accounting(self):
        """Five fully protected buckets record exactly 1 check, 1 success, 0 failures, and COMPLETE status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
            },
            "buckets": [
                {
                    "name": f"protected-bucket-{i}",
                    "arn": f"arn:aws:s3:::protected-bucket-{i}",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                    },
                }
                for i in range(5)
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert findings == []
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_one_indeterminate_bucket_account_access_denied_summary_accounting(self):
        """Single indeterminate bucket records exactly 1 check, 0 successes, 1 failure, and PARTIAL status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {"status": "ACCESS_DENIED", "config": None},
            "buckets": [
                {
                    "name": "indeterminate-bucket-1",
                    "arn": "arn:aws:s3:::indeterminate-bucket-1",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                }
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert len(findings) == 1
        assert findings[0].rule_id == "S3-001"
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 1
        assert "indeterminate-bucket-1" in summary.errors[0]

    def test_three_indeterminate_buckets_account_access_denied_summary_accounting(self):
        """Three indeterminate buckets do not inflate counters: exactly 1 check, 1 failure, PARTIAL status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {"status": "ACCESS_DENIED", "config": None},
            "buckets": [
                {
                    "name": f"indeterminate-bucket-{i}",
                    "arn": f"arn:aws:s3:::indeterminate-bucket-{i}",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                }
                for i in range(3)
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert len(findings) == 3
        assert {f.rule_id for f in findings} == {"S3-001"}
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 3

    def test_twenty_indeterminate_buckets_account_access_denied_summary_accounting(self):
        """Twenty indeterminate buckets do not inflate counters: exactly 1 check, 1 failure, PARTIAL status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {"status": "ACCESS_DENIED", "config": None},
            "buckets": [
                {
                    "name": f"indeterminate-bucket-{i}",
                    "arn": f"arn:aws:s3:::indeterminate-bucket-{i}",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                }
                for i in range(20)
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert len(findings) == 20
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 20

    def test_mixed_protected_and_indeterminate_buckets_summary_accounting(self):
        """Mixed protected (Scenario E1) and indeterminate (Scenario E2) buckets record exactly 1 failed check."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {"status": "ACCESS_DENIED", "config": None},
            "buckets": [
                # 2 fully protected buckets (Scenario E1)
                {
                    "name": "protected-bucket-1",
                    "arn": "arn:aws:s3:::protected-bucket-1",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                    },
                },
                {
                    "name": "protected-bucket-2",
                    "arn": "arn:aws:s3:::protected-bucket-2",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                    },
                },
                # 3 indeterminate buckets (Scenario E2)
                {
                    "name": "indeterminate-bucket-1",
                    "arn": "arn:aws:s3:::indeterminate-bucket-1",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                },
                {
                    "name": "indeterminate-bucket-2",
                    "arn": "arn:aws:s3:::indeterminate-bucket-2",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                },
                {
                    "name": "indeterminate-bucket-3",
                    "arn": "arn:aws:s3:::indeterminate-bucket-3",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                },
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert len(findings) == 3
        assert {f.resource_id for f in findings} == {
            "arn:aws:s3:::indeterminate-bucket-1",
            "arn:aws:s3:::indeterminate-bucket-2",
            "arn:aws:s3:::indeterminate-bucket-3",
        }
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert len(summary.errors) == 5

    def test_scenario_e1_cli_invocation_successful_check_accounting(self, monkeypatch):
        """Scenario E1 evaluated through CLI reports 1 check, 1 success, 0 failures, and returns EXIT_SUCCESS."""
        mock_identity = CallerIdentity(
            account_id="123456789012",
            arn="arn:aws:iam::123456789012:user/scanner",
            user_id="AIDAEXAMPLE",
        )
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)

        clean_e1_data = {
            "account_level_public_access_block": {"status": "ACCESS_DENIED", "config": None},
            "buckets": [
                {
                    "name": "compliant-bucket-1",
                    "arn": "arn:aws:s3:::compliant-bucket-1",
                    "public_access_block": {
                        "status": "CONFIGURED",
                        "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
                    },
                    "encryption": {"status": "CONFIGURED", "rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": ["arn:aws:s3:::compliant-bucket-1", "arn:aws:s3:::compliant-bucket-1/*"],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ]
                        },
                    },
                }
            ],
            "errors": [],
        }
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, account_id=None: clean_e1_data)

        ret = main(["scan", "--domain", "s3", "--output", "json"])
        assert ret == EXIT_SUCCESS

    def test_scenario_e2_cli_invocation_partial_scan_accounting(self, monkeypatch):
        """Scenario E2 evaluated through CLI reports exactly 1 failed check, PARTIAL status, and returns EXIT_PARTIAL_SCAN."""
        mock_identity = CallerIdentity(
            account_id="123456789012",
            arn="arn:aws:iam::123456789012:user/scanner",
            user_id="AIDAEXAMPLE",
        )
        monkeypatch.setattr(SessionManager, "verify_caller_identity", lambda self, *a, **k: mock_identity)

        e2_data = {
            "account_level_public_access_block": {"status": "ACCESS_DENIED", "config": None},
            "buckets": [
                {
                    "name": f"indeterminate-bucket-{i}",
                    "arn": f"arn:aws:s3:::indeterminate-bucket-{i}",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                    "encryption": {"status": "CONFIGURED", "rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [f"arn:aws:s3:::indeterminate-bucket-{i}", f"arn:aws:s3:::indeterminate-bucket-{i}/*"],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ]
                        },
                    },
                }
                for i in range(3)
            ],
            "errors": [],
        }
        monkeypatch.setattr("cloudsentinel.cli.S3Collector.collect", lambda self, account_id=None: e2_data)

        ret = main(["scan", "--domain", "s3", "--output", "json"])
        assert ret == EXIT_PARTIAL_SCAN

    def test_valid_empty_bucket_inventory_summary_accounting(self):
        """Valid empty bucket inventory records exactly 1 check, 1 success, 0 failures, and COMPLETE status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
            },
            "buckets": [],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert findings == []
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.COMPLETE

    def test_malformed_buckets_none_summary_accounting(self):
        """buckets=None records 1 check, 1 failure, PARTIAL status, and diagnostic without crashing."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
            },
            "buckets": None,
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert findings == []
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("Bucket list metadata is missing or malformed" in err for err in summary.errors)

    def test_malformed_account_level_pab_none_summary_accounting(self):
        """account_level_public_access_block=None records 1 check, 1 failure, PARTIAL status, and diagnostic."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": None,
            "buckets": [],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert findings == []
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("Account-level Public Access Block metadata is missing or malformed" in err for err in summary.errors)

    def test_malformed_account_level_pab_non_dict_summary_accounting(self):
        """Non-dictionary account-level PAB data records 1 check, 1 failure, and PARTIAL status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": "invalid_string_instead_of_dict",
            "buckets": [],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert findings == []
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("Account-level Public Access Block metadata is missing or malformed" in err for err in summary.errors)

    def test_malformed_bucket_entries_summary_accounting(self):
        """Non-dictionary bucket entries are handled safely, recording 1 check, 1 failure, and PARTIAL status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
            },
            "buckets": [None, "invalid_string", 42],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert findings == []
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("Bucket metadata entry is malformed" in err for err in summary.errors)

    def test_malformed_bucket_pab_data_summary_accounting(self):
        """Bucket PAB data that is None records 1 check, 1 failure, and PARTIAL status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {
                "status": "CONFIGURED",
                "config": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
            },
            "buckets": [
                {
                    "name": "malformed-pab-bucket",
                    "arn": "arn:aws:s3:::malformed-pab-bucket",
                    "public_access_block": None,
                }
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert findings == []
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.PARTIAL
        assert any("Public Access Block data for bucket 'malformed-pab-bucket' is missing or malformed" in err for err in summary.errors)

    def test_findings_alone_do_not_mark_scan_partial(self):
        """Scenario D evaluation with multiple unprotected findings records 1 check, 1 success, and COMPLETE status."""
        rule = S3PublicAccessBlockRule()
        summary = ExecutionSummary()
        collected_data = {
            "account_level_public_access_block": {"status": "NOT_CONFIGURED", "config": None},
            "buckets": [
                {
                    "name": "unprotected-bucket-1",
                    "arn": "arn:aws:s3:::unprotected-bucket-1",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                },
                {
                    "name": "unprotected-bucket-2",
                    "arn": "arn:aws:s3:::unprotected-bucket-2",
                    "public_access_block": {"status": "NOT_CONFIGURED", "config": None},
                },
            ],
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)
        assert len(findings) == 2
        assert {f.rule_id for f in findings} == {"S3-001"}
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.COMPLETE


class TestS3DefaultEncryptionRule:
    """Tests for S3-002 Explicit Default Server-Side Encryption rule."""

    def test_explicit_aes256_encryption_compliant(self):
        """Verify compliant when explicit SSE-S3 AES256 default encryption is configured."""
        rule = S3DefaultEncryptionRule()
        assert rule.cis_id is None

        collected_data = {
            "buckets": [
                {
                    "name": "encrypted-aes256",
                    "arn": "arn:aws:s3:::encrypted-aes256",
                    "encryption": {
                        "status": "CONFIGURED",
                        "rules": [
                            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
                        ],
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_explicit_kms_encryption_compliant(self):
        """Verify compliant when explicit SSE-KMS default encryption is configured."""
        rule = S3DefaultEncryptionRule()
        collected_data = {
            "buckets": [
                {
                    "name": "encrypted-kms",
                    "arn": "arn:aws:s3:::encrypted-kms",
                    "encryption": {
                        "status": "CONFIGURED",
                        "rules": [
                            {
                                "ApplyServerSideEncryptionByDefault": {
                                    "SSEAlgorithm": "aws:kms",
                                    "KMSMasterKeyID": "arn:aws:kms:us-east-1:123:key/abc",
                                }
                            }
                        ],
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_missing_explicit_encryption_generates_low_severity_finding(self):
        """Verify finding generated with LOW severity and automatic encryption context when explicit config is absent."""
        rule = S3DefaultEncryptionRule()
        collected_data = {
            "buckets": [
                {
                    "name": "bucket-without-explicit-encryption",
                    "arn": "arn:aws:s3:::bucket-without-explicit-encryption",
                    "encryption": {"status": "NOT_CONFIGURED", "rules": None},
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "S3-002"
        assert finding.title == "S3 Bucket Default Encryption Not Explicitly Configured"
        assert finding.severity == Severity.LOW
        assert finding.cis_id is None
        assert finding.evidence["explicit_encryption_configured"] is False
        assert "New uploads automatically receive SSE-S3 encryption from AWS since January 5, 2023" in finding.evidence["automatic_encryption_note"]

    def test_encryption_access_denied_skips_finding(self):
        """Verify AccessDenied on encryption does not produce false-positive finding."""
        rule = S3DefaultEncryptionRule()
        collected_data = {
            "buckets": [
                {
                    "name": "restricted-enc-bucket",
                    "arn": "arn:aws:s3:::restricted-enc-bucket",
                    "encryption": {"status": "ACCESS_DENIED", "rules": None},
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []


class TestS3SecureTransportRule:
    """Tests for S3-003 Secure Transport (HTTPS) enforcement rule."""

    def test_compliant_bucket_with_explicit_deny(self):
        """Verify compliant when policy contains explicit Deny on aws:SecureTransport == false."""
        rule = S3SecureTransportRule()
        assert rule.cis_id == "CIS 2.1.1"

        collected_data = {
            "buckets": [
                {
                    "name": "https-enforced-bucket",
                    "arn": "arn:aws:s3:::https-enforced-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::https-enforced-bucket",
                                        "arn:aws:s3:::https-enforced-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_missing_bucket_policy_generates_medium_finding(self):
        """Verify finding generated with accurate policy-enforcement wording when bucket policy is absent."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "no-policy-bucket",
                    "arn": "arn:aws:s3:::no-policy-bucket",
                    "policy": {"status": "NOT_CONFIGURED", "document": None},
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.rule_id == "S3-003"
        assert finding.title == "S3 Bucket Policy Does Not Enforce Secure Transport (HTTPS)"
        assert finding.severity == Severity.MEDIUM
        assert finding.cis_id == "CIS 2.1.1"
        assert finding.evidence["policy_present"] is False
        assert finding.evidence["enforces_secure_transport_in_policy"] is False
        assert "No bucket policy was found on this bucket" in finding.evidence["details"]

    def test_policy_present_without_deny_generates_finding(self):
        """Verify finding generated when policy exists but lacks Deny on aws:SecureTransport."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "allow-only-policy-bucket",
                    "arn": "arn:aws:s3:::allow-only-policy-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": {"AWS": "arn:aws:iam::123:root"},
                                    "Action": "s3:GetObject",
                                    "Resource": "arn:aws:s3:::allow-only-policy-bucket/*",
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        finding = findings[0]
        assert finding.evidence["policy_present"] is True
        assert finding.evidence["enforces_secure_transport_in_policy"] is False

    def test_policy_access_denied_skips_finding(self):
        """Verify AccessDenied on policy does not emit false positive finding."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "restricted-policy-bucket",
                    "arn": "arn:aws:s3:::restricted-policy-bucket",
                    "policy": {"status": "ACCESS_DENIED", "document": None},
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_deny_put_object_only_rejected(self):
        """Action: s3:PutObject only does not cover read or management requests and is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "put-only-bucket",
                    "arn": "arn:aws:s3:::put-only-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:PutObject",
                                    "Resource": [
                                        "arn:aws:s3:::put-only-bucket",
                                        "arn:aws:s3:::put-only-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].rule_id == "S3-003"
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_get_object_only_rejected(self):
        """Action: s3:GetObject only does not cover write or management requests and is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "get-only-bucket",
                    "arn": "arn:aws:s3:::get-only-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": [
                                        "arn:aws:s3:::get-only-bucket",
                                        "arn:aws:s3:::get-only-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_both_get_and_put_object_rejected(self):
        """Action covering only s3:GetObject and s3:PutObject is incomplete and rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "get-put-bucket",
                    "arn": "arn:aws:s3:::get-put-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": ["s3:GetObject", "s3:PutObject"],
                                    "Resource": [
                                        "arn:aws:s3:::get-put-bucket",
                                        "arn:aws:s3:::get-put-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_unrelated_s3_action_rejected(self):
        """Unrelated S3 action (e.g. s3:GetBucketLocation) is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "unrelated-action-bucket",
                    "arn": "arn:aws:s3:::unrelated-action-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:GetBucketLocation",
                                    "Resource": [
                                        "arn:aws:s3:::unrelated-action-bucket",
                                        "arn:aws:s3:::unrelated-action-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_foreign_bucket_resource_rejected(self):
        """Resource scoped to a foreign bucket does not protect target bucket objects and is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "target-bucket",
                    "arn": "arn:aws:s3:::target-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::foreign-bucket",
                                        "arn:aws:s3:::foreign-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_bucket_root_only_resource_rejected(self):
        """Bucket root ARN without /* does not cover object operations and is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "root-only-bucket",
                    "arn": "arn:aws:s3:::root-only-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": "arn:aws:s3:::root-only-bucket",
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_object_arn_alone_rejected(self):
        """Resource with object ARN alone lacks bucket-level coverage and is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "object-arn-alone-bucket",
                    "arn": "arn:aws:s3:::object-arn-alone-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": "arn:aws:s3:::object-arn-alone-bucket/*",
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_restricted_subprefix_resource_rejected(self):
        """Subprefix resource (e.g. bucket/prefix/*) does not cover all objects and is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "subprefix-bucket",
                    "arn": "arn:aws:s3:::subprefix-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::subprefix-bucket",
                                        "arn:aws:s3:::subprefix-bucket/restricted/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_both_bucket_and_object_arns_accepted(self):
        """Resource list containing BOTH exact bucket ARN and object ARN is compliant."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "both-arns-bucket",
                    "arn": "arn:aws:s3:::both-arns-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::both-arns-bucket",
                                        "arn:aws:s3:::both-arns-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_deny_global_wildcard_action_with_both_arns_accepted(self):
        """Action: '*' with both bucket and object ARNs is compliant."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "global-action-bucket",
                    "arn": "arn:aws:s3:::global-action-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "*",
                                    "Resource": [
                                        "arn:aws:s3:::global-action-bucket",
                                        "arn:aws:s3:::global-action-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_deny_wildcard_resource_accepted(self):
        """Resource: '*' covers all bucket and object resources and is accepted."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "wildcard-res-bucket",
                    "arn": "arn:aws:s3:::wildcard-res-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": "*",
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_deny_restricted_iam_principal_rejected(self):
        """Restricted IAM principal does not enforce HTTPS for all callers and is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "restricted-principal-bucket",
                    "arn": "arn:aws:s3:::restricted-principal-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::restricted-principal-bucket",
                                        "arn:aws:s3:::restricted-principal-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_wildcard_principal_accepted(self):
        """Wildcard principal in string and dict/list forms is accepted."""
        rule = S3SecureTransportRule()
        for principal in ["*", {"AWS": "*"}, {"AWS": ["*"]}, ["*"]]:
            collected_data = {
                "buckets": [
                    {
                        "name": "wildcard-principal-bucket",
                        "arn": "arn:aws:s3:::wildcard-principal-bucket",
                        "policy": {
                            "status": "CONFIGURED",
                            "document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Deny",
                                        "Principal": principal,
                                        "Action": "s3:*",
                                        "Resource": [
                                            "arn:aws:s3:::wildcard-principal-bucket",
                                            "arn:aws:s3:::wildcard-principal-bucket/*",
                                        ],
                                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                    }
                                ],
                            },
                        },
                    }
                ]
            }
            findings = rule.evaluate(collected_data)
            assert findings == [], f"Failed for principal {principal}"

    def test_deny_source_ip_narrowing_condition_rejected(self):
        """Deny statement with source IP narrowing allows bypass from other IPs and is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "ip-restricted-bucket",
                    "arn": "arn:aws:s3:::ip-restricted-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::ip-restricted-bucket",
                                        "arn:aws:s3:::ip-restricted-bucket/*",
                                    ],
                                    "Condition": {
                                        "Bool": {"aws:SecureTransport": "false"},
                                        "IpAddress": {"aws:SourceIp": "192.0.2.0/24"},
                                    },
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_additional_condition_operator_or_key_rejected(self):
        """Additional condition operators or keys within Bool narrow the Deny and are rejected."""
        rule = S3SecureTransportRule()
        # Subcase A: Extra key in Bool
        collected_data_a = {
            "buckets": [
                {
                    "name": "extra-key-bucket",
                    "arn": "arn:aws:s3:::extra-key-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::extra-key-bucket",
                                        "arn:aws:s3:::extra-key-bucket/*",
                                    ],
                                    "Condition": {
                                        "Bool": {
                                            "aws:SecureTransport": "false",
                                            "aws:MultiFactorAuthPresent": "true",
                                        }
                                    },
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings_a = rule.evaluate(collected_data_a)
        assert len(findings_a) == 1

        # Subcase B: Extra condition operator
        collected_data_b = {
            "buckets": [
                {
                    "name": "extra-op-bucket",
                    "arn": "arn:aws:s3:::extra-op-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::extra-op-bucket",
                                        "arn:aws:s3:::extra-op-bucket/*",
                                    ],
                                    "Condition": {
                                        "Bool": {"aws:SecureTransport": "false"},
                                        "StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"},
                                    },
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings_b = rule.evaluate(collected_data_b)
        assert len(findings_b) == 1

    def test_deny_bool_if_exists_accepted(self):
        """BoolIfExists operator with false is accepted."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "bool-if-exists-bucket",
                    "arn": "arn:aws:s3:::bool-if-exists-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::bool-if-exists-bucket",
                                        "arn:aws:s3:::bool-if-exists-bucket/*",
                                    ],
                                    "Condition": {"BoolIfExists": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_deny_bool_with_boolean_false_accepted(self):
        """Bool with native Boolean False is accepted."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "bool-native-false-bucket",
                    "arn": "arn:aws:s3:::bool-native-false-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::bool-native-false-bucket",
                                        "arn:aws:s3:::bool-native-false-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": False}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_deny_bool_with_string_false_accepted(self):
        """Bool with case-insensitive string 'false' is accepted."""
        rule = S3SecureTransportRule()
        for false_str in ["false", "False", "FALSE"]:
            collected_data = {
                "buckets": [
                    {
                        "name": "string-false-bucket",
                        "arn": "arn:aws:s3:::string-false-bucket",
                        "policy": {
                            "status": "CONFIGURED",
                            "document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Deny",
                                        "Principal": "*",
                                        "Action": "s3:*",
                                        "Resource": [
                                            "arn:aws:s3:::string-false-bucket",
                                            "arn:aws:s3:::string-false-bucket/*",
                                        ],
                                        "Condition": {"Bool": {"aws:SecureTransport": false_str}},
                                    }
                                ],
                            },
                        },
                    }
                ]
            }
            findings = rule.evaluate(collected_data)
            assert findings == [], f"Failed for string: {false_str}"

    def test_deny_secure_transport_true_rejected(self):
        """aws:SecureTransport set to true/True is rejected."""
        rule = S3SecureTransportRule()
        for true_val in [True, "true", "True", "TRUE"]:
            collected_data = {
                "buckets": [
                    {
                        "name": "true-val-bucket",
                        "arn": "arn:aws:s3:::true-val-bucket",
                        "policy": {
                            "status": "CONFIGURED",
                            "document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Deny",
                                        "Principal": "*",
                                        "Action": "s3:*",
                                        "Resource": [
                                            "arn:aws:s3:::true-val-bucket",
                                            "arn:aws:s3:::true-val-bucket/*",
                                        ],
                                        "Condition": {"Bool": {"aws:SecureTransport": true_val}},
                                    }
                                ],
                            },
                        },
                    }
                ]
            }
            findings = rule.evaluate(collected_data)
            assert len(findings) == 1, f"Failed to reject true value: {true_val}"

    def test_multiple_statements_one_incomplete_and_one_complete_accepted(self):
        """Multiple statements where one is complete and one is incomplete are accepted."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "multi-stmt-compliant-bucket",
                    "arn": "arn:aws:s3:::multi-stmt-compliant-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": [
                                        "arn:aws:s3:::multi-stmt-compliant-bucket",
                                        "arn:aws:s3:::multi-stmt-compliant-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                },
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::multi-stmt-compliant-bucket",
                                        "arn:aws:s3:::multi-stmt-compliant-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                },
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_multiple_incomplete_statements_do_not_combine(self):
        """Separate incomplete statements must not combine into compliance."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "multi-incomplete-bucket",
                    "arn": "arn:aws:s3:::multi-incomplete-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": [
                                        "arn:aws:s3:::multi-incomplete-bucket",
                                        "arn:aws:s3:::multi-incomplete-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                },
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:PutObject",
                                    "Resource": [
                                        "arn:aws:s3:::multi-incomplete-bucket",
                                        "arn:aws:s3:::multi-incomplete-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                },
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_document_none_no_crash_generates_finding(self):
        """document=None with status CONFIGURED does not crash and emits finding."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "none-doc-bucket",
                    "arn": "arn:aws:s3:::none-doc-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": None,
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_missing_or_malformed_statement_no_crash(self):
        """Missing or malformed Statement structures do not crash and handle single dict safely."""
        rule = S3SecureTransportRule()

        # Subcase A: Missing Statement key
        data_a = {
            "buckets": [
                {
                    "name": "no-stmt-bucket",
                    "arn": "arn:aws:s3:::no-stmt-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {"Version": "2012-10-17"},
                    },
                }
            ]
        }
        assert len(rule.evaluate(data_a)) == 1

        # Subcase B: Statement is invalid non-list/non-dict type
        data_b = {
            "buckets": [
                {
                    "name": "invalid-stmt-bucket",
                    "arn": "arn:aws:s3:::invalid-stmt-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {"Statement": "invalid_string"},
                    },
                }
            ]
        }
        assert len(rule.evaluate(data_b)) == 1

        # Subcase C: Statement list with non-dict elements
        data_c = {
            "buckets": [
                {
                    "name": "non-dict-elements-bucket",
                    "arn": "arn:aws:s3:::non-dict-elements-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {"Statement": [None, 42, "string"]},
                    },
                }
            ]
        }
        assert len(rule.evaluate(data_c)) == 1

        # Subcase D: Statement is a single dict (valid JSON IAM format) and fully compliant
        data_d = {
            "buckets": [
                {
                    "name": "single-dict-stmt-bucket",
                    "arn": "arn:aws:s3:::single-dict-stmt-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": {
                                "Effect": "Deny",
                                "Principal": "*",
                                "Action": "s3:*",
                                "Resource": [
                                    "arn:aws:s3:::single-dict-stmt-bucket",
                                    "arn:aws:s3:::single-dict-stmt-bucket/*",
                                ],
                                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                            },
                        },
                    },
                }
            ]
        }
        assert rule.evaluate(data_d) == []

    def test_policy_access_denied_updates_execution_summary_partial(self):
        """ACCESS_DENIED policy retrieval marks PARTIAL status, failed_checks=1, and emits 0 findings."""
        rule = S3SecureTransportRule()
        summary = ExecutionSummary()
        collected_data = {
            "buckets": [
                {
                    "name": "access-denied-bucket",
                    "arn": "arn:aws:s3:::access-denied-bucket",
                    "policy": {"status": "ACCESS_DENIED", "document": None},
                }
            ]
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert any("ACCESS_DENIED" in err for err in summary.errors)

    def test_policy_error_updates_execution_summary_partial(self):
        """ERROR policy retrieval marks PARTIAL status, failed_checks=1, and emits 0 findings."""
        rule = S3SecureTransportRule()
        summary = ExecutionSummary()
        collected_data = {
            "buckets": [
                {
                    "name": "error-policy-bucket",
                    "arn": "arn:aws:s3:::error-policy-bucket",
                    "policy": {"status": "ERROR", "document": None},
                }
            ]
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert any("ERROR" in err for err in summary.errors)

    def test_completed_noncompliant_evaluation_status_complete(self):
        """Completed evaluation with noncompliant findings retains COMPLETE status and successful_checks=1."""
        rule = S3SecureTransportRule()
        summary = ExecutionSummary()
        collected_data = {
            "buckets": [
                {
                    "name": "noncompliant-bucket",
                    "arn": "arn:aws:s3:::noncompliant-bucket",
                    "policy": {"status": "NOT_CONFIGURED", "document": None},
                }
            ]
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)

        assert len(findings) == 1
        assert findings[0].rule_id == "S3-003"
        assert summary.status == ScanStatus.COMPLETE
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.errors == []

    def test_multiple_buckets_no_duplicate_counter_increments(self):
        """Multiple buckets evaluated in a single rule execution do not inflate check counters."""
        rule = S3SecureTransportRule()
        summary = ExecutionSummary()
        collected_data = {
            "buckets": [
                # Bucket 1: Compliant
                {
                    "name": "bucket-one-compliant",
                    "arn": "arn:aws:s3:::bucket-one-compliant",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::bucket-one-compliant",
                                        "arn:aws:s3:::bucket-one-compliant/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ]
                        },
                    },
                },
                # Bucket 2: Missing policy
                {
                    "name": "bucket-two-missing",
                    "arn": "arn:aws:s3:::bucket-two-missing",
                    "policy": {"status": "NOT_CONFIGURED", "document": None},
                },
                # Bucket 3: Allow-only policy
                {
                    "name": "bucket-three-allow-only",
                    "arn": "arn:aws:s3:::bucket-three-allow-only",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Principal": "*",
                                    "Action": "s3:GetObject",
                                    "Resource": "arn:aws:s3:::bucket-three-allow-only/*",
                                }
                            ]
                        },
                    },
                },
            ]
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)

        assert len(findings) == 2
        assert {f.resource_id for f in findings} == {
            "arn:aws:s3:::bucket-two-missing",
            "arn:aws:s3:::bucket-three-allow-only",
        }
        assert summary.total_checks == 1
        assert summary.successful_checks == 1
        assert summary.failed_checks == 0
        assert summary.skipped_checks == 0
        assert summary.status == ScanStatus.COMPLETE
        assert summary.errors == []

    def test_multiple_buckets_with_operational_error_updates_summary_cleanly(self):
        """Multiple buckets where one encountered ACCESS_DENIED records PARTIAL scan status without inflating counters."""
        rule = S3SecureTransportRule()
        summary = ExecutionSummary()
        collected_data = {
            "buckets": [
                # Bucket 1: Compliant
                {
                    "name": "bucket-one-compliant",
                    "arn": "arn:aws:s3:::bucket-one-compliant",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::bucket-one-compliant",
                                        "arn:aws:s3:::bucket-one-compliant/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ]
                        },
                    },
                },
                # Bucket 2: Access denied
                {
                    "name": "bucket-two-denied",
                    "arn": "arn:aws:s3:::bucket-two-denied",
                    "policy": {"status": "ACCESS_DENIED", "document": None},
                },
            ]
        }
        findings = rule.evaluate(collected_data, execution_summary=summary)

        assert findings == []
        assert summary.status == ScanStatus.PARTIAL
        assert summary.total_checks == 1
        assert summary.successful_checks == 0
        assert summary.failed_checks == 1
        assert summary.skipped_checks == 0
        assert len(summary.errors) == 1
        assert "bucket-two-denied" in summary.errors[0]

    def test_deny_action_malformed_with_none_rejected(self):
        """Action list containing None alongside a wildcard is rejected as malformed."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "action-none-bucket",
                    "arn": "arn:aws:s3:::action-none-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": ["s3:*", None],
                                    "Resource": [
                                        "arn:aws:s3:::action-none-bucket",
                                        "arn:aws:s3:::action-none-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_action_malformed_with_integer_rejected(self):
        """Action list containing an integer alongside a wildcard is rejected as malformed."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "action-int-bucket",
                    "arn": "arn:aws:s3:::action-int-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": ["s3:*", 123],
                                    "Resource": [
                                        "arn:aws:s3:::action-int-bucket",
                                        "arn:aws:s3:::action-int-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_action_malformed_with_dict_rejected(self):
        """Action list containing a dict alongside a wildcard is rejected as malformed."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "action-dict-bucket",
                    "arn": "arn:aws:s3:::action-dict-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": ["s3:*", {}],
                                    "Resource": [
                                        "arn:aws:s3:::action-dict-bucket",
                                        "arn:aws:s3:::action-dict-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_action_malformed_wildcard_with_none_rejected(self):
        """Action list containing '*' and None is rejected as malformed."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "action-wildcard-none-bucket",
                    "arn": "arn:aws:s3:::action-wildcard-none-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": ["*", None],
                                    "Resource": [
                                        "arn:aws:s3:::action-wildcard-none-bucket",
                                        "arn:aws:s3:::action-wildcard-none-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_action_malformed_whitespace_element_rejected(self):
        """Action list containing whitespace-only string element is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "action-whitespace-bucket",
                    "arn": "arn:aws:s3:::action-whitespace-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": ["s3:*", " "],
                                    "Resource": [
                                        "arn:aws:s3:::action-whitespace-bucket",
                                        "arn:aws:s3:::action-whitespace-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_action_empty_list_rejected(self):
        """Empty Action list is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "action-empty-list-bucket",
                    "arn": "arn:aws:s3:::action-empty-list-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": [],
                                    "Resource": [
                                        "arn:aws:s3:::action-empty-list-bucket",
                                        "arn:aws:s3:::action-empty-list-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_action_empty_or_whitespace_string_rejected(self):
        """Empty or whitespace-only Action strings are rejected."""
        rule = S3SecureTransportRule()
        for empty_action in ["", "   "]:
            collected_data = {
                "buckets": [
                    {
                        "name": "action-empty-str-bucket",
                        "arn": "arn:aws:s3:::action-empty-str-bucket",
                        "policy": {
                            "status": "CONFIGURED",
                            "document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Deny",
                                        "Principal": "*",
                                        "Action": empty_action,
                                        "Resource": [
                                            "arn:aws:s3:::action-empty-str-bucket",
                                            "arn:aws:s3:::action-empty-str-bucket/*",
                                        ],
                                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                    }
                                ],
                            },
                        },
                    }
                ]
            }
            findings = rule.evaluate(collected_data)
            assert len(findings) == 1
            assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_action_valid_list_with_wildcard_and_specific_action_accepted(self):
        """Action list containing wildcard 's3:*' alongside specific actions is compliant."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "action-valid-multi-bucket",
                    "arn": "arn:aws:s3:::action-valid-multi-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": ["s3:*", "s3:GetObject"],
                                    "Resource": [
                                        "arn:aws:s3:::action-valid-multi-bucket",
                                        "arn:aws:s3:::action-valid-multi-bucket/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []

    def test_deny_resource_malformed_with_none_rejected(self):
        """Resource list containing None alongside valid bucket ARNs is rejected as malformed."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "res-none-bucket",
                    "arn": "arn:aws:s3:::res-none-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::res-none-bucket",
                                        "arn:aws:s3:::res-none-bucket/*",
                                        None,
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_resource_malformed_with_integer_rejected(self):
        """Resource list containing an integer alongside valid bucket ARNs is rejected as malformed."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "res-int-bucket",
                    "arn": "arn:aws:s3:::res-int-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::res-int-bucket",
                                        "arn:aws:s3:::res-int-bucket/*",
                                        123,
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_resource_malformed_with_dict_rejected(self):
        """Resource list containing a dict alongside valid bucket ARNs is rejected as malformed."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "res-dict-bucket",
                    "arn": "arn:aws:s3:::res-dict-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::res-dict-bucket",
                                        "arn:aws:s3:::res-dict-bucket/*",
                                        {},
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_resource_malformed_wildcard_with_none_rejected(self):
        """Resource list containing wildcard '*' and None is rejected as malformed."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "res-wildcard-none-bucket",
                    "arn": "arn:aws:s3:::res-wildcard-none-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": ["*", None],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_resource_malformed_whitespace_element_rejected(self):
        """Resource list containing whitespace-only string element is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "res-whitespace-bucket",
                    "arn": "arn:aws:s3:::res-whitespace-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": ["arn:aws:s3:::res-whitespace-bucket", " "],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_resource_empty_list_rejected(self):
        """Empty Resource list is rejected."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "res-empty-list-bucket",
                    "arn": "arn:aws:s3:::res-empty-list-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert len(findings) == 1
        assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_resource_empty_or_whitespace_string_rejected(self):
        """Empty or whitespace-only Resource strings are rejected."""
        rule = S3SecureTransportRule()
        for empty_res in ["", "   "]:
            collected_data = {
                "buckets": [
                    {
                        "name": "res-empty-str-bucket",
                        "arn": "arn:aws:s3:::res-empty-str-bucket",
                        "policy": {
                            "status": "CONFIGURED",
                            "document": {
                                "Version": "2012-10-17",
                                "Statement": [
                                    {
                                        "Effect": "Deny",
                                        "Principal": "*",
                                        "Action": "s3:*",
                                        "Resource": empty_res,
                                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                    }
                                ],
                            },
                        },
                    }
                ]
            }
            findings = rule.evaluate(collected_data)
            assert len(findings) == 1
            assert findings[0].evidence["enforces_secure_transport_in_policy"] is False

    def test_deny_resource_valid_list_with_both_arns_and_extra_accepted(self):
        """Resource list containing both bucket and object ARNs plus an extra ARN is compliant."""
        rule = S3SecureTransportRule()
        collected_data = {
            "buckets": [
                {
                    "name": "res-valid-multi-bucket",
                    "arn": "arn:aws:s3:::res-valid-multi-bucket",
                    "policy": {
                        "status": "CONFIGURED",
                        "document": {
                            "Version": "2012-10-17",
                            "Statement": [
                                {
                                    "Effect": "Deny",
                                    "Principal": "*",
                                    "Action": "s3:*",
                                    "Resource": [
                                        "arn:aws:s3:::res-valid-multi-bucket",
                                        "arn:aws:s3:::res-valid-multi-bucket/*",
                                        "arn:aws:s3:::res-valid-multi-bucket/extra/*",
                                    ],
                                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                                }
                            ],
                        },
                    },
                }
            ]
        }
        findings = rule.evaluate(collected_data)
        assert findings == []
