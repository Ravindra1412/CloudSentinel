"""
Unit tests for CloudSentinel Amazon S3 security rules (S3-001, S3-002, S3-003).

Verifies accurate cloud security logic, distinction between effective protection
and bucket-level CIS compliance, scan completeness reporting, and verified CIS v3.0.0 mappings.
"""

import pytest
from cloudsentinel.models.finding import Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.reporters.json_reporter import JsonReporter
from cloudsentinel.reporters.terminal import TerminalReporter
from cloudsentinel.rules.s3.s3_default_encryption import S3DefaultEncryptionRule
from cloudsentinel.rules.s3.s3_public_access_block import S3PublicAccessBlockRule
from cloudsentinel.rules.s3.s3_secure_transport import S3SecureTransportRule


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
