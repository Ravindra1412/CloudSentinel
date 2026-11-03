"""
Command-Line Interface (CLI) and Scan Orchestrator for CloudSentinel.

Provides argument parsing, domain validation, execution controls, and
end-to-end scan orchestration for CloudSentinel AWS Cloud Security Posture Analyzer.

Execution Flow:
    CLI -> SessionManager -> Authentication -> ExecutionSummary ->
    Collectors -> Security Rules -> Findings -> Reporters -> Exit Code.

Exit Code Specification:
    0 (EXIT_SUCCESS): Successful complete scan without fail-on-findings trigger,
                      or successful --help/--version invocation.
    1 (EXIT_SECURITY_FINDINGS): Complete scan with >= 1 findings and --fail-on-findings set.
    2 (EXIT_PARTIAL_SCAN): Scan completed with ScanStatus.PARTIAL (degraded coverage).
                          Takes precedence over security findings exit code.
    3 (EXIT_AUTH_ERROR): AWS authentication or STS caller verification failure.
    4 (EXIT_INVALID_ARGS): Invalid CLI arguments, unknown flags, or validation failure.
    5 (EXIT_RUNTIME_ERROR): Fatal runtime or report-file I/O error.

Copyright (c) 2026 Ravindra Swami. All rights reserved.
"""

from __future__ import annotations

import argparse
import inspect
import sys
from typing import Any, Sequence

from cloudsentinel import __version__
from cloudsentinel.collectors.base import BaseCollector, CollectorError, CollectorPermissionError
from cloudsentinel.collectors.cloudtrail import CloudTrailCollector
from cloudsentinel.collectors.iam import IAMCollector
from cloudsentinel.collectors.network import NetworkCollector
from cloudsentinel.collectors.s3 import S3Collector
from cloudsentinel.models.finding import Finding, Severity
from cloudsentinel.models.summary import ExecutionSummary, ScanStatus
from cloudsentinel.reporters.json_reporter import JsonReporter, ReportFileError
from cloudsentinel.reporters.terminal import TerminalReporter
from cloudsentinel.rules.base import BaseRule
from cloudsentinel.rules.cloudtrail import (
    CloudTrailCloudWatchRule,
    CloudTrailKMSEncryptionRule,
    CloudTrailLogValidationRule,
    CloudTrailMultiRegionRule,
)
from cloudsentinel.rules.iam import (
    IAMAdminAccessRule,
    IAMRootAccessKeyRule,
    IAMRootMFARule,
    IAMUserGroupPermissionsRule,
)
from cloudsentinel.rules.network import (
    NetworkAllTrafficRule,
    NetworkBroadNaclRule,
    NetworkEC2ExposureRule,
    NetworkIMDSv2Rule,
    NetworkRDPExposureRule,
    NetworkSensitivePortsRule,
    NetworkSSHExposureRule,
    NetworkUnrestrictedEgressRule,
)
from cloudsentinel.rules.s3 import (
    S3DefaultEncryptionRule,
    S3PublicAccessBlockRule,
    S3SecureTransportRule,
)
from cloudsentinel.session import (
    CallerIdentity,
    CloudSentinelAuthError,
    SessionManager,
)

# Documented exit code constants
EXIT_SUCCESS: int = 0
EXIT_SECURITY_FINDINGS: int = 1
EXIT_PARTIAL_SCAN: int = 2
EXIT_AUTH_ERROR: int = 3
EXIT_INVALID_ARGS: int = 4
EXIT_RUNTIME_ERROR: int = 5

# Supported security assessment domains
SUPPORTED_DOMAINS: tuple[str, ...] = ("s3", "iam", "cloudtrail", "network")
VALID_OUTPUT_MODES: tuple[str, ...] = ("terminal", "json", "both")

# Severity sort priority map (lower number = higher priority)
SEVERITY_ORDER_MAP: dict[Severity, int] = {
    Severity.CRITICAL: 1,
    Severity.HIGH: 2,
    Severity.MEDIUM: 3,
    Severity.LOW: 4,
    Severity.INFO: 5,
}

# Domain registry mapping domain strings to exact collector and rule classes
DomainRegistryEntry = tuple[type[BaseCollector], list[type[BaseRule]]]

DOMAIN_REGISTRY: dict[str, DomainRegistryEntry] = {
    "s3": (
        S3Collector,
        [
            S3PublicAccessBlockRule,
            S3DefaultEncryptionRule,
            S3SecureTransportRule,
        ],
    ),
    "iam": (
        IAMCollector,
        [
            IAMRootMFARule,
            IAMRootAccessKeyRule,
            IAMUserGroupPermissionsRule,
            IAMAdminAccessRule,
        ],
    ),
    "cloudtrail": (
        CloudTrailCollector,
        [
            CloudTrailMultiRegionRule,
            CloudTrailLogValidationRule,
            CloudTrailCloudWatchRule,
            CloudTrailKMSEncryptionRule,
        ],
    ),
    "network": (
        NetworkCollector,
        [
            NetworkSSHExposureRule,
            NetworkRDPExposureRule,
            NetworkAllTrafficRule,
            NetworkSensitivePortsRule,
            NetworkEC2ExposureRule,
            NetworkIMDSv2Rule,
            NetworkUnrestrictedEgressRule,
            NetworkBroadNaclRule,
        ],
    ),
}


class CloudSentinelArgumentParser(argparse.ArgumentParser):
    """
    Custom ArgumentParser for CloudSentinel.

    Overrides error handling to exit with code 4 (EXIT_INVALID_ARGS) on invalid
    arguments, unknown flags, or validation errors, while preserving normal exit
    code 0 for successful --help and --version invocations.
    """

    def error(self, message: str) -> None:
        """Handle argument parsing errors by printing usage and exiting with code 4."""
        self.print_usage(sys.stderr)
        self.exit(EXIT_INVALID_ARGS, f"{self.prog}: error: {message}\n")

    def exit(self, status: int = 0, message: str | None = None) -> None:
        """Exit the parser, mapping non-zero parser exit codes to EXIT_INVALID_ARGS (4)."""
        if status != 0 and status != EXIT_INVALID_ARGS:
            status = EXIT_INVALID_ARGS
        super().exit(status=status, message=message)


def build_parser() -> CloudSentinelArgumentParser:
    """
    Construct and configure the CloudSentinel CLI argument parser.

    Returns:
        Configured CloudSentinelArgumentParser instance.
    """
    parser = CloudSentinelArgumentParser(
        prog="cloudsentinel",
        description="CloudSentinel — AWS Cloud Security Posture Analyzer",
        add_help=True,
    )
    parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"cloudsentinel {__version__}",
        help="Show program's version number and exit.",
    )

    subparsers = parser.add_subparsers(
        dest="command",
        title="commands",
        description="Available CloudSentinel commands",
        help="Run 'cloudsentinel <command> --help' for command-specific options",
    )

    # 'scan' subcommand
    scan_parser = subparsers.add_parser(
        "scan",
        help="Scan AWS account infrastructure for security misconfigurations",
        description="Scan AWS account infrastructure for security posture risks.",
    )
    scan_parser.add_argument(
        "-v",
        "--version",
        action="version",
        version=f"cloudsentinel {__version__}",
        help="Show program's version number and exit.",
    )
    scan_parser.add_argument(
        "-p",
        "--profile",
        type=str,
        default=None,
        help="AWS CLI named profile to use for credentials.",
    )
    scan_parser.add_argument(
        "-r",
        "--region",
        type=str,
        default=None,
        help="Target AWS region (e.g. us-east-1). Overrides profile default.",
    )
    scan_parser.add_argument(
        "-d",
        "--domain",
        action="append",
        dest="domain",
        help=(
            "Domain(s) to scan: s3, iam, cloudtrail, network, or all. "
            "Repeatable (e.g. --domain s3 --domain iam). Defaults to all domains."
        ),
    )
    scan_parser.add_argument(
        "-o",
        "--output",
        choices=VALID_OUTPUT_MODES,
        default="terminal",
        help="Output display mode: terminal (default), json, or both.",
    )
    scan_parser.add_argument(
        "--report-file",
        type=str,
        default=None,
        help="File path to save the structured JSON report.",
    )
    scan_parser.add_argument(
        "--fail-on-findings",
        action="store_true",
        default=False,
        help="Exit with code 1 if any security findings are detected.",
    )
    scan_parser.add_argument(
        "--no-color",
        action="store_true",
        default=False,
        help="Disable ANSI color codes in terminal output.",
    )

    return parser


def validate_args(
    parser: argparse.ArgumentParser, args: argparse.Namespace
) -> argparse.Namespace:
    """
    Perform semantic validation on parsed CLI arguments.

    Enforces domain selection rules, output mode dependencies, and resolves
    default multi-domain behaviors.

    Args:
        parser: The ArgumentParser instance used for issuing errors.
        args: Parsed arguments Namespace.

    Returns:
        Validated and normalized Namespace.

    Raises:
        SystemExit: With exit code 4 if semantic validation fails.
    """
    if getattr(args, "command", None) != "scan":
        parser.error("A command must be specified (e.g. 'cloudsentinel scan').")

    # 1. Domain validation
    raw_domain = getattr(args, "domain", None)
    if raw_domain is None:
        # Default behavior: scan all supported domains
        resolved_domains = list(SUPPORTED_DOMAINS)
    else:
        # Normalize to lowercase and strip whitespace
        normalized = [d.strip().lower() for d in raw_domain if d.strip()]
        if not normalized:
            parser.error("Domain option cannot be empty.")

        if "all" in normalized:
            # Reject mixing 'all' with individual domains
            if len(set(normalized)) > 1:
                parser.error("Cannot combine '--domain all' with specific domains.")
            resolved_domains = list(SUPPORTED_DOMAINS)
        else:
            # Validate each specified domain
            for d in normalized:
                if d not in SUPPORTED_DOMAINS:
                    parser.error(
                        f"Unknown domain '{d}'. Supported domains: {', '.join(SUPPORTED_DOMAINS)}, all."
                    )
            # Deduplicate preserving insertion order
            resolved_domains = list(dict.fromkeys(normalized))

    args.domains = resolved_domains
    args.domain = resolved_domains

    # 2. Output mode validation
    if args.output == "both" and not args.report_file:
        parser.error("--output both requires --report-file to be specified.")

    return args


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """
    Parse and validate CLI arguments.

    Args:
        argv: Optional sequence of argument strings (defaults to sys.argv[1:]).

    Returns:
        Validated argparse.Namespace.

    Raises:
        SystemExit: With code 0 on --help/--version, or code 4 on error.
    """
    parser = build_parser()
    args = parser.parse_args(argv)
    return validate_args(parser, args)


def invoke_rule(
    rule: BaseRule,
    collected_data: dict[str, Any],
    execution_summary: ExecutionSummary,
) -> list[Finding]:
    """
    Safely invoke rule.evaluate() respecting individual rule signatures.

    Supports both rules accepting `execution_summary` and rules accepting only
    `collected_data` (e.g. S3DefaultEncryptionRule, S3SecureTransportRule)
    without masking runtime TypeErrors.

    Args:
        rule: BaseRule subclass instance.
        collected_data: Collected dictionary for the rule's service domain.
        execution_summary: ExecutionSummary tracking check statistics.

    Returns:
        List of Finding instances produced by the rule.
    """
    sig = inspect.signature(rule.evaluate)
    if "execution_summary" in sig.parameters:
        return rule.evaluate(collected_data, execution_summary=execution_summary)
    return rule.evaluate(collected_data)


def deduplicate_findings(findings: list[Finding]) -> list[Finding]:
    """
    Deduplicate findings by (rule_id, resource_id), preserving first occurrence.

    Args:
        findings: Sequence of Finding instances.

    Returns:
        Deduplicated list of Finding instances.
    """
    seen: set[tuple[str, str]] = set()
    deduped: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.resource_id)
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


def sort_findings(findings: list[Finding]) -> list[Finding]:
    """
    Sort findings deterministically by Severity, Service, Rule ID, Resource ID.

    Args:
        findings: List of Finding instances.

    Returns:
        Sorted list of Finding instances.
    """
    return sorted(
        findings,
        key=lambda f: (
            SEVERITY_ORDER_MAP.get(f.severity, 99),
            f.service.lower(),
            f.rule_id,
            f.resource_id,
        ),
    )


def _sync_collector_status(
    domain: str, collected_data: dict[str, Any], summary: ExecutionSummary
) -> None:
    """
    Propagate non-fatal collection errors and partial status to ExecutionSummary.

    Args:
        domain: Service domain name ('s3', 'iam', 'cloudtrail', 'network').
        collected_data: Output dictionary returned by the domain collector.
        summary: Active ExecutionSummary instance to update.
    """
    if not isinstance(collected_data, dict):
        return

    # S3 Collector non-fatal errors
    for err in collected_data.get("errors", []):
        if err not in summary.errors:
            summary.errors.append(err)
        summary.status = ScanStatus.PARTIAL

    # IAM Collector managed policy fetch errors
    if collected_data.get("policy_fetch_errors"):
        summary.status = ScanStatus.PARTIAL
        for p_err in collected_data["policy_fetch_errors"]:
            msg = f"IAM policy fetch error [{p_err.get('policy_arn')}]: {p_err.get('error')}"
            if msg not in summary.errors:
                summary.errors.append(msg)

    # CloudTrail Collector regional discovery failures
    reg_disc = collected_data.get("regional_discovery", {})
    if isinstance(reg_disc, dict) and reg_disc.get("status") == "PARTIAL":
        summary.status = ScanStatus.PARTIAL
    for ct_err in collected_data.get("collection_errors", []):
        if ct_err not in summary.errors:
            summary.errors.append(ct_err)

    # Network Collector category status & non-fatal collection errors
    if collected_data.get("status") == "PARTIAL":
        summary.status = ScanStatus.PARTIAL
    for net_err in collected_data.get("errors", []):
        if net_err not in summary.errors:
            summary.errors.append(net_err)
        summary.status = ScanStatus.PARTIAL


def run_scan(args: argparse.Namespace) -> int:
    """
    Execute full scan orchestration across requested domains.

    Orchestrates session creation, caller verification, collection, rule
    evaluation, summary accounting, report generation, and exit-code resolution.

    Args:
        args: Validated CLI arguments Namespace.

    Returns:
        int: Standardized exit code (0, 1, 2, 3, or 5).
    """
    # 1. Initialize SessionManager
    session_mgr = SessionManager(profile_name=args.profile, region_name=args.region)

    # 2. Verify Caller Identity
    try:
        identity: CallerIdentity = session_mgr.verify_caller_identity()
        account_id = identity.account_id
    except CloudSentinelAuthError as exc:
        print(f"Error: AWS authentication failed: {exc}", file=sys.stderr)
        return EXIT_AUTH_ERROR

    # 3. Resolve target region from arguments or session
    target_region = args.region
    if not target_region:
        try:
            target_region = session_mgr.get_session().region_name
        except Exception:
            target_region = None

    # 4. Initialize Execution Tracking
    summary = ExecutionSummary()
    all_findings: list[Finding] = []

    # 5. Execute Collection and Rules per Requested Domain
    for domain in args.domains:
        collector_cls, rule_classes = DOMAIN_REGISTRY[domain]

        # A. Instantiate Collector
        try:
            if domain == "network":
                if not target_region:
                    print(
                        "Error: No target region could be resolved for network collection. "
                        "Specify --region or configure AWS_DEFAULT_REGION.",
                        file=sys.stderr,
                    )
                    summary.add_failure(
                        "network: No target region could be resolved. "
                        "Specify --region or set AWS_DEFAULT_REGION."
                    )
                    for rule_cls in rule_classes:
                        rule = rule_cls()
                        summary.add_skipped(
                            f"[{rule.rule_id}] Skipped due to unresolvable target region in network domain"
                        )
                    continue

                collector = collector_cls(session_mgr, target_region=target_region)
            else:
                collector = collector_cls(session_mgr)
        except CollectorError as exc:
            print(f"Error: Failed to initialize {domain} collector: {exc}", file=sys.stderr)
            summary.add_failure(f"[{domain}] Collector initialization failed: {exc}")
            for rule_cls in rule_classes:
                rule = rule_cls()
                summary.add_skipped(
                    f"[{rule.rule_id}] Skipped due to collector initialization failure in {domain}"
                )
            continue

        # B. Collect Resource Metadata
        try:
            if domain == "s3":
                collected_data = collector.collect(account_id=account_id)
            else:
                collected_data = collector.collect()
        except (CollectorPermissionError, CollectorError) as exc:
            print(f"Warning: {domain} collection failed: {exc}", file=sys.stderr)
            summary.add_failure(f"[{domain}] Collection error: {exc}")
            for rule_cls in rule_classes:
                rule = rule_cls()
                summary.add_skipped(
                    f"[{rule.rule_id}] Skipped due to collection failure in {domain}"
                )
            continue

        # C. Sync Collector-level status and partial warnings
        _sync_collector_status(domain, collected_data, summary)

        # D. Evaluate Rules
        for rule_cls in rule_classes:
            rule = rule_cls()
            total_before = summary.total_checks
            success_before = summary.successful_checks
            failed_before = summary.failed_checks
            skipped_before = summary.skipped_checks
            errors_before = len(summary.errors)

            try:
                rule_findings = invoke_rule(rule, collected_data, summary)
                all_findings.extend(rule_findings)

                # Ensure consistent check accounting without double-counting
                if summary.total_checks == total_before:
                    if len(summary.errors) > errors_before:
                        # Rule recorded limitations/errors internally without incrementing checks
                        summary.total_checks += 1
                        summary.failed_checks += 1
                    else:
                        # Rule evaluated cleanly to completion
                        summary.add_success()
            except Exception as exc:
                print(
                    f"Error: Rule {rule.rule_id} crashed during evaluation: {exc}",
                    file=sys.stderr,
                )
                # Revert any partial check mutations before recording the single failure
                summary.total_checks = total_before
                summary.successful_checks = success_before
                summary.failed_checks = failed_before
                summary.skipped_checks = skipped_before
                summary.add_failure(f"[{rule.rule_id}] Evaluation error: {exc}")

    # 6. Deduplicate and Sort Findings
    sorted_findings = sort_findings(deduplicate_findings(all_findings))

    # 7. File Reporting (if requested)
    if args.report_file:
        json_reporter = JsonReporter()
        try:
            json_reporter.save_report(
                report_data=sorted_findings,
                file_path=args.report_file,
                account_id=account_id,
                region=target_region,
                execution_summary=summary,
            )
        except ReportFileError as exc:
            print(f"Error: Failed to write report file: {exc}", file=sys.stderr)
            return EXIT_RUNTIME_ERROR

    # 8. Standard Output Emission
    if args.output in ("terminal", "both"):
        terminal_reporter = TerminalReporter(use_color=not args.no_color)
        report_text = terminal_reporter.generate_report(
            findings=sorted_findings,
            account_id=account_id,
            region=target_region,
            execution_summary=summary,
        )
        print(report_text)
    elif args.output == "json":
        json_reporter = JsonReporter()
        json_output = json_reporter.to_json_string(
            findings=sorted_findings,
            account_id=account_id,
            region=target_region,
            execution_summary=summary,
        )
        print(json_output)

    # 9. Exit-Code Priority Resolution
    # Partial scan takes priority over security findings
    if summary.status == ScanStatus.PARTIAL:
        return EXIT_PARTIAL_SCAN
    elif sorted_findings and getattr(args, "fail_on_findings", False):
        return EXIT_SECURITY_FINDINGS
    else:
        return EXIT_SUCCESS


def main(argv: Sequence[str] | None = None) -> int:
    """
    Main CLI entrypoint.

    Parses command-line arguments and coordinates scan execution.

    Args:
        argv: Optional command-line arguments sequence.

    Returns:
        int: Standardized exit code.
    """
    args = parse_args(argv)
    return run_scan(args)


__all__ = [
    "EXIT_SUCCESS",
    "EXIT_SECURITY_FINDINGS",
    "EXIT_PARTIAL_SCAN",
    "EXIT_AUTH_ERROR",
    "EXIT_INVALID_ARGS",
    "EXIT_RUNTIME_ERROR",
    "SUPPORTED_DOMAINS",
    "VALID_OUTPUT_MODES",
    "DOMAIN_REGISTRY",
    "CloudSentinelArgumentParser",
    "build_parser",
    "validate_args",
    "parse_args",
    "invoke_rule",
    "deduplicate_findings",
    "sort_findings",
    "run_scan",
    "main",
]
