"""
Authoritative domain and rule catalog built directly from CloudSentinel's DOMAIN_REGISTRY.

Does NOT duplicate rule definitions, titles, severities, or descriptions.
All rule metadata is read directly from the instantiated BaseRule subclasses
registered in cloudsentinel.cli.DOMAIN_REGISTRY.
"""

from __future__ import annotations

from cloudsentinel.cli import DOMAIN_REGISTRY, SUPPORTED_DOMAINS
from backend.schemas import DomainCatalogItem, DomainsCatalogResponse, RuleCatalogItem

DOMAIN_DISPLAY_NAMES: dict[str, str] = {
    "s3": "Amazon S3 Storage",
    "iam": "AWS IAM",
    "cloudtrail": "AWS CloudTrail",
    "network": "VPC & EC2 Network",
}

DOMAIN_DESCRIPTIONS: dict[str, str] = {
    "s3": (
        "Evaluates account-level and bucket-level S3 Public Access Block posture, "
        "default server-side encryption, and HTTPS transport policy enforcement."
    ),
    "iam": (
        "Evaluates root account MFA and access key hygiene, direct user policy attachments, "
        "and wildcard administrative policy grants (*:*)."
    ),
    "cloudtrail": (
        "Evaluates multi-region management logging, log file integrity validation, "
        "CloudWatch Logs integration, and customer-managed KMS encryption."
    ),
    "network": (
        "Evaluates Security Group exposure, IMDSv2 enforcement, unrestricted egress, "
        "broad Network ACL rules, and NET-005 static path correlation."
    ),
}

# Maps AWS service string emitted by Finding.service back to CloudSentinel domain key.
# Note: All eight NET-001..NET-008 rules emit service='ec2'.
SERVICE_TO_DOMAIN: dict[str, str] = {
    "s3": "s3",
    "iam": "iam",
    "cloudtrail": "cloudtrail",
    "ec2": "network",
    "network": "network",
    "vpc": "network",
}

# Honest scope caveats displayed alongside specific rules in the API & UI.
RULE_CAVEATS: dict[str, str] = {
    "IAM-004": (
        "Evaluates statement-level wildcard grants (*:*). Does not calculate complete effective "
        "permissions across explicit Deny statements, Permissions Boundaries, SCPs, or session policies."
    ),
    "CT-001": (
        "Identifies missing or incomplete audit logging configuration, not a confirmed security incident."
    ),
    "CT-002": (
        "Identifies missing log integrity digest configuration, not evidence of log tampering."
    ),
    "CT-003": (
        "Identifies missing CloudWatch Logs streaming configuration, not a confirmed security incident."
    ),
    "CT-004": (
        "Identifies missing customer-managed KMS key encryption configuration, not unauthorized log access."
    ),
    "NET-005": (
        "Estimates potential public reachability through static control-plane configuration correlation "
        "(EC2 state, public IP/ENI, route table LPM, IGW, Security Groups, inbound/return NACLs). "
        "Does not perform live port scanning, active connectivity testing, or verify listening processes."
    ),
}


def resolve_domain(service: str | None, rule_id: str | None = None) -> str:
    """Resolve CloudSentinel assessment domain from Finding.service and optional rule_id."""
    if service:
        normalized = service.strip().lower()
        if normalized in SERVICE_TO_DOMAIN:
            return SERVICE_TO_DOMAIN[normalized]
    if rule_id:
        prefix = rule_id.split("-", 1)[0].strip().upper()
        prefix_map = {
            "S3": "s3",
            "IAM": "iam",
            "CT": "cloudtrail",
            "NET": "network",
        }
        if prefix in prefix_map:
            return prefix_map[prefix]
    return (service or "unknown").strip().lower()


def build_domains_catalog() -> DomainsCatalogResponse:
    """Build the full catalog of supported domains and all 19 registered security checks."""
    domain_items: list[DomainCatalogItem] = []
    total_checks = 0

    for domain in SUPPORTED_DOMAINS:
        collector_cls, rule_classes = DOMAIN_REGISTRY[domain]
        rules: list[RuleCatalogItem] = []
        service_names: list[str] = []

        for rule_cls in rule_classes:
            rule = rule_cls()
            service_lower = rule.service.lower()
            if service_lower not in service_names:
                service_names.append(service_lower)
            rules.append(
                RuleCatalogItem(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    service=service_lower,
                    domain=domain,
                    default_severity=rule.severity.value,
                    cis_id=rule.cis_id,
                    description=rule.description,
                    remediation=rule.remediation,
                    caveat=RULE_CAVEATS.get(rule.rule_id),
                )
            )

        total_checks += len(rules)
        domain_items.append(
            DomainCatalogItem(
                domain=domain,
                display_name=DOMAIN_DISPLAY_NAMES.get(domain, domain.upper()),
                description=DOMAIN_DESCRIPTIONS.get(domain, ""),
                service_names=service_names,
                collector_name=collector_cls.__name__,
                check_count=len(rules),
                rules=rules,
            )
        )

    return DomainsCatalogResponse(
        total_domains=len(domain_items),
        total_checks=total_checks,
        domains=domain_items,
    )


def get_total_check_count() -> int:
    """Return total count of registered security checks from DOMAIN_REGISTRY."""
    return sum(len(rule_classes) for _, rule_classes in DOMAIN_REGISTRY.values())
