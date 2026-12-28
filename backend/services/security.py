"""
Security utilities for the CloudSentinel FastAPI backend.

Provides error-message redaction and deterministic finding ID generation
without modifying core CloudSentinel models.
"""

from __future__ import annotations

import hashlib
import re

# Patterns that should never appear in API error responses or logs.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # AWS Access Key IDs (AKIA..., ASIA..., etc.)
    (re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[A-Z0-9]{16}\b"), "[REDACTED_AWS_KEY_ID]"),
    # Generic secret/token key-value assignments
    (
        re.compile(
            r"(?i)(aws_secret_access_key|aws_session_token|secret[_-]?key|session[_-]?token|authorization)"
            r"\s*[:=]\s*['\"]?[^\s'\";,]+['\"]?"
        ),
        r"\1=[REDACTED]",
    ),
)

_MAX_ERROR_LENGTH = 400


def sanitize_message(message: str | None, fallback: str = "An internal error occurred.") -> str:
    """
    Redact potential secret-like tokens and clamp length of user-facing messages.

    Never returns multi-line tracebacks.
    """
    if not message:
        return fallback
    # Strip multi-line stack traces if accidentally passed
    single_line = " ".join(str(message).strip().splitlines())
    if not single_line:
        return fallback
    cleaned = single_line
    for pattern, replacement in _SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)
    if len(cleaned) > _MAX_ERROR_LENGTH:
        cleaned = cleaned[:_MAX_ERROR_LENGTH].rstrip() + "..."
    return cleaned


def compute_finding_id(rule_id: str, resource_id: str) -> str:
    """
    Compute a deterministic, URL-safe identifier for a Finding.

    CloudSentinel's Finding dataclass has no `finding_id` field. Deriving it
    from `(rule_id, resource_id)` matches `cli.deduplicate_findings()`'s
    uniqueness key without modifying the core model.
    """
    digest = hashlib.sha256(f"{rule_id}|{resource_id}".encode("utf-8")).hexdigest()[:16]
    return f"fnd-{digest}"
