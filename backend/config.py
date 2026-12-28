"""
Configuration settings for the CloudSentinel FastAPI backend.

Keeps runtime configuration minimal, explicit, and safe for local development.
No credentials or AWS secrets are stored or read here.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ROOT: Path = Path(__file__).resolve().parent.parent


def _parse_cors_origins(raw: str | None) -> tuple[str, ...]:
    """Parse comma-separated CORS origins, defaulting to local Vite dev server."""
    if not raw or not raw.strip():
        return (
            "http://localhost:5173",
            "http://127.0.0.1:5173",
        )
    origins = tuple(item.strip().rstrip("/") for item in raw.split(",") if item.strip())
    return origins or ("http://localhost:5173", "http://127.0.0.1:5173")


def _resolve_reports_dir(raw: str | None) -> Path:
    """Resolve the dedicated reports directory path."""
    if raw and raw.strip():
        return Path(raw.strip()).resolve()
    return (PROJECT_ROOT / "reports").resolve()


@dataclass(frozen=True)
class BackendSettings:
    """Immutable settings container for the FastAPI backend."""

    app_name: str = "CloudSentinel API"
    api_version: str = "0.1.0"
    reports_dir: Path = field(default_factory=lambda: _resolve_reports_dir(os.getenv("CLOUDSENTINEL_REPORTS_DIR")))
    cors_origins: tuple[str, ...] = field(
        default_factory=lambda: _parse_cors_origins(os.getenv("CLOUDSENTINEL_CORS_ORIGINS"))
    )
    max_scan_history: int = 20


def get_settings() -> BackendSettings:
    """Return current backend settings."""
    return BackendSettings()
