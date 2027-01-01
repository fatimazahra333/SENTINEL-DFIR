"""Central configuration for SENTINEL DFIR.

All values come from environment variables (optionally loaded from `.env`) with
safe defaults. Nothing here embeds credentials or external URLs that bypass
the adapter layer.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:  # optional at import time; requirements include python-dotenv
    from dotenv import load_dotenv

    load_dotenv()
except Exception:  # pragma: no cover
    pass


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, str(default)))
    except (TypeError, ValueError):
        return default


@dataclass
class Settings:
    project_root: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)
    data_dir: Path = field(default_factory=lambda: Path(
        os.environ.get("SENTINEL_DATA_DIR")
        or (Path(__file__).resolve().parent.parent / "data")
    ))

    # storage limits
    max_upload_mb: int = field(default_factory=lambda: _env_int("SENTINEL_MAX_UPLOAD_MB", 4096))
    max_extract_mb: int = field(default_factory=lambda: _env_int("SENTINEL_MAX_EXTRACT_MB", 64))
    max_zip_members: int = field(default_factory=lambda: _env_int("SENTINEL_MAX_ZIP_MEMBERS", 2000))
    max_zip_total_mb: int = field(default_factory=lambda: _env_int("SENTINEL_MAX_ZIP_TOTAL_MB", 512))

    # orchestration
    agent_timeout_seconds: float = field(default_factory=lambda: _env_float("SENTINEL_AGENT_TIMEOUT_SECONDS", 900.0))
    tool_timeout_seconds: float = field(default_factory=lambda: _env_float("SENTINEL_TOOL_TIMEOUT_SECONDS", 300.0))
    task_max_attempts: int = field(default_factory=lambda: max(1, _env_int("SENTINEL_TASK_MAX_ATTEMPTS", 2)))
    retry_backoff_seconds: float = field(default_factory=lambda: _env_float("SENTINEL_RETRY_BACKOFF_SECONDS", 0.5))
    malware_max_concurrency: int = field(default_factory=lambda: max(1, _env_int("SENTINEL_MALWARE_CONCURRENCY", 2)))
    settlement_seconds: float = field(default_factory=lambda: _env_float("SENTINEL_SETTLE_SECONDS", 0.35))

    # memory agent (Volatility)
    memory_plugin_concurrency: int = field(default_factory=lambda: max(1, _env_int("SENTINEL_MEMORY_CONCURRENCY", 2)))
    memory_plugin_timeout_seconds: float = field(default_factory=lambda: _env_float("SENTINEL_MEMORY_PLUGIN_TIMEOUT_SECONDS", 300.0))
    memory_dump_enabled: bool = field(default_factory=lambda: _env_bool("SENTINEL_MEMORY_DUMP_ENABLED", True))
    memory_dump_timeout_seconds: float = field(default_factory=lambda: _env_float("SENTINEL_MEMORY_DUMP_TIMEOUT_SECONDS", 180.0))
    # optional comma-separated override of the Volatility plugin list (defaults to all required plugins)
    memory_plugins: str = field(default_factory=lambda: os.environ.get("SENTINEL_MEMORY_PLUGINS") or "")

    # tools
    tool_bin_dir: Path = field(default_factory=lambda: Path(
        os.environ.get("SENTINEL_TOOL_BIN_DIR")
        or (Path(__file__).resolve().parent.parent / "tools" / "bin")
    ))
    yara_bin: Optional[str] = field(default_factory=lambda: os.environ.get("SENTINEL_YARA_BIN") or None)
    capa_bin: Optional[str] = field(default_factory=lambda: os.environ.get("SENTINEL_CAPA_BIN") or None)
    floss_bin: Optional[str] = field(default_factory=lambda: os.environ.get("SENTINEL_FLOSS_BIN") or None)
    vol_bin: Optional[str] = field(default_factory=lambda: os.environ.get("SENTINEL_VOL_BIN") or None)
    tshark_bin: Optional[str] = field(default_factory=lambda: os.environ.get("SENTINEL_TSHARK_BIN") or None)
    allow_symbol_fetch: bool = field(default_factory=lambda: _env_bool("SENTINEL_ALLOW_SYMBOL_FETCH", False))
    dynamic_analysis: bool = field(default_factory=lambda: _env_bool("SENTINEL_DYNAMIC_ANALYSIS", False))

    # Groq (read at call time by the Groq client as well)
    groq_api_key: Optional[str] = field(default_factory=lambda: os.environ.get("GROQ_API_KEY") or None)
    groq_model: str = field(default_factory=lambda: os.environ.get("GROQ_MODEL") or "llama-3.3-70b-versatile")
    groq_base_url: str = field(default_factory=lambda: os.environ.get("GROQ_BASE_URL") or "https://api.groq.com/openai/v1")
    groq_timeout_seconds: float = field(default_factory=lambda: _env_float("GROQ_TIMEOUT_SECONDS", 45.0))
    groq_max_retries: int = field(default_factory=lambda: max(0, _env_int("GROQ_MAX_RETRIES", 3)))
    groq_max_context_chars: int = field(default_factory=lambda: _env_int("GROQ_MAX_CONTEXT_CHARS", 12000))
    groq_min_interval_seconds: float = field(default_factory=lambda: _env_float("GROQ_MIN_INTERVAL_SECONDS", 1.0))

    # correlation thresholds
    beacon_min_connections: int = 5
    scan_min_ports: int = 15
    scan_min_hosts: int = 5
    exfil_min_outbound_bytes: int = 5 * 1024 * 1024
    max_scan_files: int = 50000

    # runtime
    threat_intel_file: Optional[str] = field(default_factory=lambda: os.environ.get("SENTINEL_THREAT_INTEL_FILE") or None)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "sentinel.db"

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence"

    @property
    def evidence_store_dir(self) -> Path:
        return self.evidence_dir / "store"

    @property
    def investigations_dir(self) -> Path:
        return self.data_dir / "investigations"

    @property
    def extracted_dir(self) -> Path:
        return self.data_dir / "extracted"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def symbols_dir(self) -> Path:
        return self.data_dir / "symbols"

    @property
    def yara_rules_dir(self) -> Path:
        return self.project_root / "rules" / "yara"

    @property
    def frontend_dir(self) -> Path:
        return self.project_root / "frontend"

    def ensure_dirs(self) -> None:
        for d in (
            self.data_dir,
            self.evidence_dir,
            self.evidence_store_dir,
            self.investigations_dir,
            self.extracted_dir,
            self.reports_dir,
            self.symbols_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)

    def as_public_dict(self) -> dict:
        """Non-secret settings safe to expose through /api/health."""
        return {
            "data_dir": str(self.data_dir),
            "groq_configured": bool(self.groq_api_key),
            "groq_model": self.groq_model,
            "max_upload_mb": self.max_upload_mb,
            "malware_max_concurrency": self.malware_max_concurrency,
            "allow_symbol_fetch": self.allow_symbol_fetch,
            "dynamic_analysis": False,
        }


def get_settings(**overrides) -> Settings:
    """Build settings from the current environment, applying overrides."""
    settings = Settings()
    for key, value in overrides.items():
        if value is not None and hasattr(settings, key):
            setattr(settings, key, value)
    settings.ensure_dirs()
    return settings
