"""Shared pytest fixtures for SENTINEL DFIR tests.

Every test gets an isolated temporary data directory (SQLite DB, evidence
store, extracted copies, reports) so nothing touches the real `data/` tree.
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any, Callable, Dict

import pytest
import pytest_asyncio

from backend.config import Settings
from backend.database.db import Database
from backend.event_bus.bus import EventBus
from backend.evidence.manager import EvidenceManager


@pytest.fixture()
def settings(tmp_path, monkeypatch) -> Settings:
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = Path(__file__).resolve().parents[2]
    s.groq_api_key = None
    s.agent_timeout_seconds = 90.0
    s.tool_timeout_seconds = 45.0
    s.memory_plugin_timeout_seconds = 20.0
    s.memory_dump_timeout_seconds = 20.0
    s.retry_backoff_seconds = 0.02
    s.task_max_attempts = 2
    s.settlement_seconds = 0.05
    s.malware_max_concurrency = 2
    s.memory_plugin_concurrency = 2
    s.groq_timeout_seconds = 5.0
    s.groq_max_retries = 1
    s.groq_min_interval_seconds = 0.0
    s.ensure_dirs()
    return s


@pytest.fixture()
def db(settings) -> Database:
    return Database(settings.db_path)


@pytest.fixture()
def bus(db) -> EventBus:
    return EventBus(db)


@pytest.fixture()
def evidence(settings, db) -> EvidenceManager:
    return EvidenceManager(settings, db)


@pytest.fixture()
def make_inv(db):
    def _make(title: str = "Test investigation", description: str = "", analyst: str = "tester") -> Dict[str, Any]:
        return db.create_investigation(title, description, analyst)
    return _make


@pytest.fixture()
def sample_zip_bytes() -> bytes:
    from backend.tests.fixtures import build_disk_zip
    return build_disk_zip()


@pytest.fixture()
def pcap_path(tmp_path) -> Path:
    from backend.tests.fixtures import build_attack_pcap
    p = tmp_path / "attack.pcap"
    build_attack_pcap(p, include_exfil=True)
    return p
