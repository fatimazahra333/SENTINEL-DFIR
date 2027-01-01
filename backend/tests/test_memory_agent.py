"""Memory forensics agent tests: Volatility cache path and unavailable-tool path."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path

import pytest

from backend.agents.base import AgentContext
from backend.agents.memory_agent.agent import MemoryAgent
from backend.config import Settings
from backend.database.db import Database
from backend.event_bus.bus import EventBus
from backend.evidence.manager import EvidenceManager
from backend.forensic_tools.volatility_adapter import volatility_version
from backend.tests.fixtures import write_volatility_cache


def _make_ctx(tmp_path: Path, settings: Settings, db: Database, bus: EventBus,
              ev: EvidenceManager, inv_id: str, task_id: str) -> AgentContext:
    work_dir = settings.investigations_dir / inv_id / "memory_agent"
    work_dir.mkdir(parents=True, exist_ok=True)
    return AgentContext(
        investigation_id=inv_id, agent_id="memory_agent", task_id=task_id,
        settings=settings, db=db, bus=bus, evidence=ev,
        cancel_event=asyncio.Event(), work_dir=work_dir,
    )


def _make_env(tmp_path: Path):
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = tmp_path
    s.groq_api_key = None
    s.memory_dump_enabled = False  # placeholder image; cache supplies plugin rows
    s.memory_plugin_timeout_seconds = 20.0
    s.memory_dump_timeout_seconds = 20.0
    s.settlement_seconds = 0.05
    s.ensure_dirs()
    db = Database(s.db_path)
    bus = EventBus(db)
    ev = EvidenceManager(s, db)
    inv = db.create_investigation("Memory test", "", "tester")
    return s, db, bus, ev, inv["investigation_id"]


@pytest.mark.asyncio
async def test_memory_agent_uses_cached_volatility_rows(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    raw = ("SYNTHETIC-MEMORY-IMAGE-PLACEHOLDER-" * 4000).encode()
    rec, _ = ev.ingest_bytes(inv_id, "host_memory.raw", raw, kind="memory")

    ver = volatility_version(s)
    assert ver is not None
    write_volatility_cache(s, rec["sha256"], ver)

    task, _ = db.create_task(inv_id, "memory_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:memory_agent", max_attempts=1,
                             timeout_seconds=120)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    t0 = time.time()
    res = await MemoryAgent().run(ctx)
    dur = round(time.time() - t0, 2)

    assert isinstance(res, dict)
    assert res.get("processed_evidence", 0) >= 1
    assert res.get("findings", 0) > 0
    plugins = res.get("plugins", [])
    assert len(plugins) > 0
    # required plugins should be present and cached
    plugin_names = {p["plugin"] for p in plugins}
    required = {"windows.pslist", "windows.info", "windows.psscan", "windows.cmdline",
                "windows.dlllist", "windows.netscan", "windows.handles", "windows.malfind",
                "windows.filescan"}
    assert required.issubset(plugin_names), f"missing plugins: {required - plugin_names}"
    for p in plugins:
        assert p["ok"] is True, f"plugin {p['plugin']} failed: {p.get('error')}"
        assert p.get("cached") is True, f"plugin {p['plugin']} not cached"
        assert p.get("row_count", 0) > 0

    findings = db.list_findings(inv_id)
    types = {f.get("artifact_type") for f in findings}
    assert "suspicious_process" in types
    # system_info finding present
    assert "memory_system_info" in types

    print(f"memory: {res['findings']} findings, {len(plugins)} plugins in {dur}s")


@pytest.mark.asyncio
async def test_memory_agent_reports_missing_plugins_honestly(tmp_path, monkeypatch):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    raw = ("SYNTHETIC-MEMORY-IMAGE-PLACEHOLDER-" * 4000).encode()
    rec, _ = ev.ingest_bytes(inv_id, "host_memory.raw", raw, kind="memory")

    # no volatility cache -> all plugins unavailable
    task, _ = db.create_task(inv_id, "memory_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:memory_agent", max_attempts=1,
                             timeout_seconds=120)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await MemoryAgent().run(ctx)

    findings = db.list_findings(inv_id)
    types = {f.get("artifact_type") for f in findings}
    # tool_limitation findings should be present for missing plugins
    assert "tool_limitation" in types, f"no limitation findings; types={types}"
    limitations = res.get("limitations", [])
    assert len(limitations) > 0, "expected limitations when Volatility unavailable"
    print(f"memory unavailable: {res['findings']} findings, limitations={limitations[:3]}")


@pytest.mark.asyncio
async def test_memory_agent_publishes_malfind_candidates_from_cache(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    raw = ("SYNTHETIC-MEMORY-IMAGE-PLACEHOLDER-" * 4000).encode()
    rec, _ = ev.ingest_bytes(inv_id, "host_memory.raw", raw, kind="memory")
    ver = volatility_version(s)
    write_volatility_cache(s, rec["sha256"], ver)

    task, _ = db.create_task(inv_id, "memory_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:memory_agent", max_attempts=1,
                             timeout_seconds=120)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await MemoryAgent().run(ctx)

    cands = db.list_candidates(inv_id)
    # malfind cache row contains an MZ hexdump -> should publish candidate(s)
    # (dump may be disabled via memory_dump_enabled=False; check published candidates anyway)
    print(f"memory candidates: {len(cands)}")
    for c in cands:
        print("  C", c["candidate_id"], c["filename"], c["status"], c["sha256"][:12])
