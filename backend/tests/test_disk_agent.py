"""Disk forensics agent tests using synthetic ZIP evidence."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any, Dict

import pytest

from backend.agents.base import AgentContext
from backend.agents.disk_agent.agent import DiskAgent
from backend.config import Settings
from backend.database.db import Database
from backend.event_bus.bus import EventBus
from backend.evidence.manager import EvidenceManager
from backend.tests.fixtures import build_disk_zip


def _make_ctx(tmp_path: Path, settings: Settings, db: Database, bus: EventBus,
              ev: EvidenceManager, inv_id: str, task_id: str) -> AgentContext:
    work_dir = settings.investigations_dir / inv_id / "disk_agent"
    work_dir.mkdir(parents=True, exist_ok=True)
    return AgentContext(
        investigation_id=inv_id, agent_id="disk_agent", task_id=task_id,
        settings=settings, db=db, bus=bus, evidence=ev,
        cancel_event=asyncio.Event(), work_dir=work_dir,
    )


def _make_env(tmp_path: Path):
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = tmp_path
    s.groq_api_key = None
    s.retry_backoff_seconds = 0.02
    s.settlement_seconds = 0.05
    s.max_zip_members = 2000
    s.max_zip_total_mb = 512
    s.ensure_dirs()
    db = Database(s.db_path)
    bus = EventBus(db)
    ev = EvidenceManager(s, db)
    inv = db.create_investigation("Disk test", "", "tester")
    return s, db, bus, ev, inv["investigation_id"]


@pytest.mark.asyncio
async def test_disk_scan_zip_publishes_candidates(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    zb = build_disk_zip()
    rec, _ = ev.ingest_bytes(inv_id, "disk_image.zip", zb, kind="disk")

    task, _ = db.create_task(inv_id, "disk_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:disk_agent", max_attempts=1,
                             timeout_seconds=90)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    t0 = time.time()
    res = await DiskAgent().run(ctx)
    dur = round(time.time() - t0, 2)

    assert isinstance(res, dict)
    assert res.get("processed_evidence", 0) >= 1

    # findings were persisted
    findings = db.list_findings(inv_id)
    assert len(findings) > 0

    # candidates were registered
    cands = db.list_candidates(inv_id)
    assert len(cands) > 0

    # summary finding present
    summary = [f for f in findings if f.get("artifact_type") == "scan_summary"]
    assert len(summary) == 1

    # task result has counters + limitations (stored as result_json column, exposed as "result")
    task_row = db.get_task(task["task_id"])
    rj = task_row.get("result") or {}
    assert "counters" in rj
    assert isinstance(rj.get("limitations"), list)

    print(f"disk scan: {len(findings)} findings, {len(cands)} candidates in {dur}s")


@pytest.mark.asyncio
async def test_disk_scan_flags_downloads_desktop_executables(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    zb = build_disk_zip()
    ev.ingest_bytes(inv_id, "disk_image.zip", zb, kind="disk")

    task, _ = db.create_task(inv_id, "disk_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:disk_agent", max_attempts=1,
                             timeout_seconds=90)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await DiskAgent().run(ctx)

    findings = db.list_findings(inv_id)
    titles = [f["title"].lower() for f in findings]
    # dropped .exe in Downloads and .bat on Startup should be flagged
    assert any("download" in t or "startup" in t or "suspicious" in t for t in titles), titles


@pytest.mark.asyncio
async def test_disk_agent_rejects_traversal_zip(tmp_path):
    """Disk agent scans a traversal ZIP and records rejected members without crashing."""
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    from backend.tests.fixtures import build_traversal_zip
    zb = build_traversal_zip()
    rec, _ = ev.ingest_bytes(inv_id, "traversal.zip", zb, kind="disk")

    task, _ = db.create_task(inv_id, "disk_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:disk_agent", max_attempts=1,
                             timeout_seconds=60)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await DiskAgent().run(ctx)
    # agent completes (doesn't crash on traversal zip)
    assert res.get("processed_evidence", 0) >= 1

    # rejected members are recorded in zip structure finding
    findings = db.list_findings(inv_id)
    zip_findings = [f for f in findings if f.get("artifact_type") == "archive_structure"]
    assert len(zip_findings) == 1
    se = zip_findings[0].get("supporting_evidence") or []
    rejected_lists = [x.get("rejected", []) for x in se if isinstance(x, dict)]
    rejected_total = sum(len(r) for r in rejected_lists if isinstance(r, list))
    assert rejected_total > 0, f"no rejected members recorded: {zip_findings[0]}"


@pytest.mark.asyncio
async def test_disk_agent_task_result_json_has_limitations(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    zb = build_disk_zip()
    ev.ingest_bytes(inv_id, "disk_image.zip", zb, kind="disk")

    task, _ = db.create_task(inv_id, "disk_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:disk_agent", max_attempts=1,
                             timeout_seconds=90)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await DiskAgent().run(ctx)

    task_row = db.get_task(task["task_id"])
    rj = task_row.get("result") or {}
    assert "limitations" in rj
    # yara availability should be reported in result or limitations
    limitations = rj.get("limitations", [])
    assert isinstance(limitations, list)
    print(f"disk result keys: {list(rj.keys())}, limitations={limitations[:3]}")
