"""Orchestrator tests: concurrency, failure isolation, cancellation, restart recovery."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from backend.config import Settings
from backend.database.db import Database
from backend.event_bus.bus import EventBus
from backend.evidence.manager import EvidenceManager
from backend.orchestrator.orchestrator import (
    InvestigationNotFound, InvalidStateError, Orchestrator, PRIMARY_AGENTS,
)
from backend.tests.fixtures import (
    build_disk_zip, build_attack_pcap, build_log_suite, write_volatility_cache,
)
from backend.forensic_tools.volatility_adapter import volatility_version


def _build_env(tmp_path: Path):
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = tmp_path
    s.groq_api_key = None
    s.retry_backoff_seconds = 0.02
    s.settlement_seconds = 0.05
    s.task_max_attempts = 2
    s.agent_timeout_seconds = 120
    s.memory_dump_enabled = False
    s.malware_max_concurrency = 3
    s.ensure_dirs()
    db = Database(s.db_path)
    bus = EventBus(db)
    ev = EvidenceManager(s, db)
    inv = db.create_investigation("Orchestrator test", "", "tester")
    return s, db, bus, ev, inv["investigation_id"]


async def _ingest_all_evidence(ev, inv_id, tmp_path: Path):
    # disk zip
    zb = build_disk_zip()
    ev.ingest_bytes(inv_id, "disk_image.zip", zb, kind="disk")
    # pcap
    pcap_file = tmp_path / "attack.pcap"
    build_attack_pcap(pcap_file, include_exfil=True)
    ev.ingest_path(inv_id, pcap_file, kind="network")
    # logs
    logs = build_log_suite(tmp_path / "logs")
    for name, p in logs.items():
        files = p if isinstance(p, list) else [p]
        for f in files:
            ev.ingest_path(inv_id, f, kind="network")
    # memory + volatility cache
    raw = ("SYNTHETIC-MEMORY-IMAGE-PLACEHOLDER-" * 4000).encode()
    mrec, _ = ev.ingest_bytes(inv_id, "host_memory.raw", raw, kind="memory")
    s = Settings()
    ver = volatility_version(s)
    write_volatility_cache(s, mrec["sha256"], ver)
    return mrec


@pytest.mark.asyncio
async def test_full_run_all_agents_complete_with_reports(tmp_path):
    s, db, bus, ev, inv_id = _build_env(tmp_path)
    await _ingest_all_evidence(ev, inv_id, tmp_path)

    orch = Orchestrator(settings=s, db=db, bus=bus, evidence=ev)
    t0 = time.monotonic()
    await orch.start_investigation(inv_id)
    final = await orch.wait_for(inv_id, timeout=240)
    wall = round(time.monotonic() - t0, 2)

    assert final["status"] in ("completed", "failed"), final.get("error")
    summary = final.get("summary") or {}
    agent_status = summary.get("agent_status", {})
    for aid in PRIMARY_AGENTS:
        st = agent_status.get(aid, {})
        assert st.get("status") == "completed", f"{aid} not completed: {st}"
    mal = agent_status.get("malware_agent", {})
    assert mal.get("status") in ("completed", "idle"), mal
    assert mal.get("candidates", 0) > 0, "no candidates published"
    assert mal.get("analyzed", 0) > 0, "no candidates analyzed"
    assert summary.get("failures") == [], f"failures: {summary.get('failures')}"

    # reports generated
    rep = summary.get("report") or {}
    paths = rep.get("paths", {})
    assert paths.get("json"), "no JSON report"
    assert paths.get("html"), "no HTML report"
    assert paths.get("pdf"), "no PDF report"

    # concurrency proof: malware started before all primaries finished
    ov = (summary.get("timing") or {}).get("malware_overlap") or {}
    assert ov.get("malware_started_before_all_primaries_finished") is True, ov

    print(f"full run: status={final['status']} wall={wall}s candidates={mal.get('candidates')} "
          f"analyzed={mal.get('analyzed')} overlap={ov.get('malware_started_before_all_primaries_finished')}")


@pytest.mark.asyncio
async def test_agent_failure_isolation_does_not_stop_others(tmp_path):
    s, db, bus, ev, inv_id = _build_env(tmp_path)
    await _ingest_all_evidence(ev, inv_id, tmp_path)

    orch = Orchestrator(settings=s, db=db, bus=bus, evidence=ev)
    original_run = orch.agents["disk_agent"].run

    async def failing_run(ctx):
        raise RuntimeError("simulated disk agent catastrophe")

    orch.agents["disk_agent"].run = failing_run
    try:
        t0 = time.monotonic()
        await orch.start_investigation(inv_id)
        final = await orch.wait_for(inv_id, timeout=240)
        wall = round(time.monotonic() - t0, 2)
    finally:
        orch.agents["disk_agent"].run = original_run

    summary = final.get("summary") or {}
    agent_status = summary.get("agent_status", {})
    disk_st = agent_status.get("disk_agent", {})
    assert disk_st.get("status") == "failed", f"disk should be failed: {disk_st}"
    mem_st = agent_status.get("memory_agent", {})
    net_st = agent_status.get("network_agent", {})
    assert mem_st.get("status") == "completed", f"memory should complete: {mem_st}"
    assert net_st.get("status") == "completed", f"network should complete: {net_st}"
    failures = summary.get("failures", [])
    assert any(f["agent_id"] == "disk_agent" for f in failures), f"disk failure not recorded: {failures}"
    print(f"isolation: disk={disk_st.get('status')} memory={mem_st.get('status')} "
          f"network={net_st.get('status')} wall={wall}s failures={len(failures)}")


@pytest.mark.asyncio
async def test_cancel_investigation_stops_agents(tmp_path):
    s, db, bus, ev, inv_id = _build_env(tmp_path)
    await _ingest_all_evidence(ev, inv_id, tmp_path)

    orch = Orchestrator(settings=s, db=db, bus=bus, evidence=ev)
    await orch.start_investigation(inv_id)
    await asyncio.sleep(0.2)
    result = await orch.cancel_investigation(inv_id)
    assert result["status"] == "cancelled", f"expected cancelled: {result['status']}"
    print("cancel: OK")


@pytest.mark.asyncio
async def test_restart_recovery_resets_interrupted_work(tmp_path):
    s, db, bus, ev, inv_id = _build_env(tmp_path)
    await _ingest_all_evidence(ev, inv_id, tmp_path)

    # create a task and mark it as "running" (simulating interrupted process)
    task, _ = db.create_task(inv_id, "disk_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:disk_agent", max_attempts=1,
                             timeout_seconds=60)
    db.update_task(task["task_id"], status="running", error=None, finished_at=None)

    orch = Orchestrator(settings=s, db=db, bus=bus, evidence=ev)
    recovered = await orch.recover_investigation(inv_id)
    # after recovery + relaunch, status is "running"
    assert recovered["status"] == "running", f"expected running: {recovered['status']}"
    final = await orch.wait_for(inv_id, timeout=240)
    assert final["status"] in ("completed", "failed"), final.get("error")
    print(f"recovery: status={final['status']}")


@pytest.mark.asyncio
async def test_start_investigation_validation_errors(tmp_path):
    s, db, bus, ev, inv_id = _build_env(tmp_path)

    orch = Orchestrator(settings=s, db=db, bus=bus, evidence=ev)
    with pytest.raises(InvestigationNotFound):
        await orch.start_investigation("NONEXISTENT")
    await orch.start_investigation(inv_id)
    with pytest.raises(InvalidStateError):
        await orch.start_investigation(inv_id)
    print("validation: OK")


@pytest.mark.asyncio
async def test_concurrent_candidates_agent4_starts_before_primaries_finish(tmp_path):
    s, db, bus, ev, inv_id = _build_env(tmp_path)
    await _ingest_all_evidence(ev, inv_id, tmp_path)

    orch = Orchestrator(settings=s, db=db, bus=bus, evidence=ev)
    t0 = time.monotonic()
    await orch.start_investigation(inv_id)
    final = await orch.wait_for(inv_id, timeout=240)
    wall = round(time.monotonic() - t0, 2)

    summary = final.get("summary") or {}
    ov = (summary.get("timing") or {}).get("malware_overlap") or {}
    assert ov.get("first_malware_analysis_started_at") is not None, "no malware analysis started"
    assert ov.get("malware_started_before_all_primaries_finished") is True, ov
    mal = summary.get("agent_status", {}).get("malware_agent", {})
    assert mal.get("candidates", 0) >= 4, f"expected >=4 candidates: {mal}"
    assert mal.get("analyzed", 0) >= 4, f"expected >=4 analyzed: {mal}"
    print(f"concurrency: {mal.get('candidates')} candidates, {mal.get('analyzed')} analyzed, "
          f"overlap={ov.get('malware_started_before_all_primaries_finished')} wall={wall}s")
