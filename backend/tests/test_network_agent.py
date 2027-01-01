"""Network forensics agent tests: PCAP, Zeek, Suricata EVE, NetFlow, firewall, Squid."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any, Dict

import pytest

from backend.agents.base import AgentContext
from backend.agents.network_agent.agent import NetworkAgent
from backend.config import Settings
from backend.database.db import Database
from backend.event_bus.bus import EventBus
from backend.evidence.manager import EvidenceManager
from backend.tests.fixtures import (
    build_attack_pcap, build_log_suite, build_netflow_csv, build_squid_log,
    build_zeek_files, build_suricata_eve,
)


def _make_ctx(tmp_path: Path, settings: Settings, db: Database, bus: EventBus,
              ev: EvidenceManager, inv_id: str, task_id: str) -> AgentContext:
    work_dir = settings.investigations_dir / inv_id / "network_agent"
    work_dir.mkdir(parents=True, exist_ok=True)
    return AgentContext(
        investigation_id=inv_id, agent_id="network_agent", task_id=task_id,
        settings=settings, db=db, bus=bus, evidence=ev,
        cancel_event=asyncio.Event(), work_dir=work_dir,
    )


def _make_env(tmp_path: Path):
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = tmp_path
    s.groq_api_key = None
    s.settlement_seconds = 0.05
    s.beacon_min_connections = 5
    s.exfil_min_outbound_bytes = 5 * 1024 * 1024
    s.ensure_dirs()
    db = Database(s.db_path)
    bus = EventBus(db)
    ev = EvidenceManager(s, db)
    inv = db.create_investigation("Network test", "", "tester")
    return s, db, bus, ev, inv["investigation_id"]


@pytest.mark.asyncio
async def test_network_pcap_parsing_publishes_candidate_and_beacon(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    pcap_file = tmp_path / "attack.pcap"
    meta = build_attack_pcap(pcap_file, include_exfil=True)
    rec, _ = ev.ingest_path(inv_id, pcap_file, kind="network")

    task, _ = db.create_task(inv_id, "network_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:network_agent", max_attempts=1,
                             timeout_seconds=180)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    t0 = time.time()
    res = await NetworkAgent().run(ctx)
    dur = round(time.time() - t0, 2)

    assert isinstance(res, dict)
    assert res.get("processed_evidence", 0) >= 1
    counters = res.get("counters", {})
    # pcap parsing must produce packets and extracted payload
    assert counters.get("packets", 0) > 0 or counters.get("dns", 0) > 0 or counters.get("http", 0) > 0, counters
    assert counters.get("extracted", 0) >= 1, f"no extracted payload: {counters}"
    assert res.get("candidates", 0) >= 1, "extracted payload should be published as candidate"
    assert len(res.get("limitations", [])) == 0, f"unexpected limitations: {res.get('limitations')}"

    findings = db.list_findings(inv_id)
    types = {f.get("artifact_type") for f in findings}
    assert "possible_beaconing" in types, f"beaconing finding missing; types={types}"
    assert "network_payload" in types, f"network_payload finding missing; types={types}"

    cands = db.list_candidates(inv_id)
    stage2 = [c for c in cands if c["filename"] == "stage2.exe"]
    assert len(stage2) == 1
    assert stage2[0]["sha256"] == meta["payload_sha256"]

    print(f"network: {res['findings']} findings, {res['candidates']} candidates, "
          f"{res['counters']['flows']} flows in {dur}s")


@pytest.mark.asyncio
async def test_network_all_log_formats_parsed(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    logs = build_log_suite(tmp_path / "logs")
    n = 0
    for name, p in logs.items():
        files = p if isinstance(p, list) else [p]
        for f in files:
            ev.ingest_path(inv_id, f, kind="network")
            n += 1
    assert n >= 5, f"expected >=5 log files, got {n}"

    task, _ = db.create_task(inv_id, "network_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:network_agent", max_attempts=1,
                             timeout_seconds=180)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await NetworkAgent().run(ctx)

    counters = res.get("counters", {})
    # log parsing must produce some records (dns/http/alerts/flows)
    assert counters.get("dns", 0) > 0 or counters.get("http", 0) > 0 or counters.get("alerts", 0) > 0 or counters.get("flows", 0) > 0, counters
    assert counters.get("alerts", 0) > 0  # Suricata alerts
    assert counters.get("dns", 0) > 0     # Zeek DNS
    assert counters.get("http", 0) > 0    # HTTP records
    assert len(res.get("limitations", [])) == 0, f"unexpected limitations: {res.get('limitations')}"

    findings = db.list_findings(inv_id)
    types = {f.get("artifact_type") for f in findings}
    # Zeek conn records produce flow findings
    assert "ids_alert" in types
    assert "dns_resolution" in types or "suspicious_network_connection" in types
    print(f"logs: {res['findings']} findings, {counters} counters")


@pytest.mark.asyncio
async def test_netflow_csv_recognized(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    nf = build_netflow_csv(tmp_path / "netflow.csv")
    ev.ingest_path(inv_id, nf, kind="network")

    task, _ = db.create_task(inv_id, "network_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:network_agent", max_attempts=1,
                             timeout_seconds=180)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await NetworkAgent().run(ctx)
    counters = res.get("counters", {})
    assert counters.get("flows", 0) > 0, f"netflow flows not parsed: {counters}"
    assert len(res.get("limitations", [])) == 0, f"limitations: {res.get('limitations')}"
    print(f"netflow: {counters}")


@pytest.mark.asyncio
async def test_squid_proxy_recognized(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    sq = build_squid_log(tmp_path / "proxy.log")
    ev.ingest_path(inv_id, sq, kind="network")

    task, _ = db.create_task(inv_id, "network_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:network_agent", max_attempts=1,
                             timeout_seconds=180)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await NetworkAgent().run(ctx)
    counters = res.get("counters", {})
    assert counters.get("http", 0) > 0, f"squid http not parsed: {counters}"
    assert len(res.get("limitations", [])) == 0, f"limitations: {res.get('limitations')}"
    print(f"squid: {counters}")


@pytest.mark.asyncio
async def test_zeek_and_suricata_parsed(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    zeek_files = build_zeek_files(tmp_path / "zeek")
    eve = build_suricata_eve(tmp_path / "suricata")
    for f in zeek_files:
        ev.ingest_path(inv_id, f, kind="network")
    ev.ingest_path(inv_id, eve, kind="network")

    task, _ = db.create_task(inv_id, "network_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:network_agent", max_attempts=1,
                             timeout_seconds=180)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await NetworkAgent().run(ctx)
    counters = res.get("counters", {})
    assert counters.get("dns", 0) > 0 or counters.get("records", 0) > 0
    assert counters.get("alerts", 0) > 0
    assert len(res.get("limitations", [])) == 0, f"limitations: {res.get('limitations')}"
    print(f"zeek+suricata: {counters}")


@pytest.mark.asyncio
async def test_network_no_heuristic_failures(tmp_path):
    s, db, bus, ev, inv_id = _make_env(tmp_path)
    pcap_file = tmp_path / "attack.pcap"
    build_attack_pcap(pcap_file, include_exfil=True)
    ev.ingest_path(inv_id, pcap_file, kind="network")
    logs = build_log_suite(tmp_path / "logs")
    for name, p in logs.items():
        files = p if isinstance(p, list) else [p]
        for f in files:
            ev.ingest_path(inv_id, f, kind="network")

    task, _ = db.create_task(inv_id, "network_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:network_agent", max_attempts=1,
                             timeout_seconds=180)
    ctx = _make_ctx(tmp_path, s, db, bus, ev, inv_id, task["task_id"])
    res = await NetworkAgent().run(ctx)
    # every heuristic step must succeed; no "failed internally" limitations
    bad = [l for l in res.get("limitations", []) if "failed internally" in l]
    assert bad == [], f"heuristic failures: {bad}"
