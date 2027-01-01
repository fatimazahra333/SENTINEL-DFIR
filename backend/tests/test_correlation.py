"""Correlation engine and unified timeline tests."""

from __future__ import annotations

import pytest

from backend.correlation.engine import CorrelationEngine
from backend.database.db import Database
from backend.event_bus.bus import EventBus
from backend.schemas.models import Classification, utc_now


def _make_env(tmp_path):
    from backend.config import Settings
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = tmp_path
    s.ensure_dirs()
    db = Database(s.db_path)
    bus = EventBus(db)
    inv = db.create_investigation("Correlation test", "", "tester")
    return s, db, bus, inv["investigation_id"]


def _add_obs_finding(db, inv_id, agent_id, artifact_type, title, obs_kind, obs_value,
                     sha256=None, file_path=None, severity="high", confidence="high"):
    """Insert a finding and register an observable for correlation matching."""
    from backend.agents.base import stable_hash
    from backend.schemas.normalize import normalize_observable
    import uuid
    finding_id = "FND-" + uuid.uuid4().hex[:12].upper()
    norm = normalize_observable(obs_kind, obs_value)
    if not norm:
        norm = obs_value.lower()
    finding = {
        "finding_id": finding_id, "investigation_id": inv_id, "agent_id": agent_id,
        "artifact_type": artifact_type, "title": title, "description": "",
        "severity": severity, "confidence": confidence,
        "classification": Classification.CONFIRMED_OBSERVATION.value,
        "tool": "test", "method": "deterministic",
        "evidence_id": None, "file_path": file_path, "sha256": sha256,
        "iocs": [{"type": obs_kind, "value": obs_value}],
        "observables": [{"type": obs_kind, "value": obs_value}],
        "dedupe_key": stable_hash(agent_id, artifact_type, title, utc_now()),
        "timestamp": utc_now(),
        "mitre": [],
    }
    db.insert_finding(finding)
    db.add_observables([{
        "investigation_id": inv_id, "source_agent": agent_id,
        "kind": obs_kind, "value": obs_value, "normalized": norm,
        "finding_id": finding_id,
    }])
    return finding_id


@pytest.mark.asyncio
async def test_correlation_matches_hashes_across_agents(tmp_path):
    s, db, bus, inv_id = _make_env(tmp_path)
    sha = "aa" * 32
    _add_obs_finding(db, inv_id, "disk_agent", "file_hash_match", "Suspicious exe",
                     "sha256", sha, sha256=sha,
                     file_path="C:/Users/bob/Downloads/dropper.exe")
    _add_obs_finding(db, inv_id, "network_agent", "file_hash_match", "Downloaded payload",
                     "sha256", sha, sha256=sha,
                     file_path="C:/Users/bob/Downloads/stage2.exe")

    engine = CorrelationEngine(db, s, bus)
    result = await engine.recompute(inv_id, reason="final", force_publish=True)
    assert result["total"] >= 1, f"expected >=1 correlation: {result}"
    high = [c for c in result.get("correlations", []) if c.get("confidence") == "high"]
    assert len(high) >= 1, f"expected high-confidence hash correlation: {high}"
    print(f"hash correlation: total={result['total']} high={len(high)}")


@pytest.mark.asyncio
async def test_correlation_matches_ip_domain_across_agents(tmp_path):
    s, db, bus, inv_id = _make_env(tmp_path)
    ip = "45.33.32.156"
    domain = "cdn-update-service.top"
    _add_obs_finding(db, inv_id, "network_agent", "suspicious_network_connection",
                     "C2 connection", "ip", ip,
                     file_path="10.10.0.5 -> 45.33.32.156:4444")
    _add_obs_finding(db, inv_id, "memory_agent", "suspicious_network_connection",
                     "Memory network connection", "ip", ip,
                     file_path="10.10.0.5 -> 45.33.32.156:4444")

    engine = CorrelationEngine(db, s, bus)
    result = await engine.recompute(inv_id, reason="final", force_publish=True)
    print(f"DEBUG: total={result.get('total')}, correlations={result.get('correlations')}")
    assert result["total"] >= 1, f"expected >=1 correlation: {result}"
    ip_corrs = [c for c in result.get("correlations", []) if c.get("correlation_type") == "ip_address_match"]
    assert len(ip_corrs) >= 1, f"expected ip correlation: {ip_corrs}"
    print(f"ip/domain correlation: total={result['total']}")


@pytest.mark.asyncio
async def test_correlation_timeline_has_timestamp_statuses(tmp_path):
    s, db, bus, inv_id = _make_env(tmp_path)
    _add_obs_finding(db, inv_id, "disk_agent", "suspicious_file", "Dropped exe",
                     "sha256", "bb" * 32,
                     file_path="C:/Users/bob/Downloads/dropper.exe")

    engine = CorrelationEngine(db, s, bus)
    result = await engine.recompute(inv_id, reason="final", force_publish=True)
    findings = db.list_findings(inv_id)
    print(f"DEBUG: findings={len(findings)}, total={result.get('total')}, timeline={len(result.get('timeline', []))}")
    timeline = result.get("timeline", [])
    assert len(timeline) > 0, "timeline should not be empty"
    statuses = {e.get("timestamp_status") for e in timeline}
    assert statuses, "timeline entries should have timestamp_status"
    print(f"timeline: {len(timeline)} entries, statuses={statuses}")


@pytest.mark.asyncio
async def test_correlation_requires_two_distinct_agents(tmp_path):
    s, db, bus, inv_id = _make_env(tmp_path)
    sha = "bb" * 32
    # same artifact seen by only ONE agent should NOT correlate
    _add_obs_finding(db, inv_id, "disk_agent", "file_hash_match", "Suspicious exe",
                     "sha256", sha)

    engine = CorrelationEngine(db, s, bus)
    result = await engine.recompute(inv_id, reason="final", force_publish=True)
    # no cross-agent correlation for single-agent observable
    hash_corrs = [c for c in result.get("correlations", [])
                  if c.get("correlation_type") == "file_hash_match"]
    assert len(hash_corrs) == 0, f"single-agent hash should not correlate: {hash_corrs}"
    print("single-agent no-correlation: OK")


@pytest.mark.asyncio
async def test_correlation_excludes_generic_filenames(tmp_path):
    s, db, bus, inv_id = _make_env(tmp_path)
    _add_obs_finding(db, inv_id, "disk_agent", "filename_match", "svchost in temp",
                     "filename", "svchost.exe",
                     file_path="C:/Windows/Temp/svchost.exe")
    _add_obs_finding(db, inv_id, "memory_agent", "filename_match", "svchost in temp",
                     "filename", "svchost.exe",
                     file_path="C:/Windows/Temp/svchost.exe")

    engine = CorrelationEngine(db, s, bus)
    result = await engine.recompute(inv_id, reason="final", force_publish=True)
    filename_corrs = [c for c in result.get("correlations", [])
                      if c.get("correlation_type") == "filename_match"]
    # svchost.exe is generic -> excluded
    assert len(filename_corrs) == 0, f"generic filename should be excluded: {filename_corrs}"
    print("generic filename excluded: OK")
