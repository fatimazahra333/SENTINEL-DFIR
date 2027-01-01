"""Evidence ingestion, integrity, traversal-protection and dedupe tests."""

from __future__ import annotations

import asyncio
import hashlib
import io
import os
import zipfile
from pathlib import Path
from typing import Any, Dict

import pytest

from backend.config import Settings
from backend.database.db import Database
from backend.event_bus.bus import EventBus
from backend.evidence.manager import (
    EvidenceError, EvidenceIntegrityError, EvidenceLimitError,
    EvidenceManager, inspect_zip_safety, read_zip_member_limited, safe_filename,
)
from backend.tests.fixtures import build_disk_zip, build_traversal_zip


def _make_env(tmp_path: Path):
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = tmp_path
    s.ensure_dirs()
    db = Database(s.db_path)
    ev = EvidenceManager(s, db)
    inv = db.create_investigation("Evidence test", "", "tester")
    return s, db, ev, inv["investigation_id"]


def _write(tmp_path: Path, name: str, data: bytes) -> Path:
    p = tmp_path / name
    p.write_bytes(data)
    return p


# --------------------------------------------------------------------------- #
# ingestion / integrity
# --------------------------------------------------------------------------- #
def test_ingest_bytes_returns_verified_record(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    data = b"synthetic disk evidence content for integrity testing"
    rec, created = ev.ingest_bytes(inv_id, "host.zip", data, kind="disk")
    assert created is True
    assert rec["sha256"] == hashlib.sha256(data).hexdigest()
    assert rec["kind"] == "disk"
    assert rec["size_bytes"] == len(data)
    assert rec["original_filename"] == "host.zip"
    assert rec["stored_relpath"] is not None

    # stored copy is readable and verifies
    path = ev.resolve_copy(rec["evidence_id"])
    assert path.is_file()
    ok, detail = ev.verify(rec["evidence_id"])
    assert ok is True
    assert "verified" in detail.lower() or ok is True


def test_ingest_duplicate_is_detected(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    data = b"duplicate artifact content"
    rec1, created1 = ev.ingest_bytes(inv_id, "a.bin", data, kind="disk")
    assert created1 is True
    rec2, created2 = ev.ingest_bytes(inv_id, "b.bin", data, kind="disk")
    assert created2 is False  # same sha -> deduped
    assert rec2["evidence_id"] == rec1["evidence_id"]


def test_ingest_path_works_for_local_file(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    f = _write(tmp_path, "local.bin", b"local file content")
    rec, created = ev.ingest_path(inv_id, f, kind="memory")
    assert created is True
    assert rec["sha256"] == hashlib.sha256(b"local file content").hexdigest()


def test_ingest_missing_path_raises(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    with pytest.raises(EvidenceError):
        ev.ingest_path(inv_id, tmp_path / "does_not_exist.bin", kind="disk")


def test_verify_all_checks_every_stored_copy(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    ev.ingest_bytes(inv_id, "x.bin", b"content one")
    ev.ingest_bytes(inv_id, "y.bin", b"content two")
    results = ev.verify_all(inv_id)
    assert len(results) == 2
    assert all(r["ok"] for r in results)


def test_tampered_copy_is_detected(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    rec, _ = ev.ingest_bytes(inv_id, "tamper.bin", b"original content")
    path = ev._abs_data_path(rec["stored_relpath"])
    # stored copy is read-only; temporarily make writable to simulate tampering
    path.chmod(0o644)
    path.write_bytes(b"corrupted content")
    ok, detail = ev.verify(rec["evidence_id"])
    assert ok is False


# --------------------------------------------------------------------------- #
# ZIP path-traversal protection
# --------------------------------------------------------------------------- #
def test_zip_traversal_is_rejected_at_safety_level(tmp_path):
    """The core traversal protection: inspect_zip_safety rejects .. members."""
    zb = build_traversal_zip()
    import zipfile as _zipfile
    import io
    zf = _zipfile.ZipFile(io.BytesIO(zb))
    infos, warnings = inspect_zip_safety(zf, max_members=100, max_total_bytes=16 * 1024 * 1024)
    assert any("escape" in w.lower() or "traversal" in w.lower() or ".." in w for w in warnings)
    # safe member ok.txt should still be in infos
    assert any("ok.txt" in (i.filename or "") for i in infos)
    zf.close()


def test_ingest_zip_scans_safe_members(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    zb = build_disk_zip()
    zpath = tmp_path / "disk.zip"
    zpath.write_bytes(zb)
    rec, _ = ev.ingest_path(inv_id, zpath, kind="disk")
    assert rec is not None
    assert rec["kind"] == "disk"
    assert hashlib.sha256(zb).hexdigest() == rec["sha256"]


@pytest.mark.asyncio
async def test_disk_agent_rejects_traversal_zip(tmp_path):
    """Disk agent scans a traversal ZIP and records rejected members without crashing."""
    s, db, ev, inv_id = _make_env(tmp_path)
    zb = build_traversal_zip()
    rec, _ = ev.ingest_bytes(inv_id, "traversal.zip", zb, kind="disk")

    from backend.agents.base import AgentContext
    from backend.agents.disk_agent.agent import DiskAgent
    task, _ = db.create_task(inv_id, "disk_agent", "primary_agent",
                             dedupe_key=f"primary:{inv_id}:disk_agent", max_attempts=1,
                             timeout_seconds=60)
    ctx = AgentContext(investigation_id=inv_id, agent_id="disk_agent", task_id=task["task_id"],
                       settings=s, db=db, bus=EventBus(db), evidence=ev,
                       cancel_event=asyncio.Event(),
                       work_dir=s.investigations_dir / inv_id / "disk_agent")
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


def test_ingest_zip_scans_safe_members(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    zb = build_disk_zip()
    zpath = tmp_path / "disk.zip"
    zpath.write_bytes(zb)
    rec, _ = ev.ingest_path(inv_id, zpath, kind="disk")
    assert rec is not None
    assert rec["kind"] == "disk"
    assert hashlib.sha256(zb).hexdigest() == rec["sha256"]


def test_safe_filename_strips_dangerous_chars():
    assert safe_filename("../../../etc/passwd") != "../../../etc/passwd"
    assert safe_filename("normal file name.txt") == "normal file name.txt"
    assert safe_filename("") == "artifact.bin"


# --------------------------------------------------------------------------- #
# analysis copies
# --------------------------------------------------------------------------- #
def test_save_and_resolve_analysis_copy(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    data = b"extracted malware candidate bytes"
    info = ev.save_analysis_copy(inv_id, data, "candidate.exe")
    relpath = info["analysis_copy_relpath"]
    assert relpath is not None
    path = ev.resolve_analysis_copy(relpath)
    assert path.read_bytes() == data
    # filename contains sha256 prefix
    assert path.stem.startswith(hashlib.sha256(data).hexdigest()[:16])


def test_save_analysis_copy_is_deduped_by_hash(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    data = b"deduped artifact"
    r1 = ev.save_analysis_copy(inv_id, data, "a.exe")
    r2 = ev.save_analysis_copy(inv_id, data, "b.exe")
    assert r1["analysis_copy_relpath"] == r2["analysis_copy_relpath"]  # same location for same hash
    assert r1["sha256"] == r2["sha256"]


# --------------------------------------------------------------------------- #
# sha256_file robustness
# --------------------------------------------------------------------------- #
def test_sha256_file_matches_ingest_record(tmp_path):
    from backend.evidence.manager import sha256_file
    s, db, ev, inv_id = _make_env(tmp_path)
    data = b"hashability test content"
    rec, _ = ev.ingest_bytes(inv_id, "h.bin", data)
    path = ev._abs_data_path(rec["stored_relpath"])
    assert sha256_file(path) == rec["sha256"]


def test_empty_file_hash(tmp_path):
    from backend.evidence.manager import sha256_file
    f = _write(tmp_path, "empty.bin", b"")
    assert sha256_file(f) == hashlib.sha256(b"").hexdigest()


# --------------------------------------------------------------------------- #
# directory snapshot
# --------------------------------------------------------------------------- #
def test_ingest_directory_snapshots_to_zip(tmp_path):
    s, db, ev, inv_id = _make_env(tmp_path)
    d = tmp_path / "mountdir"
    d.mkdir()
    (d / "a.txt").write_bytes(b"file a")
    (d / "sub").mkdir()
    (d / "sub" / "b.txt").write_bytes(b"file b")
    rec, created = ev.ingest_directory(inv_id, d)
    assert created is True
    assert rec["kind"] == "disk"
    assert rec["metadata"].get("directory_snapshot") is True
    assert rec["metadata"].get("member_count") == 2
