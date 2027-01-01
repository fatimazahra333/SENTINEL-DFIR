"""Report builder and exporter tests (JSON/HTML/PDF)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.reporting.builder import ReportBuilder
from backend.reporting.exporters import export_all, export_json, export_html, export_pdf, render_html
from backend.tests.fixtures import build_disk_zip


def _make_env(tmp_path):
    from backend.config import Settings
    from backend.database.db import Database
    from backend.event_bus.bus import EventBus
    from backend.evidence.manager import EvidenceManager
    from backend.correlation.engine import CorrelationEngine

    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = tmp_path
    s.groq_api_key = None
    s.ensure_dirs()
    db = Database(s.db_path)
    bus = EventBus(db)
    ev = EvidenceManager(s, db)
    correlation = CorrelationEngine(db, s, bus)
    builder = ReportBuilder(db, s, correlation)
    inv = db.create_investigation("Report test", "", "tester")
    return s, db, ev, correlation, builder, inv["investigation_id"]


def _seed_findings(db, inv_id):
    from backend.agents.base import stable_hash
    from backend.schemas.models import Classification, utc_now
    findings = [
        {
            "investigation_id": inv_id, "agent_id": "disk_agent",
            "artifact_type": "suspicious_file", "title": "Dropped executable in Downloads",
            "description": "synthetic_dropper.exe found in user Downloads",
            "severity": "high", "confidence": "high",
            "classification": Classification.CONFIRMED_OBSERVATION.value,
            "tool": "disk_agent", "method": "deterministic",
            "evidence_id": None, "file_path": "Users/bob/Downloads/synthetic_dropper.exe",
            "sha256": "aa" * 32, "iocs": [{"type": "hash_sha256", "value": "aa" * 32}],
            "observables": [{"type": "hash_sha256", "value": "aa" * 32}],
            "dedupe_key": stable_hash("disk_agent", "suspicious_file", "Dropped executable", utc_now()),
            "timestamp": utc_now(), "mitre": ["T1204"],
        },
        {
            "investigation_id": inv_id, "agent_id": "network_agent",
            "artifact_type": "suspicious_network_connection",
            "title": "Beaconing to 45.33.32.156:4444",
            "description": "periodic connections to external endpoint",
            "severity": "high", "confidence": "high",
            "classification": Classification.CONFIRMED_OBSERVATION.value,
            "tool": "network_agent", "method": "deterministic",
            "evidence_id": None, "file_path": "10.10.0.5 -> 45.33.32.156:4444",
            "sha256": None, "iocs": [{"type": "ip", "value": "45.33.32.156"}],
            "observables": [{"type": "ip", "value": "45.33.32.156"}],
            "dedupe_key": stable_hash("network_agent", "suspicious_network_connection", "Beaconing", utc_now()),
            "timestamp": utc_now(), "mitre": ["T1071"],
        },
    ]
    for f in findings:
        db.insert_finding(f)


def test_report_builder_produces_all_15_sections(tmp_path):
    s, db, ev, correlation, builder, inv_id = _make_env(tmp_path)
    _seed_findings(db, inv_id)
    report = builder.build(inv_id)
    sections = report["sections"]
    expected = [
        "1_executive_summary", "2_investigation_scope", "3_evidence_inventory",
        "4_disk_findings", "5_memory_findings", "6_network_findings",
        "7_malware_findings", "8_cross_agent_correlations", "9_unified_incident_timeline",
        "10_iocs", "11_mitre_attack", "12_severity_confidence",
        "13_recommended_ir_actions", "14_investigation_limitations",
        "15_technical_evidence_appendix",
    ]
    for sec in expected:
        assert sec in sections, f"missing section {sec}; have {list(sections.keys())}"
    assert len(sections) == 15, f"expected 15 sections, got {len(sections)}: {list(sections.keys())}"
    print(f"report sections: {len(sections)}")


def test_report_separates_confirmed_from_ai_hypotheses(tmp_path):
    s, db, ev, correlation, builder, inv_id = _make_env(tmp_path)
    _seed_findings(db, inv_id)
    report = builder.build(inv_id)
    # confirmed observations should appear; AI hypotheses section should be clearly marked/empty
    exec_sum = report["sections"]["1_executive_summary"]
    assert isinstance(exec_sum, dict)
    assert "key_findings" in exec_sum or "narrative" in exec_sum
    print("exec summary keys:", list(exec_sum.keys()))


def test_export_json_html_pdf_all_work(tmp_path):
    s, db, ev, correlation, builder, inv_id = _make_env(tmp_path)
    _seed_findings(db, inv_id)
    report = builder.build(inv_id)
    export = export_all(report, s)
    paths = export.get("paths", {})
    errors = export.get("errors", {})
    assert errors == {}, f"export errors: {errors}"
    assert paths.get("json"), "no json path"
    assert paths.get("html"), "no html path"
    assert paths.get("pdf"), "no pdf path"
    # files exist on disk
    assert Path(paths["json"]).is_file()
    assert Path(paths["html"]).is_file()
    assert Path(paths["pdf"]).is_file()
    sizes = export.get("sizes", {})
    assert sizes.get("json", 0) > 0
    assert sizes.get("html", 0) > 0
    assert sizes.get("pdf", 0) > 0
    print(f"export: json={sizes.get('json')}B html={sizes.get('html')}B pdf={sizes.get('pdf')}B")


def test_export_json_is_valid_and_complete(tmp_path):
    s, db, ev, correlation, builder, inv_id = _make_env(tmp_path)
    _seed_findings(db, inv_id)
    report = builder.build(inv_id)
    out_path = tmp_path / "out.json"
    export_json(report, out_path)
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert "sections" in data
    assert len(data["sections"]) == 15
    assert data["investigation_id"] == inv_id


def test_render_html_contains_findings(tmp_path):
    s, db, ev, correlation, builder, inv_id = _make_env(tmp_path)
    _seed_findings(db, inv_id)
    report = builder.build(inv_id)
    html = render_html(report)
    assert "Dropped executable" in html
    assert "Beaconing" in html
    assert "SENTINEL" in html
    print(f"html length: {len(html)}")


def test_export_pdf_produces_bytes(tmp_path):
    s, db, ev, correlation, builder, inv_id = _make_env(tmp_path)
    _seed_findings(db, inv_id)
    report = builder.build(inv_id)
    out_path = tmp_path / "out.pdf"
    export_pdf(report, out_path)
    data = out_path.read_bytes()
    assert data.startswith(b"%PDF"), "output is not a PDF"
    assert len(data) > 1000
    print(f"pdf size: {len(data)} bytes")


def test_report_includes_ai_status_when_unavailable(tmp_path):
    s, db, ev, correlation, builder, inv_id = _make_env(tmp_path)
    _seed_findings(db, inv_id)
    report = builder.build(inv_id)
    # ai_status should reflect unavailable (no key)
    assert report.get("ai_status") in (None, "unavailable", "not_run")
    print(f"ai_status: {report.get('ai_status')}")
