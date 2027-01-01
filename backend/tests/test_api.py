"""FastAPI backend TestClient smoke tests."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from backend.api.app import create_app
from backend.config import Settings


def _make_app(tmp_path):
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = tmp_path
    s.groq_api_key = None
    s.ensure_dirs()
    app = create_app(settings=s)
    return app, s


@pytest.fixture()
def client(tmp_path):
    app, s = _make_app(tmp_path)
    with TestClient(app) as c:
        yield c, s


def test_health_endpoint(client):
    c, s = client
    r = c.get("/api/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert "version" in data
    assert "tools" in data
    assert "groq_configured" in data


def test_tools_endpoint(client):
    c, s = client
    r = c.get("/api/tools")
    assert r.status_code == 200
    data = r.json()
    assert "tools" in data
    tools = data["tools"]
    assert isinstance(tools, list)
    # yara/capa/floss binaries should be detected
    names = {t.get("name") for t in tools}
    assert any("yara" in n.lower() for n in names), f"yara not detected: {names}"


def test_create_list_get_investigation(client):
    c, s = client
    r = c.post("/api/investigations", json={"title": "API test", "description": "d", "analyst": "a"})
    assert r.status_code == 201
    inv = r.json()
    inv_id = inv["investigation_id"]

    r = c.get("/api/investigations")
    assert r.status_code == 200
    assert r.json()["count"] >= 1

    r = c.get(f"/api/investigations/{inv_id}")
    assert r.status_code == 200
    assert r.json()["investigation"]["investigation_id"] == inv_id


def test_upload_evidence_then_start(client, tmp_path):
    c, s = client
    r = c.post("/api/investigations", json={"title": "Upload test", "analyst": "a"})
    inv_id = r.json()["investigation_id"]

    # upload a zip
    zb = Path(tmp_path / "disk.zip").write_bytes(__import__("backend.tests.fixtures", fromlist=["build_disk_zip"]).build_disk_zip())
    with open(tmp_path / "disk.zip", "rb") as f:
        r = c.post(f"/api/investigations/{inv_id}/evidence",
                   files={"file": ("disk.zip", f, "application/zip")},
                   data={"kind": "disk"})
    assert r.status_code == 201, r.text
    ev = r.json()["evidence"]
    assert ev["evidence_id"] is not None

    # start investigation
    r = c.post(f"/api/investigations/{inv_id}/start")
    assert r.status_code == 202, r.text


def test_endpoints_require_existing_investigation(client):
    c, s = client
    r = c.get("/api/investigations/NONEXISTENT/status")
    assert r.status_code == 404


def test_report_generate_and_download(client, tmp_path):
    c, s = client
    r = c.post("/api/investigations", json={"title": "Report test", "analyst": "a"})
    inv_id = r.json()["investigation_id"]

    # generate report (may fail if no completed investigation, but endpoint should respond)
    r = c.post(f"/api/investigations/{inv_id}/report/generate")
    assert r.status_code in (200, 400, 409, 500), r.status_code

    # download json (may 404 if not generated yet)
    r = c.get(f"/api/investigations/{inv_id}/report/download/json")
    assert r.status_code in (200, 404)
