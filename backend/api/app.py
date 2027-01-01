"""FastAPI backend for SENTINEL DFIR.

Endpoints cover the investigation lifecycle (create -> upload/ingest evidence ->
start -> monitor -> reports) plus a minimal static frontend. Long-running work
happens in the orchestrator (agents + event subscribers); API handlers only
persist small records or stream/copy evidence through the EvidenceManager.
"""

from __future__ import annotations

import asyncio
import json
import logging
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import (
    FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from backend.config import Settings, get_settings
from backend.evidence.manager import (
    EvidenceError, EvidenceIntegrityError, EvidenceLimitError,
)
from backend.forensic_tools.registry import tool_status
from backend.orchestrator.orchestrator import (
    InvestigationNotFound, InvalidStateError, Orchestrator, OrchestratorError, PRIMARY_AGENTS,
)
from backend.reporting.builder import ReportBuilder
from backend.reporting.exporters import export_all, export_html, export_json, export_pdf, render_html, report_paths
from backend.schemas.models import InvestigationCreate, utc_now

logger = logging.getLogger(__name__)
APP_VERSION = "1.0.0"


class EvidencePathRequest(BaseModel):
    path: str = Field(min_length=1, max_length=1000)
    kind: Optional[str] = Field(default=None, max_length=32)


class AIManualRequest(BaseModel):
    focus: Optional[str] = Field(default=None, max_length=1000)


def _brief_task(t: Dict[str, Any]) -> Dict[str, Any]:
    res = t.get("result") or {}
    payload = t.get("payload") or {}
    return {
        "task_id": t["task_id"], "investigation_id": t["investigation_id"], "agent_id": t["agent_id"],
        "kind": t["kind"], "status": t["status"], "attempts": t.get("attempts"),
        "max_attempts": t.get("max_attempts"), "timeout_seconds": t.get("timeout_seconds"),
        "error": t.get("error"), "created_at": t.get("created_at"), "updated_at": t.get("updated_at"),
        "started_at": t.get("started_at"), "finished_at": t.get("finished_at"),
        "candidate_id": payload.get("candidate_id"), "payload": payload,
        "result_summary": {k: v for k, v in res.items() if isinstance(v, (str, int, float, bool)) or v is None}
        if isinstance(res, dict) else {},
    }


def _latest_progress(db, investigation_id: str) -> Dict[str, Any]:
    events = db.list_events(investigation_id=investigation_id, event_types=["AGENT_PROGRESS"], limit=4000)
    progress: Dict[str, Any] = {}
    for ev in events:
        p = ev.get("payload") or {}
        aid = p.get("agent_id")
        if aid:
            progress[aid] = {**p, "seq": ev["seq"], "timestamp": ev["timestamp"]}
    return progress


def _status_payload(orch: Orchestrator, investigation_id: str) -> Dict[str, Any]:
    db = orch.db
    inv = db.get_investigation(investigation_id)
    if inv is None:
        raise InvestigationNotFound(investigation_id)
    tasks = db.list_tasks(investigation_id)
    summary = inv.get("summary") or {}
    agent_status: Dict[str, Any] = {}
    for aid in PRIMARY_AGENTS:
        t = next((x for x in tasks if x["agent_id"] == aid and x["kind"] == "primary_agent"), None)
        if t:
            agent_status[aid] = {
                "status": t["status"], "task_id": t["task_id"], "attempts": t.get("attempts"),
                "max_attempts": t.get("max_attempts"), "error": t.get("error"),
                "started_at": t.get("started_at"), "finished_at": t.get("finished_at"),
            }
        else:
            agent_status[aid] = {"status": "not_started"}
    cands = db.list_candidates(investigation_id)
    analyzed = sum(1 for c in cands if c["status"] == "completed")
    failed = sum(1 for c in cands if c["status"] == "failed")
    running = sum(1 for c in cands if c["status"] == "analyzing")
    waiting = sum(1 for c in cands if c["status"] == "pending")
    if not cands:
        mal_status = "idle" if inv["status"] not in ("created",) else "not_started"
    elif waiting or running:
        mal_status = "running"
    elif analyzed == 0 and failed > 0:
        mal_status = "failed"
    else:
        mal_status = "completed"
    if instrument := summary.get("agent_status", {}).get("malware_agent"):
        if inv["status"] in ("completed", "failed") and mal_status in ("running",):
            mal_status = instrument.get("status", mal_status)
    agent_status["malware_agent"] = {
        "status": mal_status, "mode": "event-driven", "candidates": len(cands), "analyzed": analyzed,
        "failed": failed, "pending": waiting, "running": running,
    }
    if inv["status"] in ("completed", "failed") and summary.get("agent_status"):
        for aid in PRIMARY_AGENTS:
            if aid in summary["agent_status"]:
                agent_status[aid] = {**agent_status[aid], **summary["agent_status"][aid]}
        if "malware_agent" in summary["agent_status"]:
            agent_status["malware_agent"] = summary["agent_status"]["malware_agent"]
    return {
        "investigation": inv,
        "counts": db.investigation_counts(investigation_id),
        "tasks": [_brief_task(t) for t in tasks],
        "agents": agent_status,
        "progress": _latest_progress(db, investigation_id),
        "is_active": orch.is_running(investigation_id),
        "last_event_seq": db.last_event_seq(investigation_id),
        "summary": summary,
    }


def create_app(settings: Optional[Settings] = None, orchestrator: Optional[Orchestrator] = None) -> FastAPI:
    settings = settings or get_settings()
    settings.ensure_dirs()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        orch = orchestrator or Orchestrator(settings)
        app.state.orchestrator = orch
        app.state.settings = settings
        try:
            recovered = await orch.recover_interrupted()
            if recovered:
                logger.warning("recovered interrupted investigations at startup: %s", recovered)
        except Exception:
            logger.exception("startup recovery failed")
        try:
            yield
        finally:
            try:
                await orch.shutdown()
            except Exception:
                logger.exception("orchestrator shutdown failed")

    app = FastAPI(
        title="SENTINEL DFIR", version=APP_VERSION,
        description="Autonomous multi-agent digital forensics & incident response platform (deterministic core + optional Groq reasoning).",
        lifespan=lifespan,
    )

    # ------------------------------------------------------------------ #
    # error handlers
    # ------------------------------------------------------------------ #
    @app.exception_handler(InvestigationNotFound)
    async def _not_found(_request: Request, exc: InvestigationNotFound):
        return JSONResponse(status_code=404, content={"detail": f"Investigation not found: {exc}"})

    @app.exception_handler(InvalidStateError)
    async def _invalid_state(_request: Request, exc: InvalidStateError):
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(EvidenceLimitError)
    async def _limit(_request: Request, exc: EvidenceLimitError):
        return JSONResponse(status_code=413, content={"detail": str(exc)})

    @app.exception_handler(EvidenceIntegrityError)
    async def _integrity(_request: Request, exc: EvidenceIntegrityError):
        return JSONResponse(status_code=409, content={"detail": str(exc)})

    @app.exception_handler(EvidenceError)
    async def _evidence_err(_request: Request, exc: EvidenceError):
        return JSONResponse(status_code=400, content={"detail": str(exc)})

    def orch() -> Orchestrator:
        return app.state.orchestrator

    def require_inv(investigation_id: str) -> Dict[str, Any]:
        inv = orch().db.get_investigation(investigation_id)
        if inv is None:
            raise InvestigationNotFound(investigation_id)
        return inv

    # ------------------------------------------------------------------ #
    # health / meta
    # ------------------------------------------------------------------ #
    @app.get("/api/health")
    async def health() -> Dict[str, Any]:
        o = orch()
        return {
            "status": "ok", "version": APP_VERSION, "time": utc_now(),
            "settings": settings.as_public_dict(),
            "groq_configured": bool(o.groq.client.api_key),
            "tools": tool_status(settings, probe_versions=False),
            "active_runs": o.active_run_ids(),
        }

    @app.get("/api/tools")
    async def tools() -> Dict[str, Any]:
        return {"tools": tool_status(settings, probe_versions=False), "time": utc_now()}

    # ------------------------------------------------------------------ #
    # investigations
    # ------------------------------------------------------------------ #
    @app.post("/api/investigations", status_code=201)
    async def create_investigation(body: InvestigationCreate) -> Dict[str, Any]:
        inv = orch().db.create_investigation(body.title, body.description, body.analyst)
        inv["counts"] = orch().db.investigation_counts(inv["investigation_id"])
        return inv

    @app.get("/api/investigations")
    async def list_investigations() -> Dict[str, Any]:
        db = orch().db
        out = []
        for inv in db.list_investigations():
            out.append({**inv, "counts": db.investigation_counts(inv["investigation_id"]),
                        "is_active": orch().is_running(inv["investigation_id"])})
        return {"investigations": out, "count": len(out)}

    @app.get("/api/investigations/{investigation_id}")
    async def get_investigation(investigation_id: str) -> Dict[str, Any]:
        return _status_payload(orch(), investigation_id)

    @app.get("/api/investigations/{investigation_id}/status")
    async def get_status(investigation_id: str) -> Dict[str, Any]:
        return _status_payload(orch(), investigation_id)

    # ------------------------------------------------------------------ #
    # evidence upload / ingestion
    # ------------------------------------------------------------------ #
    @app.post("/api/investigations/{investigation_id}/evidence", status_code=201)
    async def upload_evidence(
        investigation_id: str,
        file: UploadFile = File(...),
        kind: Optional[str] = Form(default=None),
    ) -> Dict[str, Any]:
        inv = require_inv(investigation_id)
        if inv["status"] != "created":
            raise InvalidStateError("Evidence can only be added before the investigation is started")
        if not file.filename:
            raise EvidenceError("Uploaded file has no filename")
        try:
            rec, created = await run_in_threadpool(
                orch().evidence.ingest_stream, investigation_id, file.filename, file.file,
                kind=kind or None, source="upload",
            )
        finally:
            try:
                await file.close()
            except Exception:
                pass
        return {"evidence": rec, "created": created, "deduplicated": not created}

    @app.post("/api/investigations/{investigation_id}/evidence/path", status_code=201)
    async def ingest_path(investigation_id: str, body: EvidencePathRequest) -> Dict[str, Any]:
        inv = require_inv(investigation_id)
        if inv["status"] != "created":
            raise InvalidStateError("Evidence can only be added before the investigation is started")
        src = Path(body.path)
        if src.is_dir():
            rec, created = await run_in_threadpool(
                orch().evidence.ingest_directory, investigation_id, src)
        elif src.is_file():
            rec, created = await run_in_threadpool(
                orch().evidence.ingest_path, investigation_id, src, kind=body.kind or None)
        else:
            raise EvidenceError(f"Path not found: {body.path}")
        return {"evidence": rec, "created": created, "deduplicated": not created}

    @app.get("/api/investigations/{investigation_id}/evidence")
    async def list_evidence(investigation_id: str) -> Dict[str, Any]:
        require_inv(investigation_id)
        items = orch().db.list_evidence(investigation_id)
        return {"evidence": items, "count": len(items)}

    @app.post("/api/investigations/{investigation_id}/evidence/verify")
    async def verify_evidence(investigation_id: str) -> Dict[str, Any]:
        require_inv(investigation_id)
        results = await run_in_threadpool(orch().evidence.verify_all, investigation_id)
        return {"results": results, "all_ok": all(r["ok"] for r in results), "checked_at": utc_now()}

    # ------------------------------------------------------------------ #
    # start / cancel
    # ------------------------------------------------------------------ #
    @app.post("/api/investigations/{investigation_id}/start", status_code=202)
    async def start_investigation(investigation_id: str) -> Dict[str, Any]:
        await orch().start_investigation(investigation_id)
        return _status_payload(orch(), investigation_id)

    @app.post("/api/investigations/{investigation_id}/cancel")
    async def cancel_investigation(investigation_id: str) -> Dict[str, Any]:
        await orch().cancel_investigation(investigation_id)
        return _status_payload(orch(), investigation_id)

    # ------------------------------------------------------------------ #
    # findings / candidates / analyses / correlations / timeline / events
    # ------------------------------------------------------------------ #
    @app.get("/api/investigations/{investigation_id}/findings")
    async def list_findings(
        investigation_id: str,
        agent_id: Optional[str] = None,
        severity: Optional[str] = None,
        artifact_type: Optional[str] = None,
        classification: Optional[str] = None,
        limit: int = Query(default=500, ge=1, le=5000),
        offset: int = Query(default=0, ge=0),
    ) -> Dict[str, Any]:
        require_inv(investigation_id)
        items = orch().db.list_findings(investigation_id, agent_id=agent_id)
        if severity:
            items = [f for f in items if f.get("severity") == severity]
        if artifact_type:
            items = [f for f in items if f.get("artifact_type") == artifact_type]
        if classification:
            items = [f for f in items if f.get("classification") == classification]
        total = len(items)
        return {"findings": items[offset: offset + limit], "total": total, "offset": offset, "limit": limit}

    @app.get("/api/investigations/{investigation_id}/findings/{finding_id}")
    async def get_finding(investigation_id: str, finding_id: str) -> Dict[str, Any]:
        require_inv(investigation_id)
        f = orch().db.get_finding(finding_id)
        if f is None or f["investigation_id"] != investigation_id:
            raise HTTPException(status_code=404, detail="Finding not found")
        return f

    @app.get("/api/investigations/{investigation_id}/candidates")
    async def list_candidates(investigation_id: str) -> Dict[str, Any]:
        require_inv(investigation_id)
        cands = orch().db.list_candidates(investigation_id)
        for c in cands:
            a = orch().db.get_analysis(c["sha256"])
            if a:
                rep = a.get("report") or {}
                c["verdict"] = rep.get("verdict")
                c["analysis_id"] = a.get("analysis_id")
                c["family"] = rep.get("family")
        return {"candidates": cands, "count": len(cands)}

    @app.get("/api/investigations/{investigation_id}/analyses")
    async def list_analyses(investigation_id: str) -> Dict[str, Any]:
        require_inv(investigation_id)
        out = []
        seen = set()
        for c in orch().db.list_candidates(investigation_id):
            sha = c["sha256"]
            if sha in seen:
                continue
            seen.add(sha)
            a = orch().db.get_analysis(sha)
            if a:
                out.append(a)
        return {"analyses": out, "count": len(out)}

    @app.get("/api/investigations/{investigation_id}/analyses/{sha256}")
    async def get_analysis(investigation_id: str, sha256: str) -> Dict[str, Any]:
        require_inv(investigation_id)
        a = orch().db.get_analysis(sha256.lower())
        if a is None:
            raise HTTPException(status_code=404, detail="Analysis not found for this SHA-256")
        return a

    @app.get("/api/investigations/{investigation_id}/correlations")
    async def list_correlations(investigation_id: str) -> Dict[str, Any]:
        require_inv(investigation_id)
        items = orch().db.list_correlations(investigation_id)
        return {"correlations": items, "count": len(items)}

    @app.get("/api/investigations/{investigation_id}/timeline")
    async def list_timeline(investigation_id: str) -> Dict[str, Any]:
        require_inv(investigation_id)
        items = orch().db.list_timeline(investigation_id)
        return {"timeline": items, "count": len(items)}

    @app.get("/api/investigations/{investigation_id}/events")
    async def list_events(
        investigation_id: str,
        after_seq: int = Query(default=0, ge=0),
        event_type: Optional[str] = None,
        limit: int = Query(default=1000, ge=1, le=5000),
    ) -> Dict[str, Any]:
        require_inv(investigation_id)
        types = [t.strip() for t in event_type.split(",") if t.strip()] if event_type else None
        items = orch().db.list_events(investigation_id=investigation_id, after_seq=after_seq,
                                      event_types=types, limit=limit)
        return {"events": items, "count": len(items), "last_seq": items[-1]["seq"] if items else after_seq}

    @app.get("/api/investigations/{investigation_id}/ai-analysis")
    async def get_ai_analysis(investigation_id: str) -> Dict[str, Any]:
        require_inv(investigation_id)
        rec = orch().db.latest_ai_analysis(investigation_id)
        return {"ai_analysis": rec, "groq_configured": bool(orch().groq.client.api_key)}

    @app.post("/api/investigations/{investigation_id}/ai-analysis")
    async def run_ai_analysis(investigation_id: str, body: Optional[AIManualRequest] = None) -> Dict[str, Any]:
        require_inv(investigation_id)
        rec = await orch().groq.analyze(investigation_id, focus=(body.focus if body else None),
                                        force=bool(body.focus) if body else False)
        return {"ai_analysis": rec, "groq_configured": bool(orch().groq.client.api_key)}

    # ------------------------------------------------------------------ #
    # live event stream (SSE)
    # ------------------------------------------------------------------ #
    @app.get("/api/investigations/{investigation_id}/stream")
    async def stream_events(investigation_id: str, request: Request,
                            after_seq: Optional[int] = Query(default=None, ge=0)):
        require_inv(investigation_id)
        bus = orch().bus
        last = after_seq if after_seq is not None else 0

        async def gen():
            nonlocal last
            yield ": connected to SENTINEL event stream\n\n"
            idle = 0.0
            while True:
                if await request.is_disconnected():
                    break
                events = await bus.wait_for_events(investigation_id, last, timeout=1.0, limit=500)
                if events:
                    idle = 0.0
                    for ev in events:
                        data = json.dumps(ev, ensure_ascii=False, default=str)
                        yield f"id: {ev['seq']}\nevent: {ev['event_type']}\ndata: {data}\n\n"
                        last = ev["seq"]
                else:
                    idle += 1.0
                    if idle >= 10.0:
                        idle = 0.0
                        yield ": keep-alive\n\n"

        return StreamingResponse(gen(), media_type="text/event-stream", headers={
            "Cache-Control": "no-cache", "Connection": "keep-alive", "X-Accel-Buffering": "no",
        })

    # ------------------------------------------------------------------ #
    # reports
    # ------------------------------------------------------------------ #
    def build_report_sync(investigation_id: str) -> Dict[str, Any]:
        inv = require_inv(investigation_id)
        builder = ReportBuilder(orch().db, settings, orch().correlation)
        return builder.build(investigation_id)

    @app.get("/api/investigations/{investigation_id}/report")
    async def get_report(investigation_id: str, format: str = Query(default="json", pattern="^(json|html|pdf)$")):
        require_inv(investigation_id)
        report = await run_in_threadpool(build_report_sync, investigation_id)
        if format == "json":
            return JSONResponse(content=json.loads(json.dumps(report, default=str)))
        if format == "html":
            return HTMLResponse(content=render_html(report))
        # PDF
        import tempfile, os
        tmp_dir = settings.investigations_dir / investigation_id / "tmp"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp_path = tmp_dir / f"report_{utc_now().replace(':', '').replace('.', '')}.pdf"
        await run_in_threadpool(export_pdf, report, tmp_path)
        data = await run_in_threadpool(tmp_path.read_bytes)
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        return Response(content=data, media_type="application/pdf",
                        headers={"Content-Disposition": f'attachment; filename="sentinel-{investigation_id}-report.pdf"'})

    @app.post("/api/investigations/{investigation_id}/report/generate")
    async def generate_report(investigation_id: str) -> Dict[str, Any]:
        inv = require_inv(investigation_id)
        report = await run_in_threadpool(build_report_sync, investigation_id)
        export = await run_in_threadpool(export_all, report, settings)
        summary = dict(inv.get("summary") or {})
        summary["report"] = {"paths": export.get("paths", {}), "sizes": export.get("sizes", {}),
                             "errors": export.get("errors", {})}
        summary["report_generated_at"] = utc_now()
        orch().db.update_investigation(investigation_id, summary_json=summary)
        return {"investigation_id": investigation_id, "report": summary["report"],
                "sections": list(report["sections"].keys())}

    @app.get("/api/investigations/{investigation_id}/report/download/{fmt}")
    async def download_report(investigation_id: str, fmt: str):
        require_inv(investigation_id)
        if fmt not in ("json", "html", "pdf"):
            raise HTTPException(status_code=400, detail="fmt must be json, html or pdf")
        path = report_paths(settings, investigation_id)[fmt]
        if not path.is_file():
            report = await run_in_threadpool(build_report_sync, investigation_id)
            func = {"json": export_json, "html": export_html, "pdf": export_pdf}[fmt]
            await run_in_threadpool(func, report, path)
        media = {"json": "application/json", "html": "text/html; charset=utf-8", "pdf": "application/pdf"}[fmt]
        return FileResponse(path, media_type=media, filename=f"sentinel-{investigation_id}-report.{fmt}")

    # ------------------------------------------------------------------ #
    # frontend
    # ------------------------------------------------------------------ #
    frontend_dir = settings.frontend_dir
    index_file = frontend_dir / "index.html"

    @app.get("/", include_in_schema=False)
    async def index():
        if index_file.is_file():
            return FileResponse(index_file, media_type="text/html; charset=utf-8")
        return PlainTextResponse("SENTINEL DFIR API is running. Frontend not found (frontend/index.html).")

    if frontend_dir.is_dir():
        app.mount("/ui", StaticFiles(directory=str(frontend_dir), html=True), name="ui")

    return app


app = create_app()


def main() -> None:  # pragma: no cover
    import uvicorn
    host = __import__("os").environ.get("SENTINEL_HOST", "127.0.0.1")
    port = int(__import__("os").environ.get("SENTINEL_PORT", "8000"))
    uvicorn.run("backend.api.app:app", host=host, port=port, log_level="info")


if __name__ == "__main__":  # pragma: no cover
    main()
