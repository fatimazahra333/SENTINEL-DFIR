"""Durable, event-driven investigation orchestrator for SENTINEL DFIR.

Responsibilities
----------------
- Start the three primary agents (Disk, Memory, Network) simultaneously, each
  with its own persisted task (timeout, retries, cancellation).
- Run the Malware Agent as an event-driven subscriber to ``MALWARE_CANDIDATE``
  events on the durable event log, with bounded concurrency
  (``settings.malware_max_concurrency``). The Malware Agent starts analysing
  candidates as soon as the first one is published — it never waits for the
  primary agents to finish.
- Continuously recompute deterministic correlations + unified timeline as new
  findings arrive (debounced background worker, offset-tracked subscriber).
- After the primary agents complete and every malware candidate has reached a
  terminal state: final correlation pass, optional Groq interpretation, report
  generation (JSON/HTML/PDF) and ``INVESTIGATION_COMPLETED``.
- Isolate agent failures: one agent failing/failing repeatedly never stops the
  others; the investigation is only ``failed`` when every primary agent failed.
- Restart recovery: interrupted ``running`` tasks and ``analyzing`` candidates
  are reset, durable subscriber offsets are rewound and events replayed
  (handlers are idempotent), then the run resumes.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from backend.agents.base import AgentCancelled, AgentContext
from backend.agents.disk_agent.agent import DiskAgent
from backend.agents.malware_agent.agent import MalwareAgent
from backend.agents.memory_agent.agent import MemoryAgent
from backend.agents.network_agent.agent import NetworkAgent
from backend.config import Settings, get_settings
from backend.correlation.engine import CorrelationEngine
from backend.database.db import Database
from backend.event_bus.bus import EventBus
from backend.evidence.manager import EvidenceManager
from backend.groq.analyzer import GroqAnalyzer
from backend.reporting.builder import ReportBuilder
from backend.reporting.exporters import export_all
from backend.schemas.models import EventType, utc_now

logger = logging.getLogger(__name__)

PRIMARY_AGENTS: Tuple[str, ...] = ("disk_agent", "memory_agent", "network_agent")
ALL_AGENTS: Tuple[str, ...] = ("disk_agent", "memory_agent", "network_agent", "malware_agent")

# Event types that trigger the incremental correlation worker.
_CORRELATION_TRIGGERS = [
    EventType.FINDING_DISCOVERED.value,
    EventType.MALWARE_ANALYSIS_COMPLETED.value,
    EventType.AGENT_COMPLETED.value,
]

TERMINAL_INVESTIGATION_STATUSES = {"completed", "failed", "cancelled"}


class OrchestratorError(Exception):
    pass


class InvestigationNotFound(OrchestratorError):
    pass


class InvalidStateError(OrchestratorError):
    pass


def _parse_ts(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def _seconds_between(start: Optional[str], end: Optional[str]) -> Optional[float]:
    a, b = _parse_ts(start), _parse_ts(end)
    if a is None or b is None:
        return None
    return round((b - a).total_seconds(), 3)


@dataclass
class InvestigationRun:
    investigation_id: str
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    stop_event: asyncio.Event = field(default_factory=asyncio.Event)
    corr_dirty: asyncio.Event = field(default_factory=asyncio.Event)
    malware_sem: Optional[asyncio.Semaphore] = None
    primary_tasks: Dict[str, asyncio.Task] = field(default_factory=dict)
    malware_tasks: Dict[str, asyncio.Task] = field(default_factory=dict)
    scheduled_candidates: Set[str] = field(default_factory=set)
    subscriber_tasks: List[asyncio.Task] = field(default_factory=list)
    corr_task: Optional[asyncio.Task] = None
    drive_task: Optional[asyncio.Task] = None
    progress: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    results: Dict[str, Any] = field(default_factory=dict)
    failure_notes: List[str] = field(default_factory=list)
    start_monotonic: float = field(default_factory=time.monotonic)
    resume: bool = False
    malware_agent_started: bool = False
    malware_first_started_monotonic: Optional[float] = None
    malware_last_finished_monotonic: Optional[float] = None
    malware_launched: int = 0

    def record_progress(self, payload: Dict[str, Any]) -> None:
        agent = payload.get("agent_id")
        if agent:
            self.progress[agent] = payload


class Orchestrator:
    def __init__(
        self,
        settings: Optional[Settings] = None,
        db: Optional[Database] = None,
        bus: Optional[EventBus] = None,
        evidence: Optional[EvidenceManager] = None,
        agents: Optional[Dict[str, Any]] = None,
        groq_analyzer: Optional[GroqAnalyzer] = None,
        correlation: Optional[CorrelationEngine] = None,
        drain_timeout_seconds: Optional[float] = None,
        malware_task_timeout_seconds: Optional[float] = None,
        enable_ai: bool = True,
    ):
        self.settings = settings or get_settings()
        self.settings.ensure_dirs()
        self.db = db or Database(self.settings.db_path)
        self.bus = bus or EventBus(self.db)
        self.evidence = evidence or EvidenceManager(self.settings, self.db)
        default_agents: Dict[str, Any] = {
            "disk_agent": DiskAgent(),
            "memory_agent": MemoryAgent(),
            "network_agent": NetworkAgent(),
            "malware_agent": MalwareAgent(),
        }
        if agents:
            default_agents.update(agents)
        self.agents = default_agents
        self.correlation = correlation or CorrelationEngine(self.db, self.settings, self.bus)
        self.groq = groq_analyzer or GroqAnalyzer(self.settings, self.db)
        self.report_builder = ReportBuilder(self.db, self.settings, self.correlation)
        self.drain_timeout_seconds = (
            float(drain_timeout_seconds) if drain_timeout_seconds is not None
            else max(60.0, float(self.settings.tool_timeout_seconds) * 2.0 + 30.0)
        )
        self.malware_task_timeout_seconds = (
            float(malware_task_timeout_seconds) if malware_task_timeout_seconds is not None
            else max(120.0, float(self.settings.tool_timeout_seconds) * 2.0 + 60.0)
        )
        self.enable_ai = enable_ai
        self._runs: Dict[str, InvestigationRun] = {}

    # ------------------------------------------------------------------ #
    # public helpers
    # ------------------------------------------------------------------ #
    def is_running(self, investigation_id: str) -> bool:
        return investigation_id in self._runs

    def active_run_ids(self) -> List[str]:
        return list(self._runs.keys())

    async def wait_for(self, investigation_id: str, timeout: Optional[float] = None,
                       poll: float = 0.1) -> Dict[str, Any]:
        """Wait until the investigation reaches a terminal state and the run has finished cleanup."""
        loop = asyncio.get_running_loop()
        deadline = None if timeout is None else loop.time() + timeout
        while True:
            inv = self.db.get_investigation(investigation_id)
            if inv is None:
                raise InvestigationNotFound(investigation_id)
            if inv["status"] in TERMINAL_INVESTIGATION_STATUSES and investigation_id not in self._runs:
                return inv
            if deadline is not None and loop.time() >= deadline:
                raise TimeoutError(f"investigation {investigation_id} did not finish within {timeout}s")
            await asyncio.sleep(poll)

    # ------------------------------------------------------------------ #
    # start
    # ------------------------------------------------------------------ #
    async def start_investigation(self, investigation_id: str) -> Dict[str, Any]:
        inv = self.db.get_investigation(investigation_id)
        if inv is None:
            raise InvestigationNotFound(investigation_id)
        if investigation_id in self._runs:
            raise InvalidStateError("Investigation is already running")
        if inv["status"] != "created":
            raise InvalidStateError(
                f"Investigation status is '{inv['status']}'; only a 'created' investigation can be started")
        evidence = [e for e in self.db.list_evidence(investigation_id) if not e.get("parent_evidence_id")]
        # Fresh subscriber offsets so the whole event log is consumed in order.
        self.db.reset_consumer_offset(self._subscriber_id("malware", investigation_id))
        self.db.reset_consumer_offset(self._subscriber_id("corr", investigation_id))
        now = utc_now()
        self.db.update_investigation(
            investigation_id, status="running", started_at=now, completed_at=None, error=None,
            summary_json={"status": "running", "started_at": now},
        )
        await self.bus.publish(
            investigation_id, EventType.INVESTIGATION_STARTED, "orchestrator",
            dedupe_key=f"investigation_started:{investigation_id}",
            payload={
                "investigation_id": investigation_id, "title": inv.get("title"),
                "analyst": inv.get("analyst"), "started_at": now,
                "evidence_count": len(evidence),
                "evidence": [{"evidence_id": e["evidence_id"], "kind": e["kind"],
                              "filename": e["original_filename"], "size_bytes": e["size_bytes"]} for e in evidence],
                "agents": list(PRIMARY_AGENTS) + ["malware_agent (event-driven)"],
                "malware_max_concurrency": int(self.settings.malware_max_concurrency),
            },
        )
        await self._launch_run(investigation_id, resume=False)
        return self.db.get_investigation(investigation_id) or inv

    async def _launch_run(self, investigation_id: str, resume: bool) -> InvestigationRun:
        run = InvestigationRun(
            investigation_id=investigation_id,
            malware_sem=asyncio.Semaphore(max(1, int(self.settings.malware_max_concurrency))),
            resume=resume,
        )
        self._runs[investigation_id] = run
        inv = self.db.get_investigation(investigation_id) or {}
        if not inv.get("started_at"):
            self.db.update_investigation(investigation_id, started_at=utc_now())
        self.db.update_investigation(investigation_id, status="running")

        # ---- background subscribers (durable offsets) ----
        mal_sub = self._subscriber_id("malware", investigation_id)
        corr_sub = self._subscriber_id("corr", investigation_id)

        async def on_candidate_event(ev: Dict[str, Any]) -> None:
            if run.stop_event.is_set() or run.cancel_event.is_set():
                return
            payload = ev.get("payload") or {}
            cid = payload.get("candidate_id")
            if not cid:
                return
            cand = self.db.get_candidate(cid)
            if cand is None:
                return
            self._schedule_candidate(run, cand)

        async def on_corr_event(ev: Dict[str, Any]) -> None:
            run.corr_dirty.set()

        def on_sub_error(ev: Dict[str, Any], exc: Exception) -> None:
            logger.warning("subscriber handler error in %s: %s", investigation_id, exc)

        run.subscriber_tasks.append(asyncio.create_task(
            self.bus.subscribe(
                investigation_id, mal_sub, [EventType.MALWARE_CANDIDATE.value],
                on_candidate_event, stop_event=run.stop_event, poll_timeout=0.1, error_handler=on_sub_error,
            ),
            name=f"sub-malware-{investigation_id}",
        ))
        run.subscriber_tasks.append(asyncio.create_task(
            self.bus.subscribe(
                investigation_id, corr_sub, _CORRELATION_TRIGGERS,
                on_corr_event, stop_event=run.stop_event, poll_timeout=0.15, error_handler=on_sub_error,
            ),
            name=f"sub-corr-{investigation_id}",
        ))
        run.corr_task = asyncio.create_task(self._correlation_worker(run), name=f"corr-{investigation_id}")

        # ---- primary agent tasks (created BEFORE depending on any of them) ----
        for agent_id in PRIMARY_AGENTS:
            task, _created = self.db.create_task(
                investigation_id, agent_id, "primary_agent", payload={},
                dedupe_key=f"primary:{investigation_id}:{agent_id}",
                max_attempts=int(self.settings.task_max_attempts),
                timeout_seconds=float(self.settings.agent_timeout_seconds),
            )
            if task["status"] == "pending":
                t = asyncio.create_task(
                    self._run_agent_task(run, task, self.agents[agent_id]),
                    name=f"{agent_id}-{investigation_id}",
                )
                run.primary_tasks[agent_id] = t

        # ---- drive task: waits for primaries, drains malware, finalises ----
        run.drive_task = asyncio.create_task(self._drive(run), name=f"drive-{investigation_id}")
        return run

    @staticmethod
    def _subscriber_id(kind: str, investigation_id: str) -> str:
        return f"{kind}:{investigation_id}"

    # ------------------------------------------------------------------ #
    # primary agent execution: timeout + retries + failure isolation
    # ------------------------------------------------------------------ #
    async def _run_agent_task(self, run: InvestigationRun, task: Dict[str, Any], agent: Any) -> Optional[Dict[str, Any]]:
        inv_id = run.investigation_id
        task_id = task["task_id"]
        agent_id = task["agent_id"]
        max_attempts = max(int(task.get("max_attempts") or 1), int(task.get("attempts") or 0) + 1)
        timeout = float(task.get("timeout_seconds") or self.settings.agent_timeout_seconds)
        work_dir = self.settings.investigations_dir / inv_id / agent_id
        work_dir.mkdir(parents=True, exist_ok=True)
        attempts = int(task.get("attempts") or 0)
        last_error: Optional[str] = None

        while attempts < max_attempts:
            if run.cancel_event.is_set():
                self.db.update_task(task_id, status="cancelled", finished_at=utc_now(), error="cancelled by user")
                return None
            attempts += 1
            started_at = utc_now()
            self.db.update_task(task_id, status="running", attempts=attempts, started_at=started_at,
                                finished_at=None, error=None, result_json={})
            if attempts == 1:
                await self.bus.publish(
                    inv_id, EventType.AGENT_STARTED, agent_id,
                    dedupe_key=f"agent_started:{inv_id}:{agent_id}:{task_id}",
                    payload={"agent_id": agent_id, "task_id": task_id, "attempt": attempts,
                             "started_at": started_at, "timeout_seconds": timeout,
                             "work_dir": str(work_dir)},
                )
            else:
                await self.bus.publish(
                    inv_id, EventType.AGENT_PROGRESS, agent_id,
                    payload={"agent_id": agent_id, "task_id": task_id, "stage": "retry",
                             "message": f"Retrying {agent_id} (attempt {attempts}/{max_attempts}) after: {str(last_error)[:200]}",
                             "percent": 0, "attempt": attempts, "updated_at": utc_now()},
                )
            ctx = AgentContext(
                investigation_id=inv_id, agent_id=agent_id, task_id=task_id,
                settings=self.settings, db=self.db, bus=self.bus, evidence=self.evidence,
                cancel_event=run.cancel_event, work_dir=work_dir, progress_cb=run.record_progress,
            )
            try:
                result = await asyncio.wait_for(agent.run(ctx), timeout=timeout)
                result = result if isinstance(result, dict) else {"result": result}
                # Agents may persist partial progress counters/limitations on the
                # task row while running (e.g. Disk/Memory agents); merge those
                # with the returned result so nothing is lost.
                partial = (self.db.get_task(task_id) or {}).get("result_json") or {}
                if isinstance(partial, dict) and partial:
                    merged = dict(partial)
                    merged.update(result)
                    result = merged
                finished_at = utc_now()
                self.db.update_task(task_id, status="completed", finished_at=finished_at,
                                    result_json=result, error=None)
                run.results[agent_id] = result
                await self.bus.publish(
                    inv_id, EventType.AGENT_COMPLETED, agent_id,
                    dedupe_key=f"agent_completed:{inv_id}:{agent_id}:{task_id}",
                    payload={"agent_id": agent_id, "task_id": task_id, "status": "completed",
                             "attempts": attempts, "duration_seconds": _seconds_between(started_at, finished_at),
                             "started_at": started_at, "finished_at": finished_at,
                             "result": _summarize_result(result)},
                )
                return result
            except asyncio.CancelledError:
                # User cancellation is recorded as 'cancelled'; a process shutdown
                # leaves the task 'running' so restart recovery can reset it.
                if run.cancel_event.is_set():
                    self.db.update_task(task_id, status="cancelled", finished_at=utc_now(),
                                        error="cancelled by user")
                raise
            except AgentCancelled as exc:
                if run.cancel_event.is_set():
                    self.db.update_task(task_id, status="cancelled", finished_at=utc_now(),
                                        error="cancelled by user")
                    return None
                last_error = f"AgentCancelled: {exc}"
            except asyncio.TimeoutError:
                last_error = f"timeout after {timeout:.0f}s"
            except Exception as exc:  # failure isolation: retry, then fail this task only
                logger.exception("agent %s failed on attempt %d", agent_id, attempts)
                last_error = f"{type(exc).__name__}: {str(exc)[:400]}"

            if attempts < max_attempts:
                try:
                    await asyncio.sleep(max(0.0, float(self.settings.retry_backoff_seconds)) * attempts)
                except asyncio.CancelledError:
                    if run.cancel_event.is_set():
                        self.db.update_task(task_id, status="cancelled", finished_at=utc_now(),
                                            error="cancelled by user")
                    raise

        finished_at = utc_now()
        err = (last_error or "unknown error")[:800]
        self.db.update_task(task_id, status="failed", finished_at=finished_at, error=err)
        run.failure_notes.append(f"{agent_id} failed after {attempts} attempt(s): {err}")
        await self.bus.publish(
            inv_id, EventType.AGENT_FAILED, agent_id,
            dedupe_key=f"agent_failed:{inv_id}:{agent_id}:{task_id}",
            payload={"agent_id": agent_id, "task_id": task_id, "attempts": attempts, "error": err,
                     "finished_at": finished_at, "isolated": True,
                     "note": "this agent failed; other agents and the investigation continue"},
        )
        return None

    # ------------------------------------------------------------------ #
    # malware agent: event-driven, bounded concurrency
    # ------------------------------------------------------------------ #
    def _schedule_candidate(self, run: InvestigationRun, cand: Dict[str, Any]) -> Optional[asyncio.Task]:
        """Create the durable malware task for a candidate and schedule it (idempotent, sync)."""
        inv_id = run.investigation_id
        cid = cand["candidate_id"]
        if run.stop_event.is_set() or run.cancel_event.is_set():
            return None
        if cand.get("status") != "pending" or cid in run.scheduled_candidates:
            return None
        task, _created = self.db.create_task(
            inv_id, "malware_agent", "malware_candidate",
            payload={"candidate_id": cid, "sha256": cand.get("sha256"), "filename": cand.get("filename")},
            dedupe_key=f"malware:{inv_id}:{cid}", max_attempts=1,
            timeout_seconds=self.malware_task_timeout_seconds,
        )
        if task["status"] == "completed":
            # Analysis already finished in a previous attempt/process run.
            if (self.db.get_candidate(cid) or {}).get("status") == "pending":
                self.db.update_candidate(cid, status="completed", error=None)
            return None
        if task["status"] in ("failed", "cancelled"):
            # Interrupted/failed task for a still-pending candidate (restart replay): retry it.
            self.db.update_task(task["task_id"], status="pending", error=None, finished_at=None,
                                attempts=max(0, int(task.get("attempts") or 0) - 1))
            task = self.db.get_task(task["task_id"]) or task
        if task["status"] != "pending":
            return None
        run.scheduled_candidates.add(cid)
        t = asyncio.create_task(self._run_malware_task(run, task, cand), name=f"malware-{inv_id}-{cid}")

        def _done(_fut: asyncio.Future, tid: str = task["task_id"], candidate_id: str = cid) -> None:
            run.malware_tasks.pop(tid, None)
            run.scheduled_candidates.discard(candidate_id)

        t.add_done_callback(_done)
        run.malware_tasks[task["task_id"]] = t
        return t

    async def _run_malware_task(self, run: InvestigationRun, task: Dict[str, Any], cand: Dict[str, Any]) -> None:
        inv_id = run.investigation_id
        task_id = task["task_id"]
        cid = cand["candidate_id"]
        agent = self.agents["malware_agent"]
        sem = run.malware_sem or asyncio.Semaphore(1)
        try:
            async with sem:
                if run.cancel_event.is_set() or run.stop_event.is_set():
                    return
                attempts = int(task.get("attempts") or 0) + 1
                started_at = utc_now()
                self.db.update_task(task_id, status="running", attempts=attempts, started_at=started_at,
                                    finished_at=None, error=None)
                if not run.malware_agent_started:
                    run.malware_agent_started = True
                    run.malware_first_started_monotonic = time.monotonic()
                    await self.bus.publish(
                        inv_id, EventType.AGENT_STARTED, "malware_agent",
                        dedupe_key=f"agent_started:{inv_id}:malware_agent",
                        payload={"agent_id": "malware_agent", "task_id": task_id,
                                 "mode": "event-driven", "first_candidate_id": cid,
                                 "trigger_event_type": EventType.MALWARE_CANDIDATE.value,
                                 "max_concurrency": int(self.settings.malware_max_concurrency),
                                 "started_at": started_at},
                    )
                run.malware_launched += 1
                work_dir = self.settings.investigations_dir / inv_id / "malware_agent"
                work_dir.mkdir(parents=True, exist_ok=True)
                ctx = AgentContext(
                    investigation_id=inv_id, agent_id="malware_agent", task_id=task_id,
                    settings=self.settings, db=self.db, bus=self.bus, evidence=self.evidence,
                    cancel_event=run.cancel_event, work_dir=work_dir, progress_cb=run.record_progress,
                )
                timeout = float(task.get("timeout_seconds") or self.malware_task_timeout_seconds)
                res = await asyncio.wait_for(agent.analyze_candidate(ctx, cid), timeout=timeout)
                res = res if isinstance(res, dict) else {"result": res}
                status = "completed" if res.get("status") in ("completed", "skipped", "already_claimed", "missing") else "failed"
                finished_at = utc_now()
                self.db.update_task(task_id, status=status, finished_at=finished_at, result_json=res,
                                    error=(str(res.get("error"))[:500] if status == "failed" else None))
                if status == "failed":
                    run.failure_notes.append(f"malware analysis failed for candidate {cid}: {str(res.get('error'))[:300]}")
                run.results.setdefault("malware", {})[cid] = res
        except asyncio.CancelledError:
            if run.cancel_event.is_set():
                self.db.update_task(task_id, status="cancelled", finished_at=utc_now(), error="cancelled by user")
                self.db.reset_candidate(cid)
            raise
        except AgentCancelled:
            if run.cancel_event.is_set():
                self.db.update_task(task_id, status="cancelled", finished_at=utc_now(), error="cancelled by user")
                self.db.reset_candidate(cid)
            else:
                self.db.update_task(task_id, status="failed", finished_at=utc_now(), error="agent cancelled unexpectedly")
        except asyncio.TimeoutError:
            err = f"malware analysis timed out after {timeout:.0f}s"
            logger.warning("malware analysis timeout for %s", cid)
            self.db.update_candidate(cid, status="failed", error=err)
            self.db.update_task(task_id, status="failed", finished_at=utc_now(), error=err)
            run.failure_notes.append(f"malware analysis timed out for candidate {cid}")
        except Exception as exc:
            logger.exception("malware task failed for candidate %s", cid)
            err = f"{type(exc).__name__}: {str(exc)[:400]}"
            cand_now = self.db.get_candidate(cid) or {}
            if cand_now.get("status") in ("pending", "analyzing"):
                self.db.update_candidate(cid, status="failed", error=err[:800])
            self.db.update_task(task_id, status="failed", finished_at=utc_now(), error=err[:800])
            run.failure_notes.append(f"malware task failed for candidate {cid}: {err[:300]}")
        finally:
            run.malware_last_finished_monotonic = time.monotonic()

    async def _correlation_worker(self, run: InvestigationRun) -> None:
        inv_id = run.investigation_id
        try:
            while not run.stop_event.is_set():
                try:
                    await asyncio.wait_for(run.corr_dirty.wait(), timeout=0.25)
                except asyncio.TimeoutError:
                    continue
                run.corr_dirty.clear()
                # Debounce bursts of findings, then recompute on a worker thread.
                try:
                    await asyncio.sleep(min(0.3, max(0.05, float(self.settings.settlement_seconds))))
                    if run.stop_event.is_set():
                        break
                    await self.correlation.recompute(inv_id, reason="incremental")
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("incremental correlation failed for %s", inv_id)
        except asyncio.CancelledError:
            raise

    # ------------------------------------------------------------------ #
    # drive: wait for primaries -> drain malware -> finalise
    # ------------------------------------------------------------------ #
    async def _drive(self, run: InvestigationRun) -> None:
        inv_id = run.investigation_id
        try:
            if run.primary_tasks:
                await asyncio.gather(*list(run.primary_tasks.values()), return_exceptions=True)
            if run.cancel_event.is_set() or run.stop_event.is_set():
                return

            # Allow events published in the final moments to be consumed by subscribers.
            await asyncio.sleep(max(0.0, float(self.settings.settlement_seconds)))

            drain_started = time.monotonic()
            settled = False
            while True:
                if run.cancel_event.is_set() or run.stop_event.is_set():
                    return
                cands = self.db.list_candidates(inv_id)
                for c in cands:
                    if c.get("status") == "pending" and c["candidate_id"] not in run.scheduled_candidates:
                        self._schedule_candidate(run, c)
                pending = [c for c in cands if c.get("status") in ("pending", "analyzing")]
                active = [t for t in run.malware_tasks.values() if not t.done()]
                if not pending and not active:
                    # double-check after a settle window to catch late candidate publications
                    await asyncio.sleep(max(0.0, float(self.settings.settlement_seconds)))
                    cands = self.db.list_candidates(inv_id)
                    pending = [c for c in cands if c.get("status") in ("pending", "analyzing")]
                    active = [t for t in run.malware_tasks.values() if t.done() is False]
                    if not pending and not active:
                        settled = True
                        break
                else:
                    await asyncio.sleep(0.1)
                if time.monotonic() - drain_started > self.drain_timeout_seconds:
                    for c in pending:
                        self.db.update_candidate(c["candidate_id"], status="failed",
                                                 error="malware drain timeout: analysis did not complete")
                    run.failure_notes.append(
                        f"Malware drain timed out after {self.drain_timeout_seconds:.0f}s with "
                        f"{len(pending)} unfinished candidate(s)")
                    break
            if not settled:
                logger.warning("malware drain did not settle cleanly for %s", inv_id)

            # ---- final deterministic correlation + timeline ----
            final_corr: Dict[str, Any] = {}
            try:
                final_corr = await self.correlation.recompute(inv_id, reason="final", force_publish=True)
            except Exception as exc:
                logger.exception("final correlation failed for %s", inv_id)
                run.failure_notes.append(f"Final correlation pass failed: {type(exc).__name__}: {str(exc)[:200]}")

            # ---- malware agent completion bookkeeping ----
            await self._finalize_malware_agent(run)

            # ---- optional Groq reasoning (graceful degradation) ----
            ai_record = await self._run_ai(inv_id)

            # ---- report (JSON / HTML / PDF) ----
            export: Dict[str, Any] = {"paths": {}, "errors": {}}
            report_error: Optional[str] = None
            try:
                report = await asyncio.to_thread(self.report_builder.build, inv_id)
                export = await asyncio.to_thread(export_all, report, self.settings)
            except Exception as exc:
                logger.exception("report generation failed for %s", inv_id)
                report_error = f"{type(exc).__name__}: {str(exc)[:300]}"
                run.failure_notes.append(f"Report generation failed: {report_error}")

            summary = self._build_summary(run, export, ai_record, final_corr)
            summary["report_error"] = report_error
            primary_tasks = [t for t in self.db.list_tasks(inv_id) if t["kind"] == "primary_agent"]
            any_completed = any(t["status"] == "completed" for t in primary_tasks)
            final_status = "completed" if (any_completed and report_error is None) else "failed"
            summary["status"] = final_status
            if final_status == "failed" and report_error:
                summary["error"] = report_error
            finished_at = utc_now()
            summary["completed_at"] = finished_at
            self.db.update_investigation(
                inv_id, status=final_status, completed_at=finished_at, summary_json=summary,
                error=(report_error if final_status == "failed" else None),
            )
            await self.bus.publish(
                inv_id, EventType.INVESTIGATION_COMPLETED, "orchestrator",
                dedupe_key=f"investigation_completed:{inv_id}:{final_status}",
                payload={
                    "investigation_id": inv_id, "status": final_status,
                    "completed_at": finished_at,
                    "agent_status": {k: v.get("status") for k, v in summary["agent_status"].items()},
                    "failed_agents": [f.get("agent_id") for f in summary.get("failures", [])],
                    "counts": summary.get("counts"),
                    "report": summary.get("report"),
                    "ai_status": summary.get("ai_status"),
                    "resumed_after_restart": run.resume,
                },
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:  # last-resort safety net
            logger.exception("orchestrator drive failed for %s", inv_id)
            err = f"{type(exc).__name__}: {str(exc)[:500]}"
            inv = self.db.get_investigation(inv_id) or {}
            summary = dict(inv.get("summary") or {})
            summary.update({"status": "failed", "error": err, "completed_at": utc_now(),
                            "agent_status": summary.get("agent_status") or {}})
            self.db.update_investigation(inv_id, status="failed", completed_at=utc_now(),
                                         summary_json=summary, error=err)
        finally:
            await self._cleanup_run(run)

    async def _cleanup_run(self, run: InvestigationRun) -> None:
        inv_id = run.investigation_id
        run.stop_event.set()
        pending: List[asyncio.Task] = []
        pending += run.subscriber_tasks
        if run.corr_task is not None:
            pending.append(run.corr_task)
        pending += [t for t in run.malware_tasks.values() if not t.done()]
        current = asyncio.current_task()
        for t in pending:
            if t is not None and t is not current and not t.done():
                t.cancel()
        for t in pending:
            if t is None or t is current:
                continue
            try:
                await asyncio.gather(t, return_exceptions=True)
            except Exception:
                pass
        self._runs.pop(inv_id, None)

    async def _finalize_malware_agent(self, run: InvestigationRun) -> None:
        inv_id = run.investigation_id
        cands = self.db.list_candidates(inv_id)
        if not cands and not run.malware_agent_started:
            return
        if not run.malware_agent_started:
            # Candidates exist but none could be started (e.g. cancelled) — start event for consistency.
            run.malware_agent_started = True
            await self.bus.publish(
                inv_id, EventType.AGENT_STARTED, "malware_agent",
                dedupe_key=f"agent_started:{inv_id}:malware_agent",
                payload={"agent_id": "malware_agent", "mode": "event-driven",
                         "trigger_event_type": EventType.MALWARE_CANDIDATE.value,
                         "started_at": utc_now()},
            )
        analyzed = sum(1 for c in cands if c.get("status") == "completed")
        failed = sum(1 for c in cands if c.get("status") == "failed")
        finished_at = utc_now()
        await self.bus.publish(
            inv_id, EventType.AGENT_COMPLETED, "malware_agent",
            dedupe_key=f"agent_completed:{inv_id}:malware_agent",
            payload={"agent_id": "malware_agent", "mode": "event-driven", "status": "completed",
                     "finished_at": finished_at, "candidates": len(cands), "analyzed": analyzed,
                     "failed": failed,
                     "note": "Malware Agent consumes MALWARE_CANDIDATE events; it runs as a subscriber, not a fixed primary task."},
        )

    async def _run_ai(self, inv_id: str) -> Optional[Dict[str, Any]]:
        if not self.enable_ai:
            return None
        try:
            timeout = float(self.settings.groq_timeout_seconds) * (int(self.settings.groq_max_retries) + 2) + 45.0
            await asyncio.wait_for(self.groq.analyze(inv_id), timeout=timeout)
        except asyncio.TimeoutError:
            try:
                self.db.save_ai_analysis({
                    "investigation_id": inv_id, "status": "failed", "provider": "groq",
                    "model": self.settings.groq_model,
                    "error": "AI reasoning timed out; deterministic results are unaffected.",
                })
            except Exception:
                logger.exception("could not persist AI timeout record")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("AI reasoning layer failed for %s", inv_id)
            try:
                self.db.save_ai_analysis({
                    "investigation_id": inv_id, "status": "failed", "provider": "groq",
                    "model": self.settings.groq_model,
                    "error": f"{type(exc).__name__}: {str(exc)[:400]}",
                })
            except Exception:
                logger.exception("could not persist AI failure record")
        try:
            return self.db.latest_ai_analysis(inv_id)
        except Exception:
            return None

    # ------------------------------------------------------------------ #
    # summary
    # ------------------------------------------------------------------ #
    def _build_summary(self, run: InvestigationRun, export: Dict[str, Any],
                       ai_record: Optional[Dict[str, Any]], final_corr: Dict[str, Any]) -> Dict[str, Any]:
        inv_id = run.investigation_id
        tasks = self.db.list_tasks(inv_id)
        cands = self.db.list_candidates(inv_id)
        events = self.db.list_events(investigation_id=inv_id, limit=100000)
        agent_status: Dict[str, Any] = {}
        results: Dict[str, Any] = {}
        failures: List[Dict[str, Any]] = []
        limitations: List[str] = []

        for aid in PRIMARY_AGENTS:
            t = next((x for x in tasks if x["agent_id"] == aid and x["kind"] == "primary_agent"), None)
            if t is None:
                agent_status[aid] = {"status": "not_scheduled", "duration_seconds": None}
                continue
            res = t.get("result") or {}
            agent_status[aid] = {
                "status": t["status"], "task_id": t["task_id"], "attempts": t.get("attempts"),
                "duration_seconds": _seconds_between(t.get("started_at"), t.get("finished_at")),
                "started_at": t.get("started_at"), "finished_at": t.get("finished_at"),
                "error": t.get("error"),
            }
            results[aid] = res
            if t["status"] == "failed":
                failures.append({"agent_id": aid, "error": t.get("error"), "task_id": t["task_id"]})
            for lim in (res.get("limitations") or []) if isinstance(res, dict) else []:
                limitations.append(f"{aid}: {lim}")
            if isinstance(res, dict) and res.get("note"):
                limitations.append(f"{aid}: {res.get('note')}")

        # ---- malware agent ----
        analyzed = sum(1 for c in cands if c.get("status") == "completed")
        failed_c = sum(1 for c in cands if c.get("status") == "failed")
        pending_c = sum(1 for c in cands if c.get("status") in ("pending", "analyzing"))
        mtasks = [t for t in tasks if t["kind"] == "malware_candidate"]
        malware_duration = None
        if run.malware_first_started_monotonic is not None:
            end = run.malware_last_finished_monotonic or time.monotonic()
            malware_duration = round(end - run.malware_first_started_monotonic, 3)
        if not cands:
            mal_status = "idle"
        elif analyzed > 0 or (failed_c == 0 and pending_c == 0):
            mal_status = "completed"
        else:
            mal_status = "failed"
        agent_status["malware_agent"] = {
            "status": mal_status, "mode": "event-driven", "candidates": len(cands),
            "analyzed": analyzed, "failed": failed_c, "pending": pending_c,
            "tasks": len(mtasks), "duration_seconds": malware_duration,
            "concurrency_limit": int(self.settings.malware_max_concurrency),
            "peak_launched": run.malware_launched,
        }
        for t in mtasks:
            if t["status"] == "failed":
                failures.append({"agent_id": "malware_agent", "error": t.get("error"), "task_id": t["task_id"],
                                 "candidate_id": (t.get("payload") or {}).get("candidate_id")})
        results["malware_agent"] = {"candidates": len(cands), "analyzed": analyzed, "failed": failed_c}

        limitations.extend(run.failure_notes)
        if str(inv_id) and run.resume:
            limitations.append("This run was resumed after a process restart/restart recovery; interrupted tasks were "
                               "reset and durable event subscribers replayed from the event log.")

        # ---- timing metrics ----
        queue_delays: List[Dict[str, Any]] = []
        for t in tasks:
            if t.get("started_at"):
                queue_delays.append({
                    "task_id": t["task_id"], "agent_id": t["agent_id"], "kind": t["kind"],
                    "candidate_id": (t.get("payload") or {}).get("candidate_id"),
                    "queue_delay_seconds": _seconds_between(t.get("created_at"), t.get("started_at")),
                })
        primary_completed_at = {
            aid: agent_status[aid].get("finished_at") for aid in PRIMARY_AGENTS
            if agent_status.get(aid, {}).get("finished_at")
        }
        malware_events = [e for e in events if e["event_type"] == EventType.MALWARE_ANALYSIS_STARTED.value]
        first_malware_ts = min((e["timestamp"] for e in malware_events), default=None)
        latest_primary_ts = max(primary_completed_at.values(), default=None)
        first_malware_analysis: Dict[str, Any] = {}
        if malware_events:
            fe = min(malware_events, key=lambda e: e["seq"])
            first_malware_analysis = {
                "timestamp": fe["timestamp"], "event_seq": fe["seq"], "evidence_id": fe.get("evidence_id"),
                "candidate_id": (fe.get("payload") or {}).get("candidate_id"),
                "filename": (fe.get("payload") or {}).get("filename"),
                "sources": (fe.get("payload") or {}).get("source_agents"),
            }
        overlap = {
            "first_malware_candidate_event_at": None,
            "first_malware_analysis_started_at": first_malware_ts,
            "first_malware_analysis": first_malware_analysis,
            "primary_agents_completed_at": primary_completed_at,
            "latest_primary_completion_at": latest_primary_ts,
            "malware_started_before_all_primaries_finished": bool(
                first_malware_ts and latest_primary_ts and _parse_ts(first_malware_ts) < _parse_ts(latest_primary_ts)),
            "primary_agents_completed_before_malware_finished": bool(
                latest_primary_ts and malware_events and all(
                    _parse_ts(c) is not None and _parse_ts(first_malware_ts or c) <= _parse_ts(c)
                    for c in primary_completed_at.values())),
        }
        cand_events = [e for e in events if e["event_type"] == EventType.MALWARE_CANDIDATE.value]
        if cand_events:
            ce = min(cand_events, key=lambda e: e["seq"])
            overlap["first_malware_candidate_event_at"] = ce["timestamp"]

        events_by_type: Dict[str, int] = {}
        for e in events:
            events_by_type[e["event_type"]] = events_by_type.get(e["event_type"], 0) + 1

        summary: Dict[str, Any] = {
            "investigation_id": inv_id,
            "status": "running",
            "generated_at": utc_now(),
            "agent_status": agent_status,
            "results": results,
            "failures": failures,
            "limitations": list(dict.fromkeys(str(x) for x in limitations))[:80],
            "timing": {
                "total_duration_seconds": round(time.monotonic() - run.start_monotonic, 3),
                "agent_durations_seconds": {aid: agent_status[aid].get("duration_seconds") for aid in PRIMARY_AGENTS},
                "malware_duration_seconds": malware_duration,
                "queue_delays": queue_delays,
                "malware_overlap": overlap,
            },
            "report": {"paths": export.get("paths", {}), "sizes": export.get("sizes", {}),
                       "errors": export.get("errors", {})},
            "ai_status": (ai_record or {}).get("status"),
            "ai_analysis_id": (ai_record or {}).get("analysis_id"),
            "counts": self.db.investigation_counts(inv_id),
            "correlations": {
                "total": (final_corr or {}).get("total"),
                "counts": (final_corr or {}).get("counts"),
            },
            "events_by_type": events_by_type,
            "resumed_after_restart": run.resume,
            "recoveries": [],
        }
        inv = self.db.get_investigation(inv_id) or {}
        prev_summary = inv.get("summary") or {}
        summary["recoveries"] = prev_summary.get("recoveries") or []
        summary["environment"] = {
            "python": __import__("sys").version.split()[0],
            "platform": __import__("platform").platform(),
            "dynamic_analysis": "disabled (static-only)",
            "groq_configured": bool(self.groq.client.api_key),
            "groq_model": self.groq.client.model,
        }
        return summary

    # ------------------------------------------------------------------ #
    # cancel
    # ------------------------------------------------------------------ #
    async def cancel_investigation(self, investigation_id: str) -> Dict[str, Any]:
        inv = self.db.get_investigation(investigation_id)
        if inv is None:
            raise InvestigationNotFound(investigation_id)
        if inv["status"] in TERMINAL_INVESTIGATION_STATUSES and investigation_id not in self._runs:
            raise InvalidStateError(f"Investigation already in terminal state '{inv['status']}'")
        run = self._runs.get(investigation_id)
        if run is None:
            # Not currently executing (queued/crashed/created): just record the cancellation.
            self._mark_cancelled(investigation_id, inv)
            return self.db.get_investigation(investigation_id) or inv
        run.cancel_event.set()
        run.stop_event.set()
        tasks: List[asyncio.Task] = []
        tasks += list(run.primary_tasks.values())
        tasks += list(run.malware_tasks.values())
        tasks += list(run.subscriber_tasks)
        if run.corr_task is not None:
            tasks.append(run.corr_task)
        if run.drive_task is not None:
            tasks.append(run.drive_task)
        current = asyncio.current_task()
        for t in tasks:
            if t is not None and t is not current and not t.done():
                t.cancel()
        for t in tasks:
            if t is None or t is current:
                continue
            try:
                await asyncio.gather(t, return_exceptions=True)
            except Exception:
                pass
        self._runs.pop(investigation_id, None)
        self._mark_cancelled(investigation_id, inv)
        return self.db.get_investigation(investigation_id) or inv

    def _mark_cancelled(self, investigation_id: str, inv: Dict[str, Any]) -> None:
        now = utc_now()
        for t in self.db.list_tasks(investigation_id):
            if t["status"] in ("pending", "running"):
                self.db.update_task(t["task_id"], status="cancelled", finished_at=now, error="cancelled by user")
        for c in self.db.list_candidates(investigation_id):
            if c["status"] == "analyzing":
                self.db.reset_candidate(c["candidate_id"])
        tasks = self.db.list_tasks(investigation_id)
        summary = dict(inv.get("summary") or {})
        summary.update({
            "status": "cancelled", "cancelled": True, "cancelled_at": now, "completed_at": now,
            "task_statuses": {t["task_id"]: t["status"] for t in tasks},
            "note": "Investigation cancelled by user. Partial deterministic results remain available; no report was generated.",
        })
        self.db.update_investigation(investigation_id, status="cancelled", completed_at=now,
                                     summary_json=summary, error="cancelled by user")

    # ------------------------------------------------------------------ #
    # restart recovery
    # ------------------------------------------------------------------ #
    async def recover_interrupted(self) -> List[str]:
        """Reset and resume investigations interrupted by a process crash/shutdown."""
        recovered: List[str] = []
        for inv_id in self.db.stuck_investigation_ids():
            if inv_id in self._runs:
                continue
            inv = self.db.get_investigation(inv_id)
            if inv is None or inv["status"] not in ("running", "recovering"):
                continue
            await self.recover_investigation(inv_id)
            recovered.append(inv_id)
        return recovered

    async def recover_investigation(self, investigation_id: str) -> Dict[str, Any]:
        if investigation_id in self._runs:
            raise InvalidStateError("Investigation is already running in this orchestrator")
        inv = self.db.get_investigation(investigation_id)
        if inv is None:
            raise InvestigationNotFound(investigation_id)
        # 1) interrupted running tasks -> pending, analyzing candidates -> pending
        self.db.reset_interrupted_work(investigation_id)
        # 2) rewind durable subscriber offsets so pending work is rediscovered (idempotent replay)
        self.db.reset_consumer_offset(self._subscriber_id("malware", investigation_id))
        self.db.reset_consumer_offset(self._subscriber_id("corr", investigation_id))
        # 3) mark recovering and record the recovery attempt
        summary = dict(inv.get("summary") or {})
        recoveries = list(summary.get("recoveries") or [])
        recoveries.append({"at": utc_now(),
                           "note": "Process restart recovery: interrupted running tasks and analyzing candidates were reset "
                                   "to pending; durable event subscriber offsets were rewound to 0 for idempotent replay."})
        summary["recoveries"] = recoveries
        summary["status"] = "recovering"
        self.db.update_investigation(investigation_id, status="recovering", summary_json=summary)
        # 4) relaunch
        await self._launch_run(investigation_id, resume=True)
        return self.db.get_investigation(investigation_id) or inv

    # ------------------------------------------------------------------ #
    # graceful shutdown (leave state resumable)
    # ------------------------------------------------------------------ #
    async def shutdown(self) -> None:
        runs = list(self._runs.values())
        if not runs:
            return
        tasks: List[asyncio.Task] = []
        for run in runs:
            run.stop_event.set()
            tasks += list(run.primary_tasks.values())
            tasks += list(run.malware_tasks.values())
            tasks += list(run.subscriber_tasks)
            if run.corr_task is not None:
                tasks.append(run.corr_task)
            if run.drive_task is not None:
                tasks.append(run.drive_task)
        current = asyncio.current_task()
        for t in tasks:
            if t is not None and t is not current and not t.done():
                t.cancel()
        if tasks:
            await asyncio.gather(*[t for t in tasks if t is not None and t is not current], return_exceptions=True)
        for run in runs:
            self._runs.pop(run.investigation_id, None)


def _summarize_result(result: Dict[str, Any]) -> Dict[str, Any]:
    """Compact, JSON-safe executive summary of an agent result for event payloads."""
    out: Dict[str, Any] = {}
    for k, v in (result or {}).items():
        if isinstance(v, (str, int, float, bool)) or v is None:
            out[k] = v if not isinstance(v, str) or len(v) <= 400 else v[:400] + "…"
        elif isinstance(v, list) and len(v) <= 20 and all(isinstance(x, (str, int, float, bool)) for x in v):
            out[k] = v
        elif isinstance(v, dict):
            out[k] = {kk: vv for kk, vv in list(v.items())[:15]
                      if isinstance(vv, (str, int, float, bool)) or vv is None}
    return out
