"""Shared agent infrastructure: context, findings, candidates, progress."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional

from backend.config import Settings
from backend.database.db import Database
from backend.event_bus.bus import EventBus
from backend.evidence.manager import EvidenceManager
from backend.schemas.models import EventType, ensure_utc_iso, utc_now
from backend.schemas.normalize import normalize_observable

logger = logging.getLogger(__name__)


class AgentCancelled(Exception):
    """Raised inside an agent when the investigation was cancelled."""


def stable_hash(*parts: Any, length: int = 16) -> str:
    h = hashlib.sha1()
    for p in parts:
        h.update(str(p if p is not None else "").encode("utf-8", "replace"))
        h.update(b"\x1f")
    return h.hexdigest()[:length]


@dataclass
class AgentContext:
    investigation_id: str
    agent_id: str
    task_id: str
    settings: Settings
    db: Database
    bus: EventBus
    evidence: EvidenceManager
    cancel_event: asyncio.Event
    work_dir: Path
    progress_cb: Optional[Callable[[Dict[str, Any]], None]] = None

    def cancelled(self) -> bool:
        return self.cancel_event.is_set()

    def raise_if_cancelled(self) -> None:
        if self.cancel_event.is_set():
            raise AgentCancelled(f"{self.agent_id} cancelled")


class BaseAgent:
    agent_id: str = "base_agent"
    display_name: str = "Base Agent"

    async def run(self, ctx: AgentContext) -> Dict[str, Any]:  # pragma: no cover
        raise NotImplementedError

    # ------------------------------------------------------------------ #
    # progress
    # ------------------------------------------------------------------ #
    async def progress(self, ctx: AgentContext, stage: str, message: str, percent: float,
                       **extra: Any) -> None:
        payload = {
            "agent_id": ctx.agent_id, "task_id": ctx.task_id, "stage": stage,
            "message": message[:500], "percent": round(max(0.0, min(100.0, float(percent))), 1),
            "updated_at": utc_now(), **extra,
        }
        if ctx.progress_cb is not None:
            try:
                ctx.progress_cb(payload)
            except Exception:
                pass
        await ctx.bus.publish(
            ctx.investigation_id, EventType.AGENT_PROGRESS, ctx.agent_id,
            payload=payload, evidence_id=payload.get("evidence_id"),
        )

    # ------------------------------------------------------------------ #
    # findings
    # ------------------------------------------------------------------ #
    async def emit_finding(
        self,
        ctx: AgentContext,
        *,
        title: str,
        description: str = "",
        artifact_type: str = "artifact",
        severity: str = "medium",
        confidence: str = "medium",
        tool: str = "builtin",
        method: str = "deterministic",
        classification: str = "suspicious_indicator",
        evidence_id: Optional[str] = None,
        file_path: Optional[str] = None,
        timestamp: Optional[str] = None,
        sha256: Optional[str] = None,
        supporting_evidence: Optional[List[Any]] = None,
        mitre: Optional[List[str]] = None,
        iocs: Optional[List[Dict[str, Any]]] = None,
        dedupe_key: Optional[str] = None,
        observables: Optional[List[Dict[str, Any]]] = None,
        candidate: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Persist a finding idempotently, add observables, link candidate, publish events."""
        ts = ensure_utc_iso(timestamp)
        if dedupe_key is None:
            dedupe_key = stable_hash(ctx.agent_id, artifact_type, title, file_path, sha256, ts, evidence_id)
        finding_id = "FND-" + stable_hash(ctx.investigation_id, dedupe_key, length=12).upper()
        finding = {
            "finding_id": finding_id,
            "investigation_id": ctx.investigation_id,
            "agent_id": ctx.agent_id,
            "evidence_id": evidence_id,
            "title": title[:300],
            "description": description[:4000],
            "artifact_type": artifact_type,
            "file_path": file_path,
            "timestamp": ts,
            "sha256": sha256,
            "severity": severity,
            "confidence": confidence,
            "tool": tool,
            "method": method,
            "supporting_evidence": supporting_evidence or [],
            "mitre": mitre or [],
            "classification": classification,
            "iocs": iocs or [],
            "candidate_id": candidate.get("candidate_id") if candidate else None,
            "dedupe_key": dedupe_key,
        }
        saved, created = ctx.db.insert_finding(finding)
        if not created:
            return saved

        # ---- observables ----
        obs_rows: List[Dict[str, Any]] = []
        if sha256:
            obs_rows.append({"kind": "sha256", "value": sha256})
        for obs in observables or []:
            if isinstance(obs, dict):
                obs_rows.append(obs)
        normalized_rows = []
        for obs in obs_rows:
            kind = str(obs.get("kind", "")).lower()
            value = obs.get("value")
            norm = normalize_observable(kind, value)
            if not norm:
                continue
            normalized_rows.append({
                "investigation_id": ctx.investigation_id,
                "source_agent": ctx.agent_id,
                "kind": kind,
                "value": str(value)[:300],
                "normalized": norm,
                "evidence_id": evidence_id,
                "finding_id": finding_id,
                "candidate_id": candidate.get("candidate_id") if candidate else None,
                "context": obs.get("context") or {
                    "artifact_type": artifact_type, "file_path": file_path,
                },
            })
        if normalized_rows:
            ctx.db.add_observables(normalized_rows)

        # ---- malware candidate ----
        if candidate:
            candidate_created = await self._register_candidate(ctx, saved, candidate, evidence_id=evidence_id)
            saved = ctx.db.get_finding(finding_id) or saved
            saved["_candidate_created"] = candidate_created

        # ---- publish finding event ----
        await ctx.bus.publish(
            ctx.investigation_id, EventType.FINDING_DISCOVERED, ctx.agent_id,
            finding_id=finding_id, evidence_id=evidence_id,
            dedupe_key=f"finding:{finding_id}",
            payload={
                "finding_id": finding_id, "agent_id": ctx.agent_id, "title": saved["title"],
                "artifact_type": artifact_type, "severity": severity, "confidence": confidence,
                "classification": classification, "timestamp": ts, "file_path": file_path,
                "sha256": sha256, "evidence_id": evidence_id, "mitre": saved.get("mitre", []),
                "candidate_id": saved.get("candidate_id"),
            },
        )
        return saved

    async def _register_candidate(self, ctx: AgentContext, finding: Dict[str, Any],
                                  candidate: Dict[str, Any], evidence_id: Optional[str]) -> bool:
        sha = candidate.get("sha256")
        if not sha:
            return False
        cand_payload = {
            "investigation_id": ctx.investigation_id,
            "sha256": sha,
            "filename": candidate.get("filename") or "artifact.bin",
            "original_path": candidate.get("original_path") or finding.get("file_path"),
            "artifact_type": candidate.get("artifact_type") or "file",
            "description": (candidate.get("description") or finding.get("description") or "")[:1000],
            "severity": candidate.get("severity") or finding.get("severity") or "medium",
            "confidence": candidate.get("confidence") or finding.get("confidence") or "medium",
            "size_bytes": int(candidate.get("size_bytes") or 0),
            "analysis_copy_relpath": candidate["analysis_copy_relpath"],
        }
        source = {
            "source_agent": ctx.agent_id,
            "finding_id": finding["finding_id"],
            "evidence_id": evidence_id,
            "original_path": candidate.get("original_path") or finding.get("file_path"),
            "source_refs": candidate.get("source_refs") or [],
            "timestamp": finding.get("timestamp"),
        }
        saved_cand, created = ctx.db.register_candidate(cand_payload, source)
        candidate_id = saved_cand["candidate_id"]
        ctx.db.update_finding(finding["finding_id"], candidate_id=candidate_id)
        await ctx.bus.publish(
            ctx.investigation_id, EventType.MALWARE_CANDIDATE, ctx.agent_id,
            finding_id=finding["finding_id"], evidence_id=evidence_id,
            dedupe_key=f"malware_candidate:{candidate_id}:{ctx.agent_id}:{finding['finding_id']}",
            payload={
                "candidate_id": candidate_id, "sha256": sha,
                "filename": saved_cand["filename"], "original_path": source["original_path"],
                "artifact_type": saved_cand["artifact_type"], "description": saved_cand["description"],
                "severity": saved_cand["severity"], "confidence": saved_cand["confidence"],
                "size_bytes": int(saved_cand["size_bytes"]),
                "analysis_copy_relpath": saved_cand["analysis_copy_relpath"],
                "source_agent": ctx.agent_id, "finding_id": finding["finding_id"],
                "evidence_id": evidence_id, "source_refs": source["source_refs"],
                "timestamp": finding.get("timestamp"),
            },
        )
        return bool(created)


def is_cancelled(ctx: AgentContext) -> bool:
    return ctx.cancel_event.is_set()
