"""Deterministic cross-agent correlation and unified timeline builder.

Rules
-----
- Correlations are derived ONLY from observables that agents extracted from
  evidence: no correlation is created from a guess, an LLM output or a
  timestamp coincidence.
- An observable produces a correlation only when it is referenced by findings
  of at least two *different* agents (e.g. the SHA-256 of a dropped file seen
  by the Disk Agent and the Malware Agent; the same external IP seen by the
  Memory and Network Agents).
- Timestamps are used to order the unified timeline, never to assert causality.
- Every timeline entry carries a timestamp status: ``exact`` (recorded UTC time
  from the evidence), ``uncertain`` (timezone-less or archive metadata time)
  or ``missing`` (no timestamp recorded); missing entries are kept at the end
  and flagged rather than dropped or invented.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
from collections import defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from backend.database.db import Database
from backend.schemas.models import EventType, ensure_utc_iso, utc_now
from backend.schemas.normalize import CROSS_AGENT_KINDS, HASH_KINDS

logger = logging.getLogger(__name__)

CORRELATION_TYPE_BY_KIND = {
    "sha256": "file_hash_match",
    "sha1": "file_hash_match",
    "md5": "file_hash_match",
    "imphash": "import_hash_match",
    "ip": "ip_address_match",
    "domain": "domain_match",
    "url": "url_match",
    "file_path": "file_path_match",
    "registry_key": "registry_key_match",
    "mutex": "mutex_match",
    "email": "email_match",
    "filename": "filename_match",
    "pid": "pid_match",
}

CONFIDENCE_BY_KIND = {
    "sha256": "high", "sha1": "high", "md5": "high", "imphash": "high",
    "ip": "high", "domain": "high", "url": "high",
    "file_path": "medium", "registry_key": "medium", "mutex": "medium",
    "email": "medium", "filename": "medium", "pid": "medium",
}

# Generic operating-system / browser file names are not meaningful identity
# links between agents (every Windows host memory image mentions them).
GENERIC_FILENAMES: Set[str] = {
    "system", "system.exe", "registry", "memcompression", "secure system", "memory compression",
    "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe",
    "svchost.exe", "spoolsv.exe", "taskhostw.exe", "explorer.exe", "cmd.exe", "conhost.exe",
    "powershell.exe", "powershell_ise.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe",
    "ctfmon.exe", "taskhost.exe", "searchindexer.exe", "runtimebroker.exe", "shellexperiencehost.exe",
    "startmenuexperiencehost.exe", "searchapp.exe", "textinputhost.exe", "lockapp.exe",
    "notepad.exe", "wscript.exe", "cscript.exe", "rundll32.exe", "mshta.exe", "regsvr32.exe",
    "chrome.exe", "firefox.exe", "msedge.exe", "iexplore.exe", "opera.exe", "brave.exe",
    "svchost", "lsass", "cmd", "powershell", "conhost", "ntoskrnl.exe", "system32",
    "desktop.ini", "autorun.inf", "index.html", "readme.txt", ".ds_store", "thumbs.db",
    "hosts", "ntuser.dat", "usrclass.dat", "bootmgr", "pagefile.sys", "hiberfil.sys",
}

# Observable kinds that should not produce cross-agent correlations on their own.
NON_CORRELATING_KINDS = {"process_name", "user", "service", "scheduled_task", "yara_rule", "filename_ignored"}

MAX_OBSERVATIONS_PER_CORRELATION = 40


def correlation_id_for(kind: str, normalized: str) -> str:
    digest = hashlib.sha1(f"{kind}|{normalized}".encode("utf-8", "replace")).hexdigest()[:12].upper()
    return f"COR-{digest}"


def _short(value: str, limit: int = 140) -> str:
    value = str(value)
    return value if len(value) <= limit else value[: limit - 3] + "..."


class CorrelationEngine:
    def __init__(self, db: Database, settings: Any = None, bus: Any = None):
        self.db = db
        self.settings = settings
        self.bus = bus

    # ------------------------------------------------------------------ #
    # correlation computation
    # ------------------------------------------------------------------ #
    def compute_correlations(self, investigation_id: str, findings: Sequence[Dict[str, Any]],
                             observables: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        findings_by_id = {f["finding_id"]: f for f in findings}
        groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
        for obs in observables:
            kind = str(obs.get("kind") or "").lower()
            if kind not in CROSS_AGENT_KINDS or kind in NON_CORRELATING_KINDS:
                continue
            normalized = str(obs.get("normalized") or "")
            if not normalized:
                continue
            if kind == "filename" and normalized.lower() in GENERIC_FILENAMES:
                continue
            if kind == "mutex" and len(normalized) < 4:
                continue
            groups[(kind, normalized)].append(obs)

        correlations: List[Dict[str, Any]] = []
        for (kind, normalized), rows in groups.items():
            # Group observations per agent -> distinct findings.
            by_agent: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
            for row in rows:
                agent = str(row.get("source_agent") or "unknown")
                fid = row.get("finding_id") or f"__no_finding__:{row.get('evidence_id') or ''}"
                entry = by_agent[agent].get(fid)
                if entry is None:
                    by_agent[agent][fid] = {
                        "finding_id": row.get("finding_id"),
                        "evidence_id": row.get("evidence_id"),
                        "candidate_id": row.get("candidate_id"),
                        "raw_value": row.get("value"),
                        "context": row.get("context") or {},
                        "occurrences": 1,
                    }
                else:
                    entry["occurrences"] += 1
                    if not entry.get("evidence_id") and row.get("evidence_id"):
                        entry["evidence_id"] = row.get("evidence_id")
                    if not entry.get("candidate_id") and row.get("candidate_id"):
                        entry["candidate_id"] = row.get("candidate_id")
            agents = sorted(a for a, fmap in by_agent.items() if fmap)
            if len(agents) < 2:
                continue

            finding_ids: List[str] = []
            evidence_ids: List[str] = []
            observations: List[Dict[str, Any]] = []
            candidate_ids: Set[str] = set()
            classification_set: Set[str] = set()
            for agent in agents:
                for fid in sorted(by_agent[agent]):
                    obs_entry = by_agent[agent][fid]
                    real_fid = obs_entry.get("finding_id")
                    if real_fid:
                        if real_fid not in finding_ids:
                            finding_ids.append(real_fid)
                        f = findings_by_id.get(real_fid)
                        if f:
                            classification_set.add(str(f.get("classification") or ""))
                    if obs_entry.get("evidence_id") and obs_entry["evidence_id"] not in evidence_ids:
                        evidence_ids.append(obs_entry["evidence_id"])
                    if obs_entry.get("candidate_id"):
                        candidate_ids.add(obs_entry["candidate_id"])
                    observations.append({
                        "agent": agent, "finding_id": real_fid, "evidence_id": obs_entry.get("evidence_id"),
                        "candidate_id": obs_entry.get("candidate_id"), "raw_value": obs_entry.get("raw_value"),
                        "occurrences": obs_entry.get("occurrences", 1),
                        "context": obs_entry.get("context", {}),
                    })

            # Describe each agent's contribution with finding titles for the analyst.
            agent_parts: List[str] = []
            for agent in agents:
                fids = [e["finding_id"] for e in observations if e["agent"] == agent and e.get("finding_id")]
                titles = []
                for fid in fids[:3]:
                    f = findings_by_id.get(fid)
                    if f:
                        titles.append(f"'{_short(f.get('title', ''), 90)}' ({fid})")
                agent_parts.append(f"{agent}: " + (", ".join(titles) if titles else f"{len(fids)} finding(s)"))

            ctype = CORRELATION_TYPE_BY_KIND.get(kind, f"{kind}_match")
            confidence = CONFIDENCE_BY_KIND.get(kind, "medium")
            label = kind.upper() if kind in HASH_KINDS else kind
            if kind == "sha256":
                description = (
                    f"Identical SHA-256 {normalized} was independently reported by {len(agents)} agents "
                    f"({', '.join(agents)}). This links findings that describe the same file content across "
                    f"evidence sources. " + " | ".join(agent_parts)
                )
            elif kind in ("sha1", "md5", "imphash"):
                description = (
                    f"Identical {label} {normalized} was independently reported by {len(agents)} agents "
                    f"({', '.join(agents)}), linking findings about the same file/import table. "
                    + " | ".join(agent_parts)
                )
            else:
                description = (
                    f"Observable {kind} '{_short(normalized, 120)}' was independently reported by {len(agents)} "
                    f"agents ({', '.join(agents)}). This is an evidence-based link between the referenced findings; "
                    "it does not by itself establish that the observable is malicious. " + " | ".join(agent_parts)
                )
            correlations.append({
                "correlation_id": correlation_id_for(kind, normalized),
                "investigation_id": investigation_id,
                "correlation_type": ctype,
                "matched_key": f"{kind}:{normalized}",
                "description": description[:4000],
                "finding_ids": finding_ids[:60],
                "evidence_ids": evidence_ids[:30],
                "agents": agents,
                "confidence": confidence,
                "basis": f"identical normalized {kind} observable extracted from evidence by independent agents",
                "details": {
                    "kind": kind, "normalized_value": normalized,
                    "candidate_ids": sorted(candidate_ids),
                    "observations": observations[:MAX_OBSERVATIONS_PER_CORRELATION],
                    "finding_classifications": sorted(c for c in classification_set if c),
                    "note": "deterministic observable match; timestamps were not used to infer this relationship",
                },
            })
        rank = {"high": 0, "medium": 1, "low": 2}
        correlations.sort(key=lambda c: (rank.get(c["confidence"], 3), c["correlation_type"], c["matched_key"]))
        return correlations

    # ------------------------------------------------------------------ #
    # unified timeline
    # ------------------------------------------------------------------ #
    @staticmethod
    def _timestamp_status(finding: Dict[str, Any], ts: Optional[str]) -> str:
        if not ts:
            return "missing"
        # ZIP archive timestamps carry no timezone (DOS local time); flag them.
        for item in finding.get("supporting_evidence") or []:
            if isinstance(item, dict) and item.get("type") == "file_metadata":
                origin = str(item.get("origin") or "").lower()
                if "zip" in origin:
                    return "uncertain"
                note = str(item.get("timestamp_note") or "").lower()
                if "utc" in note or "timezone" in note or "unanchored" in note:
                    return "uncertain"
        return "exact"

    def build_timeline(self, investigation_id: str, findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        entries: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for f in findings:
            ts = ensure_utc_iso(f.get("timestamp")) if f.get("timestamp") else None
            status = self._timestamp_status(f, ts)
            artifact_type = str(f.get("artifact_type") or "artifact")
            # Inventory/summary/info findings with no timestamp add little to an incident timeline.
            if not ts and artifact_type.endswith("_summary") or artifact_type == "memory_process_inventory":
                continue
            timeline_id = "TL-" + hashlib.sha1(
                f"{investigation_id}|{f['finding_id']}|{ts or 'no-ts'}".encode()).hexdigest()[:12].upper()
            if timeline_id in seen:
                continue
            seen.add(timeline_id)
            description = str(f.get("description") or "")
            entries.append({
                "timeline_id": timeline_id,
                "investigation_id": investigation_id,
                "timestamp": ts,
                "timestamp_status": status,
                "source_agent": f.get("agent_id") or "unknown",
                "title": str(f.get("title") or "")[:300],
                "description": description[:600],
                "severity": f.get("severity") or "info",
                "evidence_id": f.get("evidence_id"),
                "finding_id": f.get("finding_id"),
                "candidate_id": f.get("candidate_id"),
                "details": {
                    "artifact_type": artifact_type,
                    "classification": f.get("classification"),
                    "confidence": f.get("confidence"),
                    "tool": f.get("tool"),
                    "sha256": f.get("sha256"),
                    "file_path": f.get("file_path"),
                    "mitre": f.get("mitre") or [],
                    "recorded_at": f.get("created_at"),
                    "ordering_note": ("Entries are ordered by recorded UTC timestamp only. Chronological order does not "
                                      "imply causation. Entries with timestamp_status 'missing' have no time recorded in the "
                                      "evidence and appear at the end; 'uncertain' timestamps come from archive metadata or "
                                      "unanchored clocks."),
                },
            })
        sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        with_ts = sorted([e for e in entries if e["timestamp"]],
                         key=lambda e: (e["timestamp"], sev_rank.get(e["severity"], 4), e["timeline_id"]))
        without_ts = sorted([e for e in entries if not e["timestamp"]],
                            key=lambda e: (sev_rank.get(e["severity"], 4), e["timeline_id"]))
        # cap to keep the DB/report bounded while keeping chronological coverage
        max_entries = 1500
        combined = with_ts + without_ts
        if len(combined) > max_entries:
            keep_head = with_ts[: int(max_entries * 0.8)]
            keep_tail = with_ts[-int(max_entries * 0.1):] if len(with_ts) > int(max_entries * 0.8) else []
            keep_missing = without_ts[: max(0, max_entries - len(keep_head) - len(keep_tail))]
            combined = keep_head + keep_tail + keep_missing
            for e in combined:
                e["details"]["timeline_truncated"] = True
        return combined

    # ------------------------------------------------------------------ #
    # full recompute (persist + publish)
    # ------------------------------------------------------------------ #
    def _compute_sync(self, investigation_id: str) -> Dict[str, Any]:
        findings = self.db.list_findings(investigation_id)
        observables = self.db.list_observables(investigation_id)
        correlations = self.compute_correlations(investigation_id, findings, observables)
        added, removed = self.db.replace_correlations(investigation_id, correlations)
        timeline = self.build_timeline(investigation_id, findings)
        self.db.replace_timeline(investigation_id, timeline)
        counts = {
            "correlations": len(correlations),
            "high_confidence": sum(1 for c in correlations if c["confidence"] == "high"),
            "timeline_entries": len(timeline),
            "timeline_exact": sum(1 for t in timeline if t["timestamp_status"] == "exact"),
            "timeline_uncertain": sum(1 for t in timeline if t["timestamp_status"] == "uncertain"),
            "timeline_missing": sum(1 for t in timeline if t["timestamp_status"] == "missing"),
            "observables": len(observables),
            "findings": len(findings),
        }
        parsed = [t["timestamp"] for t in timeline if t.get("timestamp")]
        return {
            "investigation_id": investigation_id, "added": added, "removed": removed,
            "total": len(correlations), "counts": counts,
            "earliest": min(parsed) if parsed else None,
            "latest": max(parsed) if parsed else None,
            "computed_at": utc_now(),
            "timeline": timeline,
            "correlations": correlations,
        }

    async def recompute(self, investigation_id: str, reason: str = "event",
                        force_publish: bool = False) -> Dict[str, Any]:
        result = await asyncio.to_thread(self._compute_sync, investigation_id)
        counts = result["counts"]
        if self.bus is not None and (result["added"] or result["removed"] or force_publish or reason in ("final", "initial")):
            payload = {
                "reason": reason, "total": result["total"], "added": result["added"][:60],
                "removed": result["removed"][:60], "counts": counts,
                "earliest": result["earliest"], "latest": result["latest"],
                "computed_at": result["computed_at"],
            }
            dedupe = None
            if not (result["added"] or result["removed"] or force_publish):
                dedupe = f"corr-unchanged:{investigation_id}:{result['total']}:{counts['timeline_entries']}"
            await self.bus.publish(
                investigation_id, EventType.CORRELATION_UPDATED, "correlation_engine",
                payload=payload, dedupe_key=dedupe,
            )
        return result
