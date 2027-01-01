"""SQLite persistence layer for SENTINEL DFIR.

A single local SQLite database (WAL mode) stores investigations, evidence
metadata, findings, durable events, agent tasks, malware candidates/analyses,
observables, correlations, the unified timeline and AI reasoning records.

Short-lived connections are used for every operation so the store is safe to
call from agent worker threads as well as the asyncio event loop.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from backend.schemas.models import utc_now


def _json(value: Any) -> str:
    return json.dumps(value if value is not None else {}, default=str)


def _loads(value: Optional[str], default: Any = None) -> Any:
    if value is None or value == "":
        return {} if default is None else default
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return {} if default is None else default


def _new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12].upper()}"


SCHEMA = """
CREATE TABLE IF NOT EXISTS investigations (
    investigation_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    analyst TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'created',
    created_at TEXT NOT NULL,
    started_at TEXT,
    completed_at TEXT,
    error TEXT,
    config_json TEXT NOT NULL DEFAULT '{}',
    summary_json TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS evidence (
    evidence_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    original_filename TEXT NOT NULL,
    stored_relpath TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size_bytes INTEGER NOT NULL DEFAULT 0,
    kind TEXT NOT NULL DEFAULT 'unknown',
    source TEXT NOT NULL DEFAULT 'upload',
    parent_evidence_id TEXT,
    ingested_at TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    integrity_status TEXT NOT NULL DEFAULT 'verified',
    UNIQUE(investigation_id, sha256)
);
CREATE INDEX IF NOT EXISTS idx_evidence_inv ON evidence(investigation_id);

CREATE TABLE IF NOT EXISTS findings (
    finding_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    evidence_id TEXT,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    artifact_type TEXT NOT NULL DEFAULT 'artifact',
    file_path TEXT,
    timestamp TEXT,
    sha256 TEXT,
    severity TEXT NOT NULL DEFAULT 'medium',
    confidence TEXT NOT NULL DEFAULT 'medium',
    tool TEXT NOT NULL DEFAULT 'builtin',
    method TEXT NOT NULL DEFAULT 'deterministic',
    supporting_evidence_json TEXT NOT NULL DEFAULT '[]',
    mitre_json TEXT NOT NULL DEFAULT '[]',
    classification TEXT NOT NULL DEFAULT 'suspicious_indicator',
    iocs_json TEXT NOT NULL DEFAULT '[]',
    candidate_id TEXT,
    dedupe_key TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(investigation_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_findings_inv ON findings(investigation_id, agent_id);

CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    investigation_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    timestamp TEXT NOT NULL,
    evidence_id TEXT,
    finding_id TEXT,
    payload_json TEXT NOT NULL DEFAULT '{}',
    dedupe_key TEXT,
    UNIQUE(investigation_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS idx_events_inv_seq ON events(investigation_id, seq);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(investigation_id, event_type, seq);

CREATE TABLE IF NOT EXISTS tasks (
    task_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    payload_json TEXT NOT NULL DEFAULT '{}',
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 2,
    timeout_seconds REAL NOT NULL DEFAULT 900,
    error TEXT,
    result_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    updated_at TEXT NOT NULL,
    dedupe_key TEXT UNIQUE
);
CREATE INDEX IF NOT EXISTS idx_tasks_inv ON tasks(investigation_id, status);

CREATE TABLE IF NOT EXISTS candidates (
    candidate_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    filename TEXT NOT NULL,
    original_path TEXT,
    artifact_type TEXT NOT NULL DEFAULT 'file',
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'medium',
    confidence TEXT NOT NULL DEFAULT 'medium',
    size_bytes INTEGER NOT NULL DEFAULT 0,
    analysis_copy_relpath TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    error TEXT,
    UNIQUE(investigation_id, sha256)
);
CREATE INDEX IF NOT EXISTS idx_candidates_inv ON candidates(investigation_id, status);

CREATE TABLE IF NOT EXISTS candidate_sources (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    candidate_id TEXT NOT NULL,
    source_agent TEXT NOT NULL,
    finding_id TEXT,
    evidence_id TEXT,
    original_path TEXT,
    source_refs_json TEXT NOT NULL DEFAULT '[]',
    timestamp TEXT,
    added_at TEXT NOT NULL,
    UNIQUE(candidate_id, source_agent, finding_id, evidence_id)
);
CREATE INDEX IF NOT EXISTS idx_candidate_sources ON candidate_sources(candidate_id);

CREATE TABLE IF NOT EXISTS analyses (
    sha256 TEXT PRIMARY KEY,
    analysis_id TEXT NOT NULL,
    report_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS observables (
    observable_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    source_agent TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    normalized TEXT NOT NULL,
    evidence_id TEXT,
    finding_id TEXT,
    candidate_id TEXT,
    context_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_observables_match
    ON observables(investigation_id, kind, normalized);

CREATE TABLE IF NOT EXISTS correlations (
    correlation_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    correlation_type TEXT NOT NULL,
    matched_key TEXT NOT NULL,
    description TEXT NOT NULL,
    finding_ids_json TEXT NOT NULL DEFAULT '[]',
    evidence_ids_json TEXT NOT NULL DEFAULT '[]',
    agents_json TEXT NOT NULL DEFAULT '[]',
    confidence TEXT NOT NULL DEFAULT 'medium',
    basis TEXT NOT NULL DEFAULT '',
    details_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_correlations_inv ON correlations(investigation_id);

CREATE TABLE IF NOT EXISTS timeline_entries (
    investigation_id TEXT NOT NULL,
    timeline_id TEXT NOT NULL,
    ord INTEGER NOT NULL DEFAULT 0,
    timestamp TEXT,
    timestamp_status TEXT NOT NULL DEFAULT 'exact',
    source_agent TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'info',
    evidence_id TEXT,
    finding_id TEXT,
    candidate_id TEXT,
    details_json TEXT NOT NULL DEFAULT '{}',
    PRIMARY KEY (investigation_id, timeline_id)
);
CREATE INDEX IF NOT EXISTS idx_timeline_inv ON timeline_entries(investigation_id, ord);

CREATE TABLE IF NOT EXISTS ai_analyses (
    analysis_id TEXT PRIMARY KEY,
    investigation_id TEXT NOT NULL,
    status TEXT NOT NULL,
    provider TEXT NOT NULL DEFAULT 'groq',
    model TEXT NOT NULL DEFAULT '',
    result_json TEXT,
    raw_keys_json TEXT NOT NULL DEFAULT '[]',
    citations_rejected INTEGER NOT NULL DEFAULT 0,
    citations_dropped_json TEXT NOT NULL DEFAULT '[]',
    error TEXT,
    cached INTEGER NOT NULL DEFAULT 0,
    prompt_hash TEXT,
    token_estimate INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_inv ON ai_analyses(investigation_id, created_at);

CREATE TABLE IF NOT EXISTS llm_cache (
    cache_key TEXT PRIMARY KEY,
    model TEXT NOT NULL,
    response_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS consumer_offsets (
    subscriber_id TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
);
"""


class Database:
    def __init__(self, path: str | Path):
        self.path = str(path)
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._write_lock = threading.RLock()
        self._init_schema()

    # ------------------------------------------------------------------ #
    # connection helpers
    # ------------------------------------------------------------------ #
    @contextmanager
    def _connect(self, immediate: bool = False):
        conn = sqlite3.connect(self.path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=30000")
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            if immediate:
                conn.execute("BEGIN IMMEDIATE")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        for attempt in range(8):
            try:
                conn = sqlite3.connect(self.path, timeout=30.0)
                try:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("PRAGMA synchronous=NORMAL")
                    conn.executescript(SCHEMA)
                    conn.commit()
                finally:
                    conn.close()
                return
            except sqlite3.OperationalError as exc:
                if "locked" in str(exc).lower() and attempt < 7:
                    time.sleep(0.1 * (attempt + 1))
                    continue
                raise

    # ------------------------------------------------------------------ #
    # investigations
    # ------------------------------------------------------------------ #
    def create_investigation(self, title: str, description: str = "", analyst: str = "") -> Dict[str, Any]:
        inv_id = _new_id("INV")
        now = utc_now()
        with self._connect(immediate=True) as conn:
            conn.execute(
                "INSERT INTO investigations(investigation_id,title,description,analyst,status,created_at) "
                "VALUES (?,?,?,?,?,?)",
                (inv_id, title.strip(), description.strip(), analyst.strip(), "created", now),
            )
        return self.get_investigation(inv_id)  # type: ignore[return-value]

    def get_investigation(self, investigation_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM investigations WHERE investigation_id=?",
                               (investigation_id,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["config"] = _loads(d.pop("config_json"), {})
        d["summary"] = _loads(d.pop("summary_json"), {})
        return d

    def list_investigations(self) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM investigations ORDER BY created_at DESC").fetchall()
        out = []
        for row in rows:
            d = dict(row)
            d["config"] = _loads(d.pop("config_json"), {})
            d["summary"] = _loads(d.pop("summary_json"), {})
            out.append(d)
        return out

    def update_investigation(self, investigation_id: str, **fields) -> Optional[Dict[str, Any]]:
        allowed = {"title", "description", "analyst", "status", "started_at",
                   "completed_at", "error", "config_json", "summary_json"}
        sets, params = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key in ("config_json", "summary_json") and not isinstance(value, str):
                value = _json(value)
            sets.append(f"{key}=?")
            params.append(value)
        if not sets:
            return self.get_investigation(investigation_id)
        params.append(investigation_id)
        with self._connect(immediate=True) as conn:
            conn.execute(f"UPDATE investigations SET {', '.join(sets)} WHERE investigation_id=?", params)
        return self.get_investigation(investigation_id)

    def active_investigation_ids(self) -> List[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT investigation_id FROM investigations WHERE status IN "
                "('created','running','recovering') ORDER BY created_at"
            ).fetchall()
        return [r["investigation_id"] for r in rows]

    def stuck_investigation_ids(self) -> List[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT investigation_id FROM investigations WHERE status IN ('running','recovering')"
            ).fetchall()
        return [r["investigation_id"] for r in rows]

    # ------------------------------------------------------------------ #
    # evidence
    # ------------------------------------------------------------------ #
    def add_evidence(self, record: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        now = record.get("ingested_at") or utc_now()
        with self._connect(immediate=True) as conn:
            existing = conn.execute(
                "SELECT * FROM evidence WHERE investigation_id=? AND sha256=?",
                (record["investigation_id"], record["sha256"]),
            ).fetchone()
            if existing:
                return self._evidence_row(existing), False
            conn.execute(
                "INSERT INTO evidence(evidence_id,investigation_id,original_filename,stored_relpath,"
                "sha256,size_bytes,kind,source,parent_evidence_id,ingested_at,metadata_json,integrity_status) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    record["evidence_id"], record["investigation_id"], record["original_filename"],
                    record["stored_relpath"], record["sha256"], int(record.get("size_bytes", 0)),
                    record.get("kind", "unknown"), record.get("source", "upload"),
                    record.get("parent_evidence_id"), now,
                    _json(record.get("metadata", {})), record.get("integrity_status", "verified"),
                ),
            )
        return self.get_evidence(record["evidence_id"]), True  # type: ignore[return-value]

    @staticmethod
    def _evidence_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["metadata"] = _loads(d.pop("metadata_json"), {})
        return d

    def get_evidence(self, evidence_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
        return self._evidence_row(row) if row else None

    def update_evidence(self, evidence_id: str, **fields) -> None:
        allowed = {"integrity_status", "kind", "metadata_json", "stored_relpath", "parent_evidence_id"}
        sets, params = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key == "metadata_json" and not isinstance(value, str):
                value = _json(value)
            sets.append(f"{key}=?")
            params.append(value)
        if not sets:
            return
        params.append(evidence_id)
        with self._connect(immediate=True) as conn:
            conn.execute(f"UPDATE evidence SET {', '.join(sets)} WHERE evidence_id=?", params)

    def list_evidence(self, investigation_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM evidence WHERE investigation_id=? ORDER BY ingested_at",
                                (investigation_id,)).fetchall()
        return [self._evidence_row(r) for r in rows]

    # ------------------------------------------------------------------ #
    # findings
    # ------------------------------------------------------------------ #
    @staticmethod
    def _finding_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["supporting_evidence"] = _loads(d.pop("supporting_evidence_json"), [])
        d["mitre"] = _loads(d.pop("mitre_json"), [])
        d["iocs"] = _loads(d.pop("iocs_json"), [])
        d.pop("dedupe_key", None)
        return d

    def insert_finding(self, finding: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        """Insert a finding idempotently. Returns (finding, created)."""
        finding_id = finding.get("finding_id")
        if not finding_id:
            finding_id = "FND-" + uuid.uuid4().hex[:12].upper()
        with self._connect(immediate=True) as conn:
            row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
            if row:
                return self._finding_row(row), False
            if finding.get("dedupe_key"):
                row = conn.execute(
                    "SELECT * FROM findings WHERE investigation_id=? AND dedupe_key=?",
                    (finding["investigation_id"], finding["dedupe_key"]),
                ).fetchone()
                if row:
                    return self._finding_row(row), False
            conn.execute(
                "INSERT INTO findings(finding_id,investigation_id,agent_id,evidence_id,title,description,"
                "artifact_type,file_path,timestamp,sha256,severity,confidence,tool,method,"
                "supporting_evidence_json,mitre_json,classification,iocs_json,candidate_id,dedupe_key,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    finding_id, finding["investigation_id"], finding["agent_id"],
                    finding.get("evidence_id"), finding.get("title", "Untitled finding"),
                    finding.get("description", ""), finding.get("artifact_type", "artifact"),
                    finding.get("file_path"), finding.get("timestamp"), finding.get("sha256"),
                    finding.get("severity", "medium"), finding.get("confidence", "medium"),
                    finding.get("tool", "builtin"), finding.get("method", "deterministic"),
                    _json(finding.get("supporting_evidence", [])), _json(finding.get("mitre", [])),
                    finding.get("classification", "suspicious_indicator"),
                    _json(finding.get("iocs", [])), finding.get("candidate_id"),
                    finding.get("dedupe_key"), finding.get("created_at") or utc_now(),
                ),
            )
        saved = self.get_finding(finding_id)
        return saved, True  # type: ignore[return-value]

    def get_finding(self, finding_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        return self._finding_row(row) if row else None

    def list_findings(self, investigation_id: str, agent_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            if agent_id:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE investigation_id=? AND agent_id=? ORDER BY created_at, finding_id",
                    (investigation_id, agent_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE investigation_id=? ORDER BY created_at, finding_id",
                    (investigation_id,),
                ).fetchall()
        return [self._finding_row(r) for r in rows]

    def update_finding(self, finding_id: str, **fields) -> None:
        allowed = {"candidate_id", "iocs_json", "mitre_json", "supporting_evidence_json"}
        sets, params = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key.endswith("_json") and not isinstance(value, str):
                value = _json(value)
            sets.append(f"{key}=?")
            params.append(value)
        if not sets:
            return
        params.append(finding_id)
        with self._connect(immediate=True) as conn:
            conn.execute(f"UPDATE findings SET {', '.join(sets)} WHERE finding_id=?", params)

    # ------------------------------------------------------------------ #
    # events (durable event log)
    # ------------------------------------------------------------------ #
    @staticmethod
    def _event_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["payload"] = _loads(d.pop("payload_json"), {})
        return d

    def append_event(self, event: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        """Append an event if its event_id/dedupe key is new.

        Returns (event, inserted). A duplicate returns the previously stored
        event so callers get the canonical seq/event_id.
        """
        payload = _json(event.get("payload", {}))
        event_id = event.get("event_id") or _new_id("EVT")
        dedupe_key = event.get("dedupe_key")
        try:
            with self._connect(immediate=True) as conn:
                cur = conn.execute(
                    "INSERT OR IGNORE INTO events(event_id,investigation_id,agent_id,event_type,"
                    "timestamp,evidence_id,finding_id,payload_json,dedupe_key) VALUES (?,?,?,?,?,?,?,?,?)",
                    (
                        event_id, event["investigation_id"], event["agent_id"], event["event_type"],
                        event.get("timestamp") or utc_now(), event.get("evidence_id"),
                        event.get("finding_id"), payload, dedupe_key,
                    ),
                )
                if cur.rowcount == 1:
                    row = conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
                    return self._event_row(row), True
                row = None
                if dedupe_key:
                    row = conn.execute(
                        "SELECT * FROM events WHERE investigation_id=? AND dedupe_key=?",
                        (event["investigation_id"], dedupe_key),
                    ).fetchone()
                if row is None:
                    row = conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
                return self._event_row(row), False
        except sqlite3.OperationalError as exc:
            if "unique" not in str(exc).lower():
                raise
            with self._connect() as conn:
                row = conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
            if row:
                return self._event_row(row), False
            raise

    def get_event(self, event_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM events WHERE event_id=?", (event_id,)).fetchone()
        return self._event_row(row) if row else None

    def list_events(self, investigation_id: Optional[str] = None, after_seq: int = 0,
                    event_types: Optional[Sequence[str]] = None, limit: int = 1000,
                    order: str = "asc") -> List[Dict[str, Any]]:
        where, params = ["after_seq_placeholder"], []
        sql = "SELECT * FROM events WHERE seq > ?"
        params.append(int(after_seq))
        if investigation_id:
            sql += " AND investigation_id=?"
            params.append(investigation_id)
        if event_types:
            marks = ",".join("?" for _ in event_types)
            sql += f" AND event_type IN ({marks})"
            params.extend(event_types)
        direction = "DESC" if order.lower() == "desc" else "ASC"
        sql += f" ORDER BY seq {direction} LIMIT ?"
        params.append(int(limit))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        result = [self._event_row(r) for r in rows]
        if direction == "DESC":
            result.reverse()
        return result

    def last_event_seq(self, investigation_id: Optional[str] = None) -> int:
        with self._connect() as conn:
            if investigation_id:
                row = conn.execute("SELECT COALESCE(MAX(seq),0) AS m FROM events WHERE investigation_id=?",
                                   (investigation_id,)).fetchone()
            else:
                row = conn.execute("SELECT COALESCE(MAX(seq),0) AS m FROM events").fetchone()
        return int(row["m"])

    # ------------------------------------------------------------------ #
    # tasks
    # ------------------------------------------------------------------ #
    @staticmethod
    def _task_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["payload"] = _loads(d.pop("payload_json"), {})
        d["result"] = _loads(d.pop("result_json"), {})
        return d

    def create_task(self, investigation_id: str, agent_id: str, kind: str,
                    payload: Optional[Dict[str, Any]] = None, dedupe_key: Optional[str] = None,
                    max_attempts: int = 2, timeout_seconds: float = 900.0) -> Tuple[Dict[str, Any], bool]:
        now = utc_now()
        task_id = _new_id("TSK")
        with self._connect(immediate=True) as conn:
            if dedupe_key:
                row = conn.execute("SELECT * FROM tasks WHERE dedupe_key=?", (dedupe_key,)).fetchone()
                if row:
                    return self._task_row(row), False
            conn.execute(
                "INSERT INTO tasks(task_id,investigation_id,agent_id,kind,status,payload_json,"
                "attempts,max_attempts,timeout_seconds,result_json,created_at,updated_at,dedupe_key) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (task_id, investigation_id, agent_id, kind, "pending", _json(payload), 0,
                 max_attempts, float(timeout_seconds), "{}", now, now, dedupe_key),
            )
            row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        return self._task_row(row), True

    def get_task(self, task_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id=?", (task_id,)).fetchone()
        return self._task_row(row) if row else None

    def list_tasks(self, investigation_id: str, status: Optional[str] = None) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM tasks WHERE investigation_id=?"
        params: List[Any] = [investigation_id]
        if status:
            sql += " AND status=?"
            params.append(status)
        sql += " ORDER BY created_at, task_id"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._task_row(r) for r in rows]

    def update_task(self, task_id: str, **fields) -> Optional[Dict[str, Any]]:
        allowed = {"status", "attempts", "error", "result_json", "started_at", "finished_at", "updated_at"}
        sets, params = [], []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key == "result_json" and not isinstance(value, str):
                value = _json(value)
            sets.append(f"{key}=?")
            params.append(value)
        sets.append("updated_at=?")
        params.append(utc_now())
        params.append(task_id)
        with self._connect(immediate=True) as conn:
            conn.execute(f"UPDATE tasks SET {', '.join(sets)} WHERE task_id=?", params)
        return self.get_task(task_id)

    def reset_interrupted_work(self, investigation_id: str) -> None:
        """After a crash/shutdown, make interrupted tasks/candidates runnable."""
        now = utc_now()
        with self._connect(immediate=True) as conn:
            conn.execute(
                "UPDATE tasks SET status='pending', started_at=NULL, updated_at=? "
                "WHERE investigation_id=? AND status='running'",
                (now, investigation_id),
            )
            conn.execute(
                "UPDATE candidates SET status='pending', updated_at=? "
                "WHERE investigation_id=? AND status='analyzing'",
                (now, investigation_id),
            )

    # ------------------------------------------------------------------ #
    # candidates / sources / analyses
    # ------------------------------------------------------------------ #
    @staticmethod
    def _candidate_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["sources"] = []
        return d

    def register_candidate(self, candidate: Dict[str, Any], source: Dict[str, Any]) -> Tuple[Dict[str, Any], bool]:
        """Register a malware candidate (unique per investigation + sha256).

        A duplicate artifact from another agent/source adds a source record
        and returns created=False. This is the artifact-level dedupe.
        """
        now = utc_now()
        cid = candidate.get("candidate_id") or ("CAND-" + hashlib.sha1(
            f"{candidate['investigation_id']}|{candidate['sha256']}".encode()).hexdigest()[:12].upper())
        with self._connect(immediate=True) as conn:
            existing = conn.execute("SELECT * FROM candidates WHERE candidate_id=?", (cid,)).fetchone()
            created = False
            if not existing:
                existing = conn.execute(
                    "SELECT * FROM candidates WHERE investigation_id=? AND sha256=?",
                    (candidate["investigation_id"], candidate["sha256"]),
                ).fetchone()
            if not existing:
                conn.execute(
                    "INSERT INTO candidates(candidate_id,investigation_id,sha256,filename,original_path,"
                    "artifact_type,description,severity,confidence,size_bytes,analysis_copy_relpath,"
                    "status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        cid, candidate["investigation_id"], candidate["sha256"], candidate["filename"],
                        candidate.get("original_path"), candidate.get("artifact_type", "file"),
                        candidate.get("description", ""), candidate.get("severity", "medium"),
                        candidate.get("confidence", "medium"), int(candidate.get("size_bytes", 0)),
                        candidate["analysis_copy_relpath"], "pending", now, now,
                    ),
                )
                created = True
                existing = conn.execute("SELECT * FROM candidates WHERE candidate_id=?", (cid,)).fetchone()
            cid = existing["candidate_id"]
            conn.execute(
                "INSERT OR IGNORE INTO candidate_sources(candidate_id,source_agent,finding_id,evidence_id,"
                "original_path,source_refs_json,timestamp,added_at) VALUES (?,?,?,?,?,?,?,?)",
                (
                    cid, source.get("source_agent", "unknown"), source.get("finding_id"),
                    source.get("evidence_id"), source.get("original_path"),
                    _json(source.get("source_refs", [])), source.get("timestamp"), now,
                ),
            )
        return self.get_candidate(cid), created  # type: ignore[return-value]

    def get_candidate(self, candidate_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM candidates WHERE candidate_id=?", (candidate_id,)).fetchone()
            if not row:
                return None
            d = self._candidate_row(row)
            src = conn.execute("SELECT * FROM candidate_sources WHERE candidate_id=? ORDER BY id",
                               (candidate_id,)).fetchall()
        d["sources"] = [self._source_row(s) for s in src]
        return d

    @staticmethod
    def _source_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["source_refs"] = _loads(d.pop("source_refs_json"), [])
        d.pop("id", None)
        return d

    def list_candidates(self, investigation_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM candidates WHERE investigation_id=? ORDER BY created_at, candidate_id",
                (investigation_id,),
            ).fetchall()
            out = []
            for row in rows:
                d = self._candidate_row(row)
                src = conn.execute("SELECT * FROM candidate_sources WHERE candidate_id=? ORDER BY id",
                                   (d["candidate_id"],)).fetchall()
                d["sources"] = [self._source_row(s) for s in src]
                out.append(d)
        return out

    def claim_candidate(self, candidate_id: str) -> Optional[Dict[str, Any]]:
        """Atomically move pending -> analyzing. Only one worker can win."""
        with self._connect(immediate=True) as conn:
            cur = conn.execute(
                "UPDATE candidates SET status='analyzing', updated_at=? "
                "WHERE candidate_id=? AND status='pending'",
                (utc_now(), candidate_id),
            )
            if cur.rowcount != 1:
                return None
        return self.get_candidate(candidate_id)

    def update_candidate(self, candidate_id: str, **fields) -> Optional[Dict[str, Any]]:
        allowed = {"status", "error", "analysis_copy_relpath"}
        sets, params = [], []
        for key, value in fields.items():
            if key in allowed:
                sets.append(f"{key}=?")
                params.append(value)
        if not sets:
            return self.get_candidate(candidate_id)
        sets.append("updated_at=?")
        params.append(utc_now())
        params.append(candidate_id)
        with self._connect(immediate=True) as conn:
            conn.execute(f"UPDATE candidates SET {', '.join(sets)} WHERE candidate_id=?", params)
        return self.get_candidate(candidate_id)

    def reset_candidate(self, candidate_id: str) -> None:
        with self._connect(immediate=True) as conn:
            conn.execute("UPDATE candidates SET status='pending', updated_at=? WHERE candidate_id=?",
                         (utc_now(), candidate_id))

    def get_analysis(self, sha256: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM analyses WHERE sha256=?", (sha256,)).fetchone()
        if not row:
            return None
        d = dict(row)
        d["report"] = _loads(d.pop("report_json"), {})
        return d

    def save_analysis(self, sha256: str, analysis_id: str, report: Dict[str, Any]) -> None:
        with self._connect(immediate=True) as conn:
            conn.execute(
                "INSERT OR IGNORE INTO analyses(sha256,analysis_id,report_json,created_at) VALUES (?,?,?,?)",
                (sha256, analysis_id, _json(report), utc_now()),
            )

    # ------------------------------------------------------------------ #
    # observables
    # ------------------------------------------------------------------ #
    def add_observables(self, observables: Iterable[Dict[str, Any]]) -> int:
        rows = []
        now = utc_now()
        for obs in observables:
            oid = obs.get("observable_id") or ("OBS-" + hashlib.sha1(
                f"{obs['investigation_id']}|{obs['source_agent']}|{obs['kind']}|{obs['normalized']}|"
                f"{obs.get('evidence_id')}|{obs.get('finding_id')}|{obs.get('candidate_id')}".encode()
            ).hexdigest()[:14].upper())
            rows.append((
                oid, obs["investigation_id"], obs["source_agent"], obs["kind"], obs["value"],
                obs["normalized"], obs.get("evidence_id"), obs.get("finding_id"),
                obs.get("candidate_id"), _json(obs.get("context", {})), obs.get("created_at") or now,
            ))
        if not rows:
            return 0
        with self._connect(immediate=True) as conn:
            before = conn.total_changes
            conn.executemany(
                "INSERT OR IGNORE INTO observables(observable_id,investigation_id,source_agent,kind,value,"
                "normalized,evidence_id,finding_id,candidate_id,context_json,created_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                rows,
            )
            inserted = conn.total_changes - before
        return int(inserted)

    @staticmethod
    def _observable_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["context"] = _loads(d.pop("context_json"), {})
        return d

    def list_observables(self, investigation_id: str, kind: Optional[str] = None) -> List[Dict[str, Any]]:
        sql = "SELECT * FROM observables WHERE investigation_id=?"
        params: List[Any] = [investigation_id]
        if kind:
            sql += " AND kind=?"
            params.append(kind)
        sql += " ORDER BY kind, normalized, source_agent"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [self._observable_row(r) for r in rows]

    # ------------------------------------------------------------------ #
    # correlations
    # ------------------------------------------------------------------ #
    @staticmethod
    def _correlation_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["finding_ids"] = _loads(d.pop("finding_ids_json"), [])
        d["evidence_ids"] = _loads(d.pop("evidence_ids_json"), [])
        d["agents"] = _loads(d.pop("agents_json"), [])
        d["details"] = _loads(d.pop("details_json"), {})
        return d

    def list_correlations(self, investigation_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM correlations WHERE investigation_id=? ORDER BY confidence DESC, correlation_id",
                (investigation_id,),
            ).fetchall()
        return [self._correlation_row(r) for r in rows]

    def replace_correlations(self, investigation_id: str,
                             correlations: List[Dict[str, Any]]) -> Tuple[List[str], List[str]]:
        """Replace deterministic correlations; returns (added_ids, removed_ids)."""
        now = utc_now()
        with self._connect(immediate=True) as conn:
            old_rows = conn.execute("SELECT correlation_id, created_at FROM correlations WHERE investigation_id=?",
                                    (investigation_id,)).fetchall()
            old = {r["correlation_id"]: r["created_at"] for r in old_rows}
            new_ids = {c["correlation_id"] for c in correlations}
            conn.execute("DELETE FROM correlations WHERE investigation_id=?", (investigation_id,))
            for c in correlations:
                conn.execute(
                    "INSERT OR REPLACE INTO correlations(correlation_id,investigation_id,correlation_type,"
                    "matched_key,description,finding_ids_json,evidence_ids_json,agents_json,confidence,basis,"
                    "details_json,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        c["correlation_id"], investigation_id, c["correlation_type"], c["matched_key"],
                        c["description"], _json(c.get("finding_ids", [])), _json(c.get("evidence_ids", [])),
                        _json(c.get("agents", [])), c.get("confidence", "medium"), c.get("basis", ""),
                        _json(c.get("details", {})), old.get(c["correlation_id"]) or now,
                    ),
                )
        added = sorted(new_ids - set(old))
        removed = sorted(set(old) - new_ids)
        return added, removed

    # ------------------------------------------------------------------ #
    # timeline
    # ------------------------------------------------------------------ #
    @staticmethod
    def _timeline_row(row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["details"] = _loads(d.pop("details_json"), {})
        d.pop("ord", None)
        return d

    def replace_timeline(self, investigation_id: str, entries: List[Dict[str, Any]]) -> None:
        with self._connect(immediate=True) as conn:
            conn.execute("DELETE FROM timeline_entries WHERE investigation_id=?", (investigation_id,))
            for i, e in enumerate(entries):
                conn.execute(
                    "INSERT OR REPLACE INTO timeline_entries(investigation_id,timeline_id,ord,timestamp,"
                    "timestamp_status,source_agent,title,description,severity,evidence_id,finding_id,"
                    "candidate_id,details_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (
                        investigation_id, e["timeline_id"], i, e.get("timestamp"),
                        e.get("timestamp_status", "exact"), e.get("source_agent", "system"),
                        e.get("title", ""), e.get("description", ""), e.get("severity", "info"),
                        e.get("evidence_id"), e.get("finding_id"), e.get("candidate_id"),
                        _json(e.get("details", {})),
                    ),
                )

    def list_timeline(self, investigation_id: str) -> List[Dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM timeline_entries WHERE investigation_id=? ORDER BY ord",
                (investigation_id,),
            ).fetchall()
        return [self._timeline_row(r) for r in rows]

    # ------------------------------------------------------------------ #
    # AI analyses + cache
    # ------------------------------------------------------------------ #
    def save_ai_analysis(self, record: Dict[str, Any]) -> Dict[str, Any]:
        now = utc_now()
        analysis_id = record.get("analysis_id") or _new_id("AI")
        with self._connect(immediate=True) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO ai_analyses(analysis_id,investigation_id,status,provider,model,"
                "result_json,raw_keys_json,citations_rejected,citations_dropped_json,error,cached,"
                "prompt_hash,token_estimate,created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    analysis_id, record["investigation_id"], record.get("status", "completed"),
                    record.get("provider", "groq"), record.get("model", ""),
                    _json(record["result"]) if record.get("result") is not None else None,
                    _json(record.get("raw_keys", [])), int(record.get("citations_rejected", 0)),
                    _json(record.get("citations_dropped", [])), record.get("error"),
                    1 if record.get("cached") else 0, record.get("prompt_hash"),
                    int(record.get("token_estimate", 0)), record.get("created_at") or now,
                ),
            )
        return self.latest_ai_analysis(record["investigation_id"])  # type: ignore[return-value]

    def latest_ai_analysis(self, investigation_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM ai_analyses WHERE investigation_id=? ORDER BY created_at DESC, rowid DESC LIMIT 1",
                (investigation_id,),
            ).fetchone()
        if not row:
            return None
        d = dict(row)
        result = _loads(d.pop("result_json"), None) if d.get("result_json") else None
        d["result"] = result
        d["raw_keys"] = _loads(d.pop("raw_keys_json"), [])
        d["citations_dropped"] = _loads(d.pop("citations_dropped_json"), [])
        d["cached"] = bool(d.get("cached"))
        return d

    def cache_get(self, cache_key: str) -> Optional[Dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM llm_cache WHERE cache_key=?", (cache_key,)).fetchone()
        if not row:
            return None
        return _loads(row["response_json"], {})

    def cache_set(self, cache_key: str, model: str, response: Dict[str, Any]) -> None:
        with self._connect(immediate=True) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO llm_cache(cache_key,model,response_json,created_at) VALUES (?,?,?,?)",
                (cache_key, model, _json(response), utc_now()),
            )

    # ------------------------------------------------------------------ #
    # consumer offsets
    # ------------------------------------------------------------------ #
    def get_consumer_offset(self, subscriber_id: str) -> int:
        with self._connect() as conn:
            row = conn.execute("SELECT last_seq FROM consumer_offsets WHERE subscriber_id=?",
                               (subscriber_id,)).fetchone()
        return int(row["last_seq"]) if row else 0

    def set_consumer_offset(self, subscriber_id: str, last_seq: int) -> None:
        with self._connect(immediate=True) as conn:
            conn.execute(
                "INSERT INTO consumer_offsets(subscriber_id,last_seq,updated_at) VALUES (?,?,?) "
                "ON CONFLICT(subscriber_id) DO UPDATE SET last_seq=excluded.last_seq, updated_at=excluded.updated_at",
                (subscriber_id, int(last_seq), utc_now()),
            )

    def reset_consumer_offset(self, subscriber_id: str) -> None:
        with self._connect(immediate=True) as conn:
            conn.execute("DELETE FROM consumer_offsets WHERE subscriber_id=?", (subscriber_id,))

    # ------------------------------------------------------------------ #
    # reporting helpers
    # ------------------------------------------------------------------ #
    def investigation_counts(self, investigation_id: str) -> Dict[str, int]:
        tables = {
            "evidence": "evidence",
            "findings": "findings",
            "events": "events",
            "candidates": "candidates",
            "correlations": "correlations",
            "timeline": "timeline_entries",
        }
        out: Dict[str, int] = {}
        with self._connect() as conn:
            for key, table in tables.items():
                row = conn.execute(f"SELECT COUNT(*) AS c FROM {table} WHERE investigation_id=?",
                                   (investigation_id,)).fetchone()
                out[key] = int(row["c"])
        return out

    def delete_all(self) -> None:
        """Test helper: wipe all tables (does not touch files)."""
        with self._connect(immediate=True) as conn:
            for table in ("timeline_entries", "correlations", "observables", "analyses",
                          "candidate_sources", "candidates", "tasks", "events", "findings",
                          "evidence", "ai_analyses", "llm_cache", "consumer_offsets", "investigations"):
                conn.execute(f"DELETE FROM {table}")
