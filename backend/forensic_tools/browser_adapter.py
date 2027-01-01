"""Read-only browser artifact parsing (History / places.sqlite) on copies.

Credential stores (Login Data, logins.json, cookies.sqlite, key4.db) are
intentionally NOT parsed for values; SENTINEL only records their existence
and location so that secrets are never exposed in findings or reports.
"""

from __future__ import annotations

import sqlite3
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from backend.forensic_tools.tsk_adapter import epoch_to_iso

CHROME_EPOCH_OFFSET_SECONDS = 11644473600


def _chrome_time(value: Any) -> Optional[str]:
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return None
    if ts <= 0:
        return None
    return epoch_to_iso(ts / 1_000_000 - CHROME_EPOCH_OFFSET_SECONDS)


def _firefox_time(value: Any) -> Optional[str]:
    try:
        ts = float(value)
    except (TypeError, ValueError):
        return None
    if ts <= 0:
        return None
    return epoch_to_iso(ts / 1_000_000)


def _open_copy(data: bytes) -> sqlite3.Connection:
    tmp = Path(tempfile.gettempdir()) / f"sentinel_sqlite_{uuid.uuid4().hex[:10]}.db"
    tmp.write_bytes(data)
    conn = sqlite3.connect(f"file:{tmp.as_posix()}?mode=ro&immutable=1", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    # keep tmp path for cleanup via attribute on the connection wrapper is not possible; attach
    setattr(conn, "_sentinel_tmp", tmp)
    return conn


def _close(conn: sqlite3.Connection) -> None:
    tmp = getattr(conn, "_sentinel_tmp", None)
    try:
        conn.close()
    except Exception:
        pass
    if tmp is not None:
        try:
            Path(tmp).unlink(missing_ok=True)
        except OSError:
            pass


def parse_chrome_history(data: bytes, max_rows: int = 80) -> Dict[str, Any]:
    out: Dict[str, Any] = {"browser": "chromium", "downloads": [], "urls": [], "error": None}
    try:
        conn = _open_copy(data)
    except Exception as exc:
        out["error"] = f"could not open History database copy: {exc}"
        return out
    try:
        try:
            chain: Dict[int, List[str]] = {}
            for row in conn.execute("SELECT id, chain_index, url FROM downloads_url_chains ORDER BY id, chain_index LIMIT 1000"):
                chain.setdefault(int(row["id"]), []).append(str(row["url"]))
            rows = conn.execute(
                "SELECT id, current_path, target_path, tab_url, referrer, start_time, end_time, "
                "received_bytes, total_bytes, state, danger_type, mime_type, interrupt_reason "
                "FROM downloads ORDER BY start_time DESC LIMIT ?", (max_rows,)
            ).fetchall()
            for r in rows:
                d = dict(r)
                d["urls"] = chain.get(int(d["id"]), [])
                d["start_time_utc"] = _chrome_time(d.get("start_time"))
                d["end_time_utc"] = _chrome_time(d.get("end_time"))
                out["downloads"].append(d)
        except sqlite3.Error as exc:
            out["downloads_error"] = str(exc)[:200]
        try:
            rows = conn.execute(
                "SELECT url, title, visit_count, last_visit_time FROM urls "
                "WHERE last_visit_time > 0 ORDER BY last_visit_time DESC LIMIT ?", (max_rows,)
            ).fetchall()
            for r in rows:
                d = dict(r)
                d["last_visit_utc"] = _chrome_time(d.get("last_visit_time"))
                out["urls"].append(d)
        except sqlite3.Error as exc:
            out["urls_error"] = str(exc)[:200]
    finally:
        _close(conn)
    if out["downloads"] or out["urls"]:
        out["error"] = None
    return out


def parse_firefox_places(data: bytes, max_rows: int = 80) -> Dict[str, Any]:
    out: Dict[str, Any] = {"browser": "firefox", "downloads": [], "urls": [], "error": None}
    try:
        conn = _open_copy(data)
    except Exception as exc:
        out["error"] = f"could not open places database copy: {exc}"
        return out
    try:
        try:
            rows = conn.execute(
                "SELECT url, title, visit_count, last_visit_date FROM moz_places "
                "WHERE last_visit_date IS NOT NULL ORDER BY last_visit_date DESC LIMIT ?", (max_rows,)
            ).fetchall()
            for r in rows:
                d = dict(r)
                d["last_visit_utc"] = _firefox_time(d.get("last_visit_date"))
                out["urls"].append(d)
        except sqlite3.Error as exc:
            out["urls_error"] = str(exc)[:200]
    finally:
        _close(conn)
    return out


def url_host(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""
