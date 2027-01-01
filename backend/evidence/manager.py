"""Evidence preservation and integrity management for SENTINEL DFIR.

Design principles:
- originals are never modified: uploads/streams are copied into a
  content-addressed store (``data/evidence/store/<sha[:2]>/<sha256><ext>``)
  and marked read-only;
- every access through :meth:`resolve_copy` re-verifies SHA-256 first;
- an append-only chain-of-custody log records ingest/access/verify/extract;
- safe filenames, size limits and ZIP path-traversal protection;
- extracted artifacts are stored separately under ``data/extracted`` as
  read-only analysis copies and registered with a parent evidence reference.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import shutil
import stat
import tempfile
import threading
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, BinaryIO, Dict, Iterable, List, Optional, Tuple

from backend.config import Settings
from backend.database.db import Database
from backend.schemas.models import EvidenceKind, utc_now

CHUNK = 4 * 1024 * 1024
_WINDOWS_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_ALLOWED_EXT_RE = re.compile(r"^\.[A-Za-z0-9]{1,10}$")

DISK_EXTENSIONS = {".e01", ".raw", ".dd", ".img", ".vhd", ".vhdx", ".zip", ".001", ".dsk"}
MEMORY_EXTENSIONS = {".dmp", ".mem", ".vmem", ".lime", ".crash", ".hiberfil"}
PCAP_EXTENSIONS = {".pcap", ".pcapng", ".cap"}
NETWORK_LOG_HINTS = (
    "zeek", "conn.log", "dns.log", "http.log", "files.log", "ssl.log", "x509.log",
    "eve.json", "suricata", "pcap", "network", "netflow", "ipfix", "dns", "proxy",
    "firewall", "access.log", "http", "flow",
)
MEMORY_NAME_HINTS = ("mem", "ram", "memory", "vmem", "dump", "lime", "win10", "win-10")


class EvidenceError(Exception):
    """Evidence handling error."""


class EvidenceIntegrityError(EvidenceError):
    """Stored evidence failed its SHA-256 integrity check."""


class EvidenceLimitError(EvidenceError):
    """Upload/archive exceeds configured safety limits."""


class ToolUnavailableError(Exception):
    """A required external forensic engine/tool is not installed."""


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Hash a file, retrying briefly on transient Windows AV/filter locks.

    On hosts with real-time antivirus, a just-written file can transiently fail
    to open (EINVAL/EACCES/EBUSY) while the filter driver scans it. Forensics
    must not report an integrity failure for that, so retry a few times.
    """
    last_exc: Optional[BaseException] = None
    for attempt in range(6):
        try:
            h = hashlib.sha256()
            with open(path, "rb") as fh:
                while True:
                    chunk = fh.read(CHUNK)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest()
        except OSError as exc:
            last_exc = exc
            if getattr(exc, "errno", None) not in (22, 5, 13, 32) and not isinstance(exc, PermissionError):
                raise
            time.sleep(0.05 * (attempt + 1))
    assert last_exc is not None
    raise last_exc


def safe_filename(filename: str, fallback: str = "artifact.bin", max_len: int = 128) -> str:
    """Return a safe basename with no directories, traversal or control chars."""
    raw = (filename or "").replace("\\", "/").split("/")[-1]
    raw = "".join(ch for ch in raw if ch >= " " and ch != "\x7f")
    raw = re.sub(r'[<>:"|?*]', "_", raw).strip(" .")
    if not raw:
        raw = fallback
    stem, dot, ext = raw.rpartition(".")
    if not dot:
        stem, ext = raw, ""
    if stem.upper() in _WINDOWS_RESERVED:
        stem = "_" + stem
    if len(stem) > max_len:
        stem = stem[:max_len]
    return f"{stem}.{ext}" if ext else stem


def safe_extension(filename: str) -> str:
    ext = Path(filename).suffix.lower()
    return ext if _ALLOWED_EXT_RE.match(ext) else ".bin"


def _make_readonly(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IREAD)
    except OSError:
        pass


class EvidenceManager:
    def __init__(self, settings: Settings, db: Database):
        self.settings = settings
        self.db = db
        self.settings.ensure_dirs()
        self.custody_path = self.settings.evidence_dir / "custody.jsonl"
        self._custody_lock = threading.Lock()

    # ------------------------------------------------------------------ #
    # chain of custody
    # ------------------------------------------------------------------ #
    def log_custody(self, action: str, investigation_id: Optional[str], evidence_id: Optional[str],
                    detail: str = "") -> None:
        entry = {
            "timestamp": utc_now(),
            "action": action,
            "investigation_id": investigation_id,
            "evidence_id": evidence_id,
            "detail": detail[:500],
        }
        line = json.dumps(entry, ensure_ascii=True) + "\n"
        with self._custody_lock:
            with open(self.custody_path, "a", encoding="utf-8") as fh:
                fh.write(line)

    def custody_log(self, investigation_id: Optional[str] = None, limit: int = 300) -> List[Dict[str, Any]]:
        if not self.custody_path.exists():
            return []
        try:
            lines = self.custody_path.read_text(encoding="utf-8").splitlines()
        except OSError:
            return []
        out: List[Dict[str, Any]] = []
        for line in reversed(lines):
            try:
                entry = json.loads(line)
            except ValueError:
                continue
            if investigation_id and entry.get("investigation_id") != investigation_id:
                continue
            out.append(entry)
            if len(out) >= limit:
                break
        return out

    # ------------------------------------------------------------------ #
    # kind detection
    # ------------------------------------------------------------------ #
    @staticmethod
    def detect_kind(filename: str, head: bytes = b"", explicit: Optional[str] = None) -> str:
        if explicit:
            value = explicit.strip().lower()
            if value in {k.value for k in EvidenceKind} or value == "extracted_artifact":
                return value
        low = (filename or "").lower()
        ext = Path(low).suffix
        if ext in PCAP_EXTENSIONS or head[:4] in {
            b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d",
        } or head[:4] == b"\x0a\x0d\x0d\x0a":
            return "network"
        if ext in DISK_EXTENSIONS or head[:3] == b"EVF":
            return "disk"
        if ext in MEMORY_EXTENSIONS or any(h in low for h in ("memory", "ramdump", "memdump")):
            return "memory"
        if ext == ".raw":
            if any(h in low for h in MEMORY_NAME_HINTS):
                return "memory"
            return "disk"
        if any(hint in low for hint in NETWORK_LOG_HINTS) or ext in {".pcap", ".pcapng", ".eve"}:
            return "network"
        if any(h in low for h in ("disk", "image", "evidence.e01")):
            return "disk"
        return "unknown"

    # ------------------------------------------------------------------ #
    # store helpers
    # ------------------------------------------------------------------ #
    def _store_relpath(self, sha: str, filename: str) -> str:
        ext = safe_extension(filename)
        return f"evidence/store/{sha[:2]}/{sha}{ext}"

    def _abs_data_path(self, relpath: str) -> Path:
        base = self.settings.data_dir.resolve()
        candidate = (self.settings.data_dir / relpath).resolve()
        try:
            candidate.relative_to(base)
        except ValueError as exc:
            raise EvidenceError("Path escapes the SENTINEL data directory") from exc
        return candidate

    def _write_readonly_new(self, dest: Path, data: bytes) -> None:
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            return
        tmp = dest.with_suffix(dest.suffix + f".{uuid.uuid4().hex[:8]}.tmp")
        last_exc: Optional[BaseException] = None
        try:
            for attempt in range(4):
                try:
                    with open(tmp, "wb") as fh:
                        fh.write(data)
                        fh.flush()
                        os.fsync(fh.fileno())
                    _make_readonly(tmp)
                    os.replace(tmp, dest)
                    return
                except OSError as exc:
                    last_exc = exc
                    # Windows: replacing a read-only destination (concurrent
                    # writer) or a transient AV filter lock on the new file.
                    if dest.exists():
                        return
                    time.sleep(0.05 * (attempt + 1))
            if dest.exists():
                return
            if last_exc is not None:
                raise last_exc
        finally:
            if tmp.exists():
                try:
                    os.chmod(tmp, stat.S_IWRITE | stat.S_IREAD)
                    tmp.unlink()
                except OSError:
                    pass

    # ------------------------------------------------------------------ #
    # ingest
    # ------------------------------------------------------------------ #
    def _register_new(self, investigation_id: str, filename: str, stored_relpath: str,
                      sha: str, size: int, kind: str, source: str,
                      parent_evidence_id: Optional[str], metadata: Dict[str, Any],
                      original_path: Optional[str] = None) -> Tuple[Dict[str, Any], bool]:
        evidence_id = "EV-" + uuid.uuid4().hex[:12].upper()
        meta = dict(metadata or {})
        if original_path:
            meta.setdefault("original_path", original_path)
        record = {
            "evidence_id": evidence_id,
            "investigation_id": investigation_id,
            "original_filename": filename,
            "stored_relpath": stored_relpath,
            "sha256": sha,
            "size_bytes": int(size),
            "kind": kind,
            "source": source,
            "parent_evidence_id": parent_evidence_id,
            "ingested_at": utc_now(),
            "metadata": meta,
            "integrity_status": "verified",
        }
        saved, created = self.db.add_evidence(record)
        if created:
            self.log_custody("INGEST", investigation_id, evidence_id,
                             f"{filename} sha256={sha} size={size} source={source}")
        else:
            self.log_custody("DEDUP", investigation_id, saved["evidence_id"],
                             f"identical content already registered: {filename} sha256={sha}")
        return saved, created

    def ingest_stream(self, investigation_id: str, filename: str, fileobj: BinaryIO,
                      kind: Optional[str] = None, source: str = "upload",
                      parent_evidence_id: Optional[str] = None,
                      metadata: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], bool]:
        """Stream a file-like object into immutable storage with hashing.

        Returns (evidence_record, created). Identical bytes within the same
        investigation are deduplicated and return the existing record.
        """
        inv = self.db.get_investigation(investigation_id)
        if not inv:
            raise EvidenceError(f"Unknown investigation: {investigation_id}")
        safe_name = safe_filename(filename)
        max_bytes = int(self.settings.max_upload_mb) * 1024 * 1024
        work_dir = self.settings.investigations_dir / investigation_id / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix="upload_", suffix=".part", dir=str(work_dir))
        tmp_path = Path(tmp_name)
        h = hashlib.sha256()
        size = 0
        head = b""
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
                    chunk = fileobj.read(CHUNK)
                    if not chunk:
                        break
                    if isinstance(chunk, str):
                        chunk = chunk.encode("utf-8")
                    size += len(chunk)
                    if size > max_bytes:
                        raise EvidenceLimitError(
                            f"Upload exceeds configured limit of {self.settings.max_upload_mb} MB")
                    if len(head) < 16:
                        head += chunk[:16 - len(head)]
                    h.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            sha = h.hexdigest()
            # If duplicate within investigation, do not create a second copy.
            existing = next((e for e in self.db.list_evidence(investigation_id)
                             if e["sha256"] == sha), None)
            if existing:
                return existing, False
            rel = self._store_relpath(sha, safe_name)
            dest = self._abs_data_path(rel)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.exists():
                _make_readonly(tmp_path)
                try:
                    os.replace(tmp_path, dest)
                except OSError:
                    # cross-device / read-only target fallback
                    shutil.copyfile(tmp_path, dest)
                    self._verify_written(dest, sha)
                    _make_readonly(dest)
                    try:
                        os.chmod(tmp_path, stat.S_IWRITE | stat.S_IREAD)
                        tmp_path.unlink()
                    except OSError:
                        pass
            detected_kind = self.detect_kind(safe_name, head, kind)
            meta = dict(metadata or {})
            meta.setdefault("original_filename", safe_name)
            return self._register_new(investigation_id, safe_name, rel, sha, size,
                                      detected_kind, source, parent_evidence_id, meta)
        finally:
            if tmp_path.exists():
                try:
                    os.chmod(tmp_path, stat.S_IWRITE | stat.S_IREAD)
                    tmp_path.unlink()
                except OSError:
                    pass

    def ingest_bytes(self, investigation_id: str, filename: str, data: bytes,
                     kind: Optional[str] = None, source: str = "upload",
                     parent_evidence_id: Optional[str] = None,
                     metadata: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], bool]:
        with io.BytesIO(data) as bio:
            return self.ingest_stream(investigation_id, filename, bio, kind=kind, source=source,
                                      parent_evidence_id=parent_evidence_id, metadata=metadata)

    def ingest_path(self, investigation_id: str, path: str | Path, kind: Optional[str] = None,
                    source: str = "local_path", metadata: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], bool]:
        src = Path(path)
        if not src.is_file():
            raise EvidenceError(f"File not found: {path}")
        with open(src, "rb") as fh:
            rec, created = self.ingest_stream(investigation_id, src.name, fh, kind=kind,
                                              source=source, metadata=metadata)
        # record the original source path (informational only; never used for analysis)
        try:
            ev = self.db.get_evidence(rec["evidence_id"])
            if ev is not None and "original_path" not in ev["metadata"]:
                ev["metadata"]["original_path"] = str(src.resolve())
                self.db.update_evidence(rec["evidence_id"], metadata_json=ev["metadata"])
                rec = self.db.get_evidence(rec["evidence_id"]) or rec
        except Exception:
            pass
        return rec, created

    def ingest_directory(self, investigation_id: str, directory: str | Path,
                         metadata: Optional[Dict[str, Any]] = None) -> Tuple[Dict[str, Any], bool]:
        """Snapshot a mounted evidence directory into a deterministic ZIP artifact.

        Originals are only read. Symlinks and archive-bomb-sized directories are
        rejected. The resulting ZIP is preserved as disk evidence and can be
        scanned by the Disk Agent without special-casing host paths.
        """
        root = Path(directory)
        if not root.is_dir():
            raise EvidenceError(f"Directory not found: {directory}")
        base_mb = int(self.settings.max_zip_total_mb)
        max_total = base_mb * 1024 * 1024
        max_members = int(self.settings.max_zip_members)
        work_dir = self.settings.investigations_dir / investigation_id / "work"
        work_dir.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix="directory_", suffix=".zip.part", dir=str(work_dir))
        os.close(fd)
        tmp_zip = Path(tmp_name)
        count = 0
        total = 0
        try:
            with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for path in sorted(root.rglob("*")):
                    if path.is_symlink() or not path.is_file():
                        continue
                    rel = path.relative_to(root).as_posix()
                    if not is_safe_zip_member_name(rel):
                        raise EvidenceError(f"Unsafe relative path in directory snapshot: {rel}")
                    size = path.stat().st_size
                    count += 1
                    total += size
                    if count > max_members:
                        raise EvidenceLimitError(f"Directory has more than {max_members} files")
                    if total > max_total:
                        raise EvidenceLimitError(f"Directory exceeds {base_mb} MB snapshot limit")
                    zf.write(path, arcname=rel)
            with open(tmp_zip, "rb") as fh:
                rec, created = self.ingest_stream(
                    investigation_id, f"{safe_filename(root.name)}.zip", fh, kind="disk",
                    source="mounted_directory",
                    metadata={**(metadata or {}), "directory_snapshot": True,
                              "member_count": count},
                )
            return rec, created
        finally:
            if tmp_zip.exists():
                tmp_zip.unlink(missing_ok=True)

    @staticmethod
    def _verify_written(path: Path, expected_sha: str) -> None:
        actual = sha256_file(path)
        if actual != expected_sha:
            try:
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
                path.unlink()
            except OSError:
                pass
            raise EvidenceIntegrityError("Hash mismatch between uploaded stream and stored copy")

    # ------------------------------------------------------------------ #
    # access / verification
    # ------------------------------------------------------------------ #
    def get_evidence(self, evidence_id: str) -> Dict[str, Any]:
        rec = self.db.get_evidence(evidence_id)
        if not rec:
            raise EvidenceError(f"Unknown evidence id: {evidence_id}")
        return rec

    def resolve_copy(self, evidence_id: str) -> Path:
        """Return the verified stored path; raises on integrity failure."""
        rec = self.get_evidence(evidence_id)
        if not rec.get("stored_relpath"):
            raise EvidenceError(f"Evidence {evidence_id} has no stored copy")
        path = self._abs_data_path(rec["stored_relpath"])
        if not path.is_file():
            self.db.update_evidence(evidence_id, integrity_status="missing")
            self.log_custody("VERIFY-FAIL", rec["investigation_id"], evidence_id, "stored copy missing")
            raise EvidenceIntegrityError(f"Stored copy missing for {evidence_id}: {rec['original_filename']}")
        actual = sha256_file(path)
        if actual != rec["sha256"]:
            self.db.update_evidence(evidence_id, integrity_status="tampered")
            self.log_custody("VERIFY-FAIL", rec["investigation_id"], evidence_id,
                             f"expected {rec['sha256']} got {actual}")
            raise EvidenceIntegrityError(
                f"SHA-256 integrity check FAILED for {rec['original_filename']}: "
                f"stored {actual} != recorded {rec['sha256']}")
        self.db.update_evidence(evidence_id, integrity_status="verified")
        self.log_custody("ACCESS", rec["investigation_id"], evidence_id,
                         f"integrity verified, copy opened read-only ({actual[:16]}...)")
        return path

    def resolve_analysis_copy(self, relpath: str) -> Path:
        """Resolve an extracted analysis copy and verify it against its filename hash.

        Analysis copies are named ``<sha256><ext>`` under data/extracted; consumers
        must hash-verify before reading.
        """
        path = self._abs_data_path(relpath)
        if not path.is_file():
            raise EvidenceIntegrityError(f"Analysis copy missing: {relpath}")
        expected = path.stem.split(".")[0]
        actual = sha256_file(path)
        if expected and len(expected) == 64 and actual != expected:
            raise EvidenceIntegrityError(f"Analysis copy hash mismatch: {relpath}")
        return path

    def verify(self, evidence_id: str) -> Tuple[bool, str]:
        rec = self.get_evidence(evidence_id)
        path = self._abs_data_path(rec["stored_relpath"])
        if not path.is_file():
            self.db.update_evidence(evidence_id, integrity_status="missing")
            self.log_custody("VERIFY-FAIL", rec["investigation_id"], evidence_id, "stored copy missing")
            return False, "stored copy missing"
        actual = sha256_file(path)
        ok = actual == rec["sha256"]
        if ok:
            self.db.update_evidence(evidence_id, integrity_status="verified")
            self.log_custody("VERIFY-OK", rec["investigation_id"], evidence_id, f"recomputed {actual}")
            return True, "SHA-256 matches recorded hash"
        self.db.update_evidence(evidence_id, integrity_status="tampered")
        self.log_custody("VERIFY-FAIL", rec["investigation_id"], evidence_id,
                         f"expected {rec['sha256']} got {actual}")
        return False, f"SHA-256 mismatch: stored {actual} != recorded {rec['sha256']}"

    def verify_all(self, investigation_id: str) -> List[Dict[str, Any]]:
        out = []
        for rec in self.db.list_evidence(investigation_id):
            ok, msg = self.verify(rec["evidence_id"])
            out.append({"evidence_id": rec["evidence_id"], "ok": ok, "message": msg})
        return out

    # ------------------------------------------------------------------ #
    # extracted artifacts / candidates
    # ------------------------------------------------------------------ #
    def save_analysis_copy(self, investigation_id: str, data: bytes, filename: str,
                           artifact_type: str = "file", source: str = "extracted",
                           parent_evidence_id: Optional[str] = None,
                           metadata: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Store a read-only analysis copy and register the extracted artifact.

        The analysis copy lives in the dedicated ``data/extracted/<inv>``
        directory; its bytes are hash-verified on load. The extracted artifact
        also gets its own evidence record (parent_evidence_id links to the
        original evidence), and original evidence bytes are never modified.
        """
        safe_name = safe_filename(filename)
        sha = sha256_bytes(data)
        ext = safe_extension(safe_name)
        ev_rec, _created = self.ingest_bytes(
            investigation_id, safe_name, data, kind="extracted_artifact", source=source,
            parent_evidence_id=parent_evidence_id,
            metadata={**(metadata or {}), "artifact_type": artifact_type,
                      "original_extracted_filename": safe_name},
        )
        rel = f"extracted/{investigation_id}/{sha[:2]}/{sha}{ext}"
        dest = self._abs_data_path(rel)
        if not dest.exists():
            self._write_readonly_new(dest, data)
        actual = sha256_file(dest)
        if actual != sha:
            raise EvidenceIntegrityError("Analysis copy failed SHA-256 verification after write")
        self.log_custody("EXTRACT", investigation_id, ev_rec["evidence_id"],
                         f"analysis copy {rel} from {source} (parent={parent_evidence_id or '-'})")
        return {
            "analysis_copy_relpath": rel,
            "sha256": sha,
            "size_bytes": len(data),
            "evidence_id": ev_rec["evidence_id"],
            "parent_evidence_id": parent_evidence_id or ev_rec.get("parent_evidence_id"),
            "filename": safe_name,
            "artifact_type": artifact_type,
        }


# ---------------------------------------------------------------------- #
# ZIP safety helpers (used by EvidenceManager and the Disk Agent)
# ---------------------------------------------------------------------- #
def is_safe_zip_member_name(name: str) -> bool:
    """Reject absolute paths, traversal, drive letters, control chars, links."""
    if not name or "\x00" in name or any(ord(c) < 32 for c in name):
        return False
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        return False
    if re.match(r"^[A-Za-z]:", normalized):
        return False
    parts = PurePosixPath(normalized).parts
    if not parts:
        return False
    for part in parts:
        if part in ("..", ".") or part == "":
            return False
        if part.endswith(" ") or part.endswith("."):
            # Windows strips these, which can bypass checks after extraction
            return False
    return True


def zip_member_is_symlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    return stat.S_ISLNK(mode)


def inspect_zip_safety(zf: zipfile.ZipFile, max_members: int, max_total_bytes: int) -> Tuple[List[zipfile.ZipInfo], List[str]]:
    """Validate archive limits and names without extracting anything.

    Returns (safe_file_infos, rejected_notes). Raises EvidenceLimitError if the
    archive exceeds member/total limits. Uncompressed sizes are trusted only as
    an early check; readers still enforce per-file byte caps while streaming.
    """
    infos: List[zipfile.ZipInfo] = []
    rejected: List[str] = []
    total = 0
    members = zf.infolist()
    if len(members) > max_members:
        raise EvidenceLimitError(f"ZIP has {len(members)} members (limit {max_members})")
    for info in members:
        if info.is_dir():
            continue
        if not is_safe_zip_member_name(info.filename):
            rejected.append(f"unsafe member path rejected: {info.filename[:160]}")
            continue
        if zip_member_is_symlink(info):
            rejected.append(f"symlink member rejected: {info.filename[:160]}")
            continue
        total += int(info.file_size or 0)
        if total > max_total_bytes:
            raise EvidenceLimitError(
                f"ZIP uncompressed contents exceed {max_total_bytes // (1024 * 1024)} MB limit")
        infos.append(info)
    return infos, rejected


def read_zip_member_limited(zf: zipfile.ZipFile, info: zipfile.ZipInfo, max_bytes: int) -> bytes:
    """Read at most max_bytes from a member, enforcing the cap while streaming."""
    with zf.open(info, "r") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise EvidenceLimitError(f"ZIP member exceeds per-file limit: {info.filename[:160]}")
    return data
