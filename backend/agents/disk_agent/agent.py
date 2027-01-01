"""Disk forensics agent (Agent 1).

Real engines:
- pytsk3 (The Sleuth Kit) for raw/DD/IMG, E01 via libewf or dissect.evidence
  conversion, fixed VHD conversion;
- ZIP archive inspection with path-traversal and size-limit protection
  (archive members are scanned as a virtual directory; originals preserved);
- regipy for offline registry hive analysis;
- YARA binary for pre-screening suspicious files;
- deterministic Python heuristics and content pattern analysis;
- browser history parsed from read-only SQLite copies (never credential values).

Suspicious executables/scripts are copied into read-only analysis copies and
published as MALWARE_CANDIDATE events for the Malware Agent. Originals are
never modified and are always read from the hash-verified read-only store.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import json
import logging
import re
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from backend.agents.base import AgentCancelled, AgentContext, BaseAgent, stable_hash
from backend.agents.disk_agent import heuristics as H
from backend.config import Settings
from backend.evidence.manager import (
    EvidenceLimitError, inspect_zip_safety, read_zip_member_limited, safe_filename,
)
from backend.forensic_tools import tsk_adapter, yara_adapter
from backend.forensic_tools.browser_adapter import parse_chrome_history, parse_firefox_places
from backend.forensic_tools.registry_adapter import RegistryParseError, parse_hive_bytes
from backend.forensic_tools.runner import ToolError
from backend.forensic_tools.strings import extract_iocs, extract_strings, is_public_ip
from backend.forensic_tools.tsk_adapter import DiskImage, DiskImageError, FileRecord, UnsupportedImageError, epoch_to_iso
from backend.schemas.models import Classification, max_severity

logger = logging.getLogger(__name__)

MAX_SUSPICIOUS_FILES = 250
MAX_DELETED_FINDINGS = 30
MAX_REGISTRY_FINDINGS = 60
MAX_BROWSER_DOWNLOAD_FINDINGS = 20
MAX_IOC_PER_KIND = 20
MAX_YARA_FILES = 120
REGISTRY_HIVES = {"system", "software", "ntuser.dat", "usrclass.dat"}
SKIP_HIVES = {"sam", "security"}

BENIGN_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "msftconnecttest.com",
    "w3.org", "verisign.com", "digicert.com", "globalsign.com", "sectigo.com", "schemas.microsoft.com",
    "mozilla.org", "mozilla.net", "google.com", "gstatic.com", "googleapis.com", "adobe.com",
    "apple.com", "example.com",
}


def _benign_domain(domain: str) -> bool:
    d = domain.lower().strip(".")
    return any(d == b or d.endswith("." + b) for b in BENIGN_DOMAINS)


@dataclass
class _Member:
    path: str
    name: str
    size: int
    deleted: bool = False
    timestamps: Dict[str, Optional[str]] = field(default_factory=dict)
    read: Optional[Callable[[int], bytes]] = None
    source: str = "image"
    meta_addr: Optional[int] = None
    mode: Optional[int] = None
    note: Optional[str] = None

    def best_timestamp(self) -> Optional[str]:
        for key in ("mtime", "crtime", "ctime", "atime"):
            if self.timestamps.get(key):
                return self.timestamps[key]
        return None


@dataclass
class _ScanState:
    ctx: AgentContext
    evidence_id: str
    original_relpath: str
    started: float = field(default_factory=time.monotonic)
    processed_paths: Set[str] = field(default_factory=set)
    counters: Dict[str, int] = field(default_factory=lambda: {
        "files_seen": 0, "dirs_seen": 0, "deleted_files": 0, "suspicious_files": 0,
        "candidates": 0, "findings": 0, "registry_entries": 0, "registry_suspicious": 0,
        "tasks_seen": 0, "tasks_suspicious": 0, "yara_scanned": 0, "recovered_deleted": 0,
        "oversized": 0, "unreadable": 0,
    })
    tools_used: Set[str] = field(default_factory=set)
    limitations: List[str] = field(default_factory=list)
    yara_available: Optional[bool] = None
    yara_cache: Dict[str, List[Dict[str, Any]]] = field(default_factory=dict)
    extra_paths: List[Tuple[str, str]] = field(default_factory=list)  # (path, source description)
    member_index: Dict[str, _Member] = field(default_factory=dict)
    extra_processed: bool = False
    max_read: int = 0

    def limit(self, message: str) -> None:
        if message not in self.limitations:
            self.limitations.append(message)


class DiskAgent(BaseAgent):
    agent_id = "disk_agent"
    display_name = "Disk Forensics Agent"

    async def run(self, ctx: AgentContext) -> Dict[str, Any]:
        payload = (ctx.db.get_task(ctx.task_id) or {}).get("payload", {})
        evidence_ids: List[str] = []
        if payload.get("evidence_id"):
            evidence_ids = [payload["evidence_id"]]
        else:
            evidence_ids = [e["evidence_id"] for e in ctx.db.list_evidence(ctx.investigation_id)
                            if e["kind"] == "disk" and not e.get("parent_evidence_id")]
        if not evidence_ids:
            await self.progress(ctx, "init", "No disk evidence assigned", 100)
            return {"processed_evidence": 0, "note": "no disk evidence"}
        for idx, ev_id in enumerate(evidence_ids):
            ctx.raise_if_cancelled()
            await self.progress(ctx, "evidence_start", f"Opening disk evidence {ev_id}",
                                5 + 90 * idx / len(evidence_ids), evidence_id=ev_id)
            await self._scan_evidence(ctx, ev_id)
        await self.progress(ctx, "done", "Disk analysis complete", 100)
        return {"processed_evidence": len(evidence_ids)}

    # ------------------------------------------------------------------ #
    # evidence dispatch
    # ------------------------------------------------------------------ #
    async def _scan_evidence(self, ctx: AgentContext, evidence_id: str) -> None:
        ev = ctx.evidence.get_evidence(evidence_id)
        original_path = await asyncio.to_thread(ctx.evidence.resolve_copy, evidence_id)
        state = _ScanState(ctx=ctx, evidence_id=evidence_id, original_relpath=ev["original_filename"])
        state.max_read = int(ctx.settings.max_extract_mb) * 1024 * 1024
        with open(original_path, "rb") as fh:
            head = fh.read(8)
        is_zip = original_path.suffix.lower() == ".zip" or head[:4] == b"PK\x03\x04"
        try:
            if is_zip:
                await self._scan_zip(ctx, state, original_path, ev)
            else:
                await self._scan_image(ctx, state, original_path, ev)
        except (UnsupportedImageError, DiskImageError, EvidenceLimitError) as exc:
            state.limit(f"Disk evidence could not be fully processed: {exc}")
            await self.emit_finding(
                ctx, title=f"Disk evidence limitation: {ev['original_filename']}",
                description=f"Disk evidence {evidence_id} ({ev['original_filename']}) could not be processed: {exc}",
                artifact_type="tool_limitation", severity="medium", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value,
                tool="pytsk3", evidence_id=evidence_id, dedupe_key=f"disk-limitation:{evidence_id}:{str(exc)[:60]}",
            )
            state.counters["findings"] += 1

        # Emit post-processing summary (always, even after a limitation finding).
        tools = ", ".join(sorted(state.tools_used)) or "builtin"
        duration = round(time.monotonic() - state.started, 2)
        desc = (
            f"Evidence {evidence_id} ({ev['original_filename']}): scanned "
            f"{state.counters['files_seen']} filesystem entries ({state.counters['dirs_seen']} directories), "
            f"{state.counters['deleted_files']} deleted entries. Suspicious files examined: {state.counters['suspicious_files']}; "
            f"malware candidates published: {state.counters['candidates']}; findings emitted: {state.counters['findings']}; "
            f"registry entries inspected: {state.counters['registry_entries']} "
            f"(suspicious autoruns: {state.counters['registry_suspicious']}); scheduled tasks inspected: {state.counters['tasks_seen']} "
            f"(suspicious: {state.counters['tasks_suspicious']}); YARA-scanned files: {state.counters['yara_scanned']}. "
            f"Duration: {duration}s. Tools: {tools}. Limitations: "
            + ("; ".join(state.limitations) if state.limitations else "none recorded") + "."
        )
        await self.emit_finding(
            ctx, title=f"Disk scan summary: {ev['original_filename']}",
            description=desc, artifact_type="scan_summary", severity="info", confidence="high",
            classification=Classification.CONFIRMED_OBSERVATION.value, tool=tools,
            evidence_id=evidence_id, dedupe_key=f"disk-summary:{evidence_id}",
            supporting_evidence=[{"type": "scan_counters", "counters": dict(state.counters),
                                  "limitations": list(state.limitations), "duration_seconds": duration}],
        )
        state.counters["findings"] += 1
        # Persist counters for orchestrator/task result
        ctx.db.update_task(ctx.task_id, result_json={"counters": state.counters, "limitations": state.limitations})

    # ------------------------------------------------------------------ #
    # image scanning (raw / E01 / VHD)
    # ------------------------------------------------------------------ #
    async def _scan_image(self, ctx: AgentContext, state: _ScanState, path: Path, ev: Dict[str, Any]) -> None:
        evidence_id = state.evidence_id
        work_dir = ctx.work_dir / evidence_id
        work_dir.mkdir(parents=True, exist_ok=True)
        await self.progress(ctx, "image_open", "Opening disk image with The Sleuth Kit", 10, evidence_id=evidence_id)

        # Open the image and keep it open for the whole evidence scan: content
        # read callbacks below read lazily from this same verified copy.
        image = await asyncio.to_thread(DiskImage, path, work_dir)
        try:
            parts = await asyncio.to_thread(image.partitions)
            part_summary: List[Dict[str, Any]] = []
            members: List[_Member] = []
            await self.progress(ctx, "walk", "Enumerating filesystem metadata", 25, evidence_id=evidence_id)
            for pinfo in parts:
                ctx.raise_if_cancelled()
                part_summary.append({k: v for k, v in pinfo.items() if k != "filesystem"} | {"filesystem": pinfo.get("filesystem")})
                if not pinfo.get("filesystem"):
                    continue
                fs = await asyncio.to_thread(image.open_fs, pinfo["offset_bytes"])
                recs: List[FileRecord] = await asyncio.to_thread(
                    lambda _fs=fs: list(image.walk(_fs, max_files=ctx.settings.max_scan_files, max_depth=24)))
                for rec in recs:
                    if rec.is_dir:
                        members.append(_Member(path=rec.path, name=rec.name, size=0, deleted=rec.deleted,
                                               timestamps=rec.timestamps(), source="image", meta_addr=rec.meta_addr,
                                               mode=rec.mode, read=None))
                        continue
                    members.append(_Member(
                        path=rec.path, name=rec.name, size=rec.size, deleted=rec.deleted,
                        timestamps=rec.timestamps(),
                        read=(lambda n, _fs=fs, _rec=rec, _img=image: _img.read_file(_fs, _rec, n)),
                        source="image", meta_addr=rec.meta_addr, mode=rec.mode,
                    ))
            engine, format_note, size_bytes = image.engine, image.format_note, image.size_bytes
            state.tools_used.add(engine)
            if not any(p.get("filesystem") for p in part_summary):
                state.limit("No supported filesystem was recognized in the disk image")

            fs_lines = []
            for p in part_summary:
                fs_desc = p.get("filesystem")
                fs_txt = f"{fs_desc.get('type')} (block {fs_desc.get('block_size')}B)" if fs_desc else "no recognized filesystem"
                fs_lines.append(f"[{p.get('index')}] offset {p.get('offset_bytes')} size {p.get('size_bytes')} bytes: "
                                f"{p.get('description')} -> {fs_txt}")
            await self.emit_finding(
                ctx, title=f"Disk image structure: {ev['original_filename']}",
                description=f"Image format: {format_note}. Size: {size_bytes} bytes. Engine: {engine}. Partitions/volumes:\n"
                            + "\n".join(fs_lines[:40]),
                artifact_type="disk_structure", severity="info", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value, tool=engine,
                evidence_id=evidence_id, dedupe_key=f"disk-structure:{evidence_id}",
                supporting_evidence=[{"type": "partitions", "items": part_summary, "engine": engine,
                                      "format_note": format_note, "size_bytes": size_bytes}],
            )
            state.counters["findings"] += 1
            if len(members) >= ctx.settings.max_scan_files:
                state.limit(f"File enumeration stopped at max_scan_files={ctx.settings.max_scan_files}")

            await self._process_members(ctx, state, members, origin="disk image")
        finally:
            await asyncio.to_thread(image.close)

    # ------------------------------------------------------------------ #
    # zip scanning
    # ------------------------------------------------------------------ #
    async def _scan_zip(self, ctx: AgentContext, state: _ScanState, path: Path, ev: Dict[str, Any]) -> None:
        evidence_id = state.evidence_id
        state.tools_used.add("python zipfile")
        await self.progress(ctx, "zip_open", "Inspecting ZIP archive safety", 15, evidence_id=evidence_id)
        try:
            zf = zipfile.ZipFile(path, "r")
        except zipfile.BadZipFile as exc:
            raise DiskImageError(f"ZIP archive is corrupt: {exc}") from exc
        with zf:
            infos, rejected = inspect_zip_safety(
                zf, max_members=ctx.settings.max_zip_members,
                max_total_bytes=int(ctx.settings.max_zip_total_mb) * 1024 * 1024,
            )
            for note in rejected:
                state.limit(note)
            # Detect a disk image stored inside the ZIP (e.g. zipped forensic image).
            disk_member = None
            if len(infos) <= 3:
                for info in infos:
                    low = info.filename.lower()
                    if low.endswith((".dd", ".raw", ".img", ".e01", ".vhd")) and not low.endswith(".vhd"):
                        disk_member = info
                        break
            if disk_member is not None and disk_member.file_size <= state.max_read * 4:
                # extract to private working copy, then scan as image
                work = ctx.work_dir / evidence_id
                work.mkdir(parents=True, exist_ok=True)
                tmp_img = work / f"embedded_{safe_filename(Path(disk_member.filename).name)}"
                limit = max(state.max_read * 4, 64 * 1024 * 1024)
                with zf.open(disk_member, "r") as src, open(tmp_img, "wb") as dst:
                    copied = 0
                    while True:
                        chunk = src.read(4 * 1024 * 1024)
                        if not chunk:
                            break
                        copied += len(chunk)
                        if copied > limit:
                            raise EvidenceLimitError("embedded disk image exceeds extraction limit")
                        dst.write(chunk)
                try:
                    await self._scan_image(ctx, state, tmp_img, ev)
                finally:
                    try:
                        tmp_img.unlink(missing_ok=True)
                    except OSError:
                        pass
                return

            members: List[_Member] = []
            zip_note = "ZIP header timestamps carry no timezone; interpreted as UTC"
            for info in infos:
                ts_raw = None
                try:
                    dt = datetime(*info.date_time, tzinfo=timezone.utc)
                    ts_raw = dt.isoformat(timespec="seconds")
                except (ValueError, TypeError):
                    ts_raw = None
                arcname = info.filename.replace("\\", "/")
                path_norm = "/" + arcname.lstrip("/")
                name = path_norm.rsplit("/", 1)[-1]
                members.append(_Member(
                    path=path_norm, name=name, size=int(info.file_size or 0), deleted=False,
                    timestamps={"mtime": ts_raw}, source="zip",
                    read=(lambda n, _info=info, _zf=zf, _cap=state.max_read: read_zip_member_limited(_zf, _info, min(n, _cap))),
                    note=zip_note,
                ))
            await self.emit_finding(
                ctx, title=f"Archive evidence overview: {ev['original_filename']}",
                description=f"ZIP archive with {len(infos)} regular members after safety validation "
                            f"(rejected members: {len(rejected)}). Originals are hashed and never modified; "
                            "members are read in place with per-file size limits.",
                artifact_type="archive_structure", severity="info", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value, tool="python zipfile",
                evidence_id=evidence_id, dedupe_key=f"zip-structure:{evidence_id}",
                supporting_evidence=[{"type": "zip_members", "count": len(infos), "rejected": rejected[:20]}],
            )
            state.counters["findings"] += 1
            await self._process_members(ctx, state, members, origin="zip archive")

    # ------------------------------------------------------------------ #
    # shared member processing
    # ------------------------------------------------------------------ #
    def _read_member(self, state: _ScanState, member: _Member, max_bytes: int) -> bytes:
        if member.read is None:
            return b""
        try:
            return member.read(max_bytes)
        except EvidenceLimitError:
            state.counters["oversized"] += 1
            state.limit(f"Member exceeds per-file extraction limit: {member.path[:160]}")
            return b""
        except Exception as exc:  # corrupt/truncated ZIP member or unreadable blocks
            state.counters["unreadable"] += 1
            logger.debug("read failed for %s: %s", member.path, exc)
            return b""

    async def _process_members(self, ctx: AgentContext, state: _ScanState, members: List[_Member], origin: str) -> None:
        state.counters["files_seen"] = 0
        state.counters["dirs_seen"] = 0
        state.counters["deleted_files"] = 0
        files: List[_Member] = []
        for m in members:
            if m.name in ("", ".", ".."):
                continue
            if m.size == 0 and not m.read and not (m.mode and (m.mode & 0o170000) == 0o040000) and m.name == "":
                continue
            # Heuristic: directories from TSK come with read=None and mode directory bit or size 0.
            is_dir = False
            if m.read is None:
                if m.mode is not None:
                    is_dir = (m.mode & 0o170000) == 0o040000
                else:
                    is_dir = True  # walk() only leaves read=None for directories / unreadable types
            if is_dir:
                state.counters["dirs_seen"] += 1
                continue
            files.append(m)
            state.counters["files_seen"] += 1
            if m.deleted:
                state.counters["deleted_files"] += 1
            low = m.path.replace("\\", "/").lower()
            state.member_index.setdefault(low, m)

        # ---- phase 1: suspicious files ----
        suspicious: List[Tuple[_Member, List[str]]] = []
        specials: List[_Member] = []
        for m in files:
            ctx.raise_if_cancelled()
            path = "/" + m.path.lstrip("/")
            reasons = H.suspicious_path_reasons(path, m.name, deleted=m.deleted)
            if reasons:
                suspicious.append((m, reasons))
            low = path.lower()
            base = m.name.lower()
            if self._is_special(low, base):
                specials.append(m)
        # Cap: deleted entries after live suspicious files, deterministic order
        suspicious.sort(key=lambda item: (item[0].deleted, item[0].path))
        state.limit(f"Not all suspicious candidates were examined (limit {MAX_SUSPICIOUS_FILES})") if len(suspicious) > MAX_SUSPICIOUS_FILES else None
        await self.progress(ctx, "scan_files", f"Examining {min(len(suspicious), MAX_SUSPICIOUS_FILES)} suspicious files",
                            45, evidence_id=state.evidence_id, files_seen=state.counters["files_seen"])
        for m, reasons in suspicious[:MAX_SUSPICIOUS_FILES]:
            ctx.raise_if_cancelled()
            await self._examine_file(ctx, state, m, reasons, origin)

        # ---- phase 2: special artifact handlers (tasks, registry, browser, accounts) ----
        await self.progress(ctx, "artifacts", f"Analysing {len(specials)} structured artifacts",
                            70, evidence_id=state.evidence_id)
        for m in specials[:3000]:
            ctx.raise_if_cancelled()
            await self._handle_special(ctx, state, m, origin)

        # ---- phase 3: files referenced by suspicious autoruns/tasks ----
        if state.extra_paths and not state.extra_processed:
            state.extra_processed = True
            done_names: Set[str] = set()
            for m, _ in [(x[0], x[1]) for x in suspicious[:MAX_SUSPICIOUS_FILES]]:
                done_names.add(m.path.replace("\\", "/").lower())
            matched: List[Tuple[_Member, str]] = []
            for ref_path, ref_src in state.extra_paths:
                m = self._lookup_referenced_member(state, ref_path)
                if m is None:
                    continue
                key = m.path.replace("\\", "/").lower()
                if key in done_names or key in state.processed_paths:
                    continue
                state.processed_paths.add(key)
                matched.append((m, ref_src))
            for m, ref_src in matched[:40]:
                ctx.raise_if_cancelled()
                await self._examine_file(ctx, state, m,
                                         [f"referenced by suspicious {ref_src}"], origin,
                                         referenced=True)

    @staticmethod
    def _lookup_referenced_member(state: _ScanState, ref_path: str) -> Optional[_Member]:
        p = ref_path.replace("\\", "/").strip().strip('"')
        low = p.lower()
        if len(low) > 2 and low[1] == ":":
            low = low[2:]
        low = "/" + low.lstrip("/")
        if low in state.member_index:
            return state.member_index[low]
        base = low.rsplit("/", 1)[-1]
        candidates = [m for k, m in state.member_index.items() if k.endswith(low) or k.endswith("/" + base) and base]
        if candidates:
            # prefer the shortest path (most likely the canonical location)
            return min(candidates, key=lambda m: len(m.path))
        return None

    @staticmethod
    def _is_special(low_path: str, base: str) -> bool:
        if base in ("history", "places.sqlite") and ("/user data/" in low_path or "/.mozilla/firefox/" in low_path or "profiles/" in low_path or "/google/chrome/" in low_path or "/microsoft/edge/" in low_path):
            return True
        if base in ("login data", "logins.json", "key4.db", "cookies.sqlite", "network/cookies") or low_path.endswith("/network/cookies"):
            return True
        if base in REGISTRY_HIVES or base in SKIP_HIVES:
            if "/config/" in low_path or base in ("ntuser.dat", "usrclass.dat") or "/windows/system32/config/" in low_path:
                return True
        if "/windows/system32/tasks/" in low_path or "/windows/tasks/" in low_path:
            if base not in ("desktop.ini",):
                return True
        if low_path in ("/etc/passwd", "/etc/crontab", "/etc/rc.local", "/etc/shadow") or low_path.startswith(("/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/")):
            return True
        if base == "authorized_keys" or base == ".bash_history" or base == "bash_history":
            return True
        return False

    # ------------------------------------------------------------------ #
    # suspicious file examination
    # ------------------------------------------------------------------ #
    async def _examine_file(self, ctx: AgentContext, state: _ScanState, m: _Member,
                            reasons: List[str], origin: str, referenced: bool = False) -> None:
        path = "/" + m.path.lstrip("/")
        key = path.lower()
        if key in state.processed_paths:
            return
        state.processed_paths.add(key)
        state.counters["suspicious_files"] += 1
        ext = H.extension(m.name)
        category = H.category_for(m.name) or "file"
        max_read = state.max_read
        data = await asyncio.to_thread(self._read_member, state, m, max_read) if m.read is not None else b""
        truncated = m.size > max_read and len(data) >= max_read
        if truncated:
            state.counters["oversized"] += 1
            state.limit(f"File larger than max_extract_mb read partially: {path[:160]}")
        sha256 = hashlib.sha256(data).hexdigest() if data else None
        text = self._decode_text(data, ext) if category in ("script", "macro_document", "file") or ext in ("xml", "txt", "csv", "json") else ""
        if ext not in ("exe", "dll", "sys", "so", "elf", "bin", "jar", "class", "msi", "cab"):
            if not text:
                text = self._decode_text(data, "txt")
        hits = H.detect_text_patterns(text) if text else []
        # Also scan binary/script bytes for strong patterns (e.g. embedded commands)
        if not hits and data and category == "executable":
            decoded = "\n".join(extract_strings(data, min_len=6, max_strings=6000))
            hits = H.detect_text_patterns(decoded)
        iocs_raw = extract_iocs(text if text else data)
        iocs = self._filter_iocs(iocs_raw)

        # ---- severity / confidence / label ----
        severity = self._base_severity(reasons, category, ext)
        mitre: Set[str] = set()
        for h in hits:
            severity = max_severity(severity, str(h["severity"]))
            mitre.update(h.get("mitre", []))
        confidence = "medium" if hits else ("low" if reasons and all("warrants inspection" in r for r in reasons) else "medium")
        if any(str(h["severity"]) in ("high", "critical") for h in hits):
            confidence = "high"
        label = self._label_for(reasons, category, m.deleted)

        # ---- save analysis copy + candidate + YARA ----
        candidate = None
        yara_matches: List[Dict[str, Any]] = []
        analysis_copy_relpath = None
        copy_abs_path: Optional[Path] = None
        if data and not truncated and H.is_candidate_candidate(m.name, reasons):
            if candidates_cap_reached(state):
                state.limit(f"Candidate publication cap reached (120); file not extracted for malware analysis: {path[:120]}")
            else:
                try:
                    copy = await asyncio.to_thread(
                        ctx.evidence.save_analysis_copy, ctx.investigation_id, data, m.name,
                        category if category != "file" else "artifact",
                        f"disk_agent:{origin}", state.evidence_id,
                        {"disk_path": path, "source_filename": m.name, "parent_evidence_id": state.evidence_id},
                    )
                    analysis_copy_relpath = copy["analysis_copy_relpath"]
                    copy_abs_path = await asyncio.to_thread(ctx.evidence.resolve_analysis_copy, analysis_copy_relpath)
                    candidate = {
                        "filename": m.name, "sha256": copy["sha256"], "size_bytes": copy["size_bytes"],
                        "analysis_copy_relpath": analysis_copy_relpath, "artifact_type": category,
                        "description": f"{category} flagged by disk heuristics ({origin}): " + "; ".join(reasons[:3]),
                        "severity": severity, "confidence": confidence,
                        "source_refs": [{"disk_path": path, "deleted": m.deleted, "origin": origin,
                                         "reasons": reasons[:5]}],
                    }
                    state.counters["candidates"] += 1
                except Exception as exc:
                    state.limit(f"Could not create analysis copy for {m.name[:80]}: {type(exc).__name__}")
                    logger.warning("analysis copy failed for %s: %s", path, exc)

        # YARA pre-screen on the verified analysis copy
        if copy_abs_path is not None and state.counters["yara_scanned"] < MAX_YARA_FILES:
            yara_matches = await self._yara_scan(ctx, state, copy_abs_path, sha256 or "")
            for ym in yara_matches:
                severity = max_severity(severity, str(ym.get("severity") or "medium"))
                mitre.update(ym.get("mitre") or [])
            if yara_matches:
                confidence = "high"
        if candidate is not None:
            candidate["severity"] = severity
            candidate["confidence"] = confidence
            candidate["source_refs"][0]["yara_pre_matches"] = [y["rule"] for y in yara_matches]

        # ---- observables / iocs ----
        observables = [{"kind": "file_path", "value": path, "context": {"artifact_type": category, "origin": origin}}]
        if m.name:
            observables.append({"kind": "filename", "value": m.name})
        for d in iocs["domains"][:MAX_IOC_PER_KIND]:
            if not _benign_domain(d):
                observables.append({"kind": "domain", "value": d, "context": {"artifact_type": category, "file_path": path}})
        for ip in iocs["ips"][:MAX_IOC_PER_KIND]:
            if is_public_ip(ip):
                observables.append({"kind": "ip", "value": ip, "context": {"artifact_type": category, "file_path": path}})
        for u in iocs["urls"][:MAX_IOC_PER_KIND]:
            observables.append({"kind": "url", "value": u, "context": {"artifact_type": category, "file_path": path}})
        for rk in iocs["registry_keys"][:MAX_IOC_PER_KIND]:
            observables.append({"kind": "registry_key", "value": rk})

        ioc_list = []
        for u in iocs["urls"][:MAX_IOC_PER_KIND]:
            ioc_list.append({"type": "url", "value": u})
        for ip in iocs["ips"][:MAX_IOC_PER_KIND]:
            if is_public_ip(ip):
                ioc_list.append({"type": "ip", "value": ip})
        for d in iocs["domains"][:MAX_IOC_PER_KIND]:
            if not _benign_domain(d):
                ioc_list.append({"type": "domain", "value": d})
        for rk in iocs["registry_keys"][:10]:
            ioc_list.append({"type": "registry_key", "value": rk})
        for fp in iocs["file_paths"][:10]:
            ioc_list.append({"type": "file_path", "value": fp})
        if sha256:
            ioc_list.insert(0, {"type": "sha256", "value": sha256})

        ts = m.best_timestamp()
        description = self._describe_file(path, m, reasons, hits, yara_matches, iocs, origin, sha256, referenced)
        supporting: List[Any] = [
            {"type": "file_metadata", "path": path, "name": m.name, "size": m.size, "deleted": m.deleted,
             "meta_addr": m.meta_addr, "timestamps": m.timestamps, "origin": origin,
             "timestamp_note": m.note},
            {"type": "heuristic_reasons", "reasons": reasons},
        ]
        if hits:
            supporting.append({"type": "content_patterns", "matches": hits})
        if yara_matches:
            supporting.append({"type": "yara_matches", "engine": yara_matches[0].get("engine"),
                               "matches": [{k: y.get(k) for k in ("rule", "tags", "description", "severity", "mitre")} for y in yara_matches]})
        if analysis_copy_relpath:
            supporting.append({"type": "extraction", "analysis_copy": analysis_copy_relpath, "sha256": sha256,
                               "extracted": candidate is not None})
        if truncated:
            supporting.append({"type": "truncation", "bytes_read": len(data), "file_size": m.size})

        artifact_type = {
            "executable": "suspicious_executable", "script": "suspicious_script",
            "macro_document": "suspicious_document", "archive": "archive",
        }.get(category, "suspicious_file")
        if reasons and any("persistence" in r or "startup" in r.lower() for r in reasons):
            artifact_type = "persistence_file" if artifact_type == "suspicious_file" else artifact_type
        if m.deleted:
            artifact_type = "deleted_" + artifact_type

        await self.emit_finding(
            ctx, title=f"{label}: {m.name}"[:280], description=description,
            artifact_type=artifact_type, severity=severity, confidence=confidence,
            classification=Classification.SUSPICIOUS_INDICATOR.value,
            tool="yara64 + deterministic heuristics" if yara_matches else "deterministic heuristics",
            evidence_id=state.evidence_id, file_path=path, timestamp=ts, sha256=sha256,
            supporting_evidence=supporting, mitre=sorted(mitre), iocs=ioc_list,
            observables=observables, candidate=candidate,
            dedupe_key=f"disk-file:{state.evidence_id}:{path}:{sha256 or m.size}",
        )
        state.counters["findings"] += 1

    @staticmethod
    def _decode_text(data: bytes, ext: str) -> str:
        if not data:
            return ""
        sample = data[: 8 * 1024 * 1024]
        if sample[:2] in (b"\xff\xfe", b"\xfe\xff") or (ext in ("ps1", "vbs", "js", "hta", "xml", "wsf") and b"\x00" in sample[:200]):
            try:
                return sample.decode("utf-16", errors="ignore")
            except Exception:
                pass
        return sample.decode("utf-8", errors="replace")

    @staticmethod
    def _filter_iocs(raw: Dict[str, List[str]]) -> Dict[str, List[str]]:
        out: Dict[str, List[str]] = {}
        for k, values in raw.items():
            if k == "ips":
                out[k] = [v for v in values if is_public_ip(v)]
            elif k == "domains":
                out[k] = [v for v in values if not _benign_domain(v)]
            else:
                out[k] = values
        return out

    @staticmethod
    def _base_severity(reasons: List[str], category: str, ext: str) -> str:
        joined = " ".join(reasons)
        if category in ("executable", "script"):
            if "persistence" in joined or "masquerad" in joined or "system binary name" in joined:
                return "high"
            if "user-writable" in joined or "suspicious" in joined or "deleted" in joined or "double file extension" in joined:
                return "high" if category == "executable" or "double file extension" in joined else "medium"
            return "medium"
        if category == "macro_document":
            return "low"
        if ext == "lnk":
            return "medium"
        return "medium"

    @staticmethod
    def _label_for(reasons: List[str], category: str, deleted: bool) -> str:
        joined = " ".join(reasons).lower()
        if "persistence" in joined or "autorun" in joined or "startup" in joined:
            return f"Persistence-location {category}"
        if "masquerad" in joined or "system binary name" in joined:
            return "Possible system binary masquerade"
        if "double file extension" in joined:
            return "Double-extension file"
        if deleted:
            return f"Deleted {category} recovered"
        if any("referenced by suspicious" in r.lower() for r in reasons):
            return f"Referenced {category} from suspicious autorun/task"
        return f"Suspicious {category}"

    def _describe_file(self, path: str, m: _Member, reasons: List[str], hits: List[Dict[str, Any]],
                       yara_matches: List[Dict[str, Any]], iocs: Dict[str, List[str]], origin: str,
                       sha256: Optional[str], referenced: bool) -> str:
        lines = [f"Artifact: {path} ({m.size} bytes) in {origin}."]
        if sha256:
            lines.append(f"SHA-256: {sha256}.")
        if m.deleted:
            lines.append("This directory entry is marked unallocated (deleted); content was recovered from filesystem metadata.")
        if m.timestamps:
            ts = ", ".join(f"{k}={v}" for k, v in m.timestamps.items() if v)
            if ts:
                lines.append(f"Filesystem timestamps (UTC): {ts}.")
                if m.note:
                    lines.append(f"Timestamp note: {m.note}.")
        lines.append("Deterministic heuristic reasons: " + "; ".join(reasons) + ".")
        if hits:
            lines.append("Content pattern matches: " + "; ".join(f"{h['description']} [{h['severity']}]" for h in hits) + ".")
        if yara_matches:
            lines.append("YARA signature matches: " + ", ".join(
                f"{y['rule']}" + (f" ({y['description']})" if y.get("description") else "") for y in yara_matches) + ".")
        ioc_counts = {k: len(v) for k, v in iocs.items() if v}
        if ioc_counts:
            lines.append("Indicators extracted from content (strings only; not proof of maliciousness): " +
                         ", ".join(f"{k}={n}" for k, n in ioc_counts.items()) + ".")
            if iocs.get("domains"):
                lines.append("Domains observed in file: " + ", ".join(iocs["domains"][:10]) + ".")
            if iocs.get("urls"):
                lines.append("URLs observed in file: " + ", ".join(iocs["urls"][:8]) + ".")
        lines.append("Classification: suspicious indicator based on deterministic evidence; requires corroboration.")
        return "\n".join(lines)

    async def _yara_scan(self, ctx: AgentContext, state: _ScanState, copy_path: Path, sha256: str) -> List[Dict[str, Any]]:
        if sha256 and sha256 in state.yara_cache:
            return state.yara_cache[sha256]
        if state.yara_available is False:
            return []
        if state.yara_available is None:
            state.yara_available = yara_adapter.yara_available(ctx.settings)
            if not state.yara_available:
                state.limit("YARA engine is not installed; suspicious files were not signature-scanned by the Disk Agent")
                return []
        try:
            matches = await asyncio.to_thread(
                yara_adapter.scan_paths, [copy_path], ctx.settings, None, 30.0)
            state.counters["yara_scanned"] += 1
            state.tools_used.add("yara64")
        except ToolError as exc:
            state.limit(f"YARA pre-screen failed: {str(exc)[:160]}")
            state.yara_available = False
            return []
        except Exception as exc:
            state.limit(f"YARA pre-screen error: {type(exc).__name__}")
            return []
        if sha256:
            state.yara_cache[sha256] = matches
        return matches

    # ------------------------------------------------------------------ #
    # structured artifacts
    # ------------------------------------------------------------------ #
    async def _handle_special(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        low = ("/" + m.path.lstrip("/")).lower()
        base = m.name.lower()
        if base in REGISTRY_HIVES and ("/config/" in low or base in ("ntuser.dat", "usrclass.dat")):
            await self._handle_registry(ctx, state, m, origin)
            return
        if "/windows/system32/tasks/" in low or "/windows/tasks/" in low:
            if not low.endswith("/desktop.ini"):
                await self._handle_scheduled_task(ctx, state, m, origin)
            return
        if base == "history" and ("/user data/" in low or "/google/chrome/" in low or "/microsoft/edge/" in low or "/chromium/" in low):
            await self._handle_chromium_history(ctx, state, m, origin)
            return
        if base == "places.sqlite":
            await self._handle_firefox_places(ctx, state, m, origin)
            return
        if base in ("login data", "logins.json", "key4.db", "cookies.sqlite") or low.endswith("/network/cookies"):
            await self._handle_credential_store_presence(ctx, state, m, origin)
            return
        if low == "/etc/passwd":
            await self._handle_passwd(ctx, state, m, origin)
            return
        if low == "/etc/shadow":
            state.limit("'/etc/shadow' discovered; contents were deliberately NOT read to avoid exposing password hashes")
            return
        if base == "authorized_keys" or low.endswith("/.ssh/authorized_keys"):
            await self._handle_authorized_keys(ctx, state, m, origin)
            return
        if base in (".bash_history", "bash_history"):
            await self._handle_shell_history(ctx, state, m, origin)
            return
        if low in ("/etc/crontab", "/etc/rc.local") or low.startswith(("/etc/cron.d/", "/etc/cron.daily/", "/etc/cron.hourly/", "/etc/cron.weekly/", "/etc/cron.monthly/", "/var/spool/cron/")):
            await self._handle_cron_file(ctx, state, m, origin)
            return

    # ---- scheduled tasks ----
    async def _handle_scheduled_task(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        path = "/" + m.path.lstrip("/")
        state.counters["tasks_seen"] += 1
        data = await asyncio.to_thread(self._read_member, state, m, 2 * 1024 * 1024)
        if not data:
            state.limit(f"Scheduled task file could not be read: {path[:160]}")
            return
        text = data.decode("utf-8", errors="replace")
        if "\x00" in text[:64]:
            text = data.decode("utf-16", errors="ignore")

        def grab(tag: str) -> List[str]:
            return [re.sub(r"<[^>]+>", "", x).strip() for x in re.findall(
                rf"<(?:\w+:)?{tag}[^>]*>(.*?)</(?:\w+:)?{tag}>", text, flags=re.IGNORECASE | re.DOTALL)]

        commands = grab("Command")
        args = grab("Arguments")
        uris = grab("URI")
        authors = grab("Author")
        cmdline = " ".join(" ".join([c, a]) for c, a in zip(commands, args or [""] * len(commands))).strip() or " ".join(commands)
        task_name = uris[0] if uris else path.rsplit("/", 1)[-1]
        suspicious = bool(H.TASK_SUSPICIOUS_RE.search(cmdline)) or any(tok in cmdline.lower() for tok in H.USER_WRITABLE_TOKENS)
        suspicious = suspicious or bool(H.EXECUTABLE_PATH_RE.search(cmdline) and re.search(r"(?i)(powershell|cmd\.exe|wscript|mshta|rundll32|regsvr32)", cmdline))
        if not suspicious:
            return
        state.counters["tasks_suspicious"] += 1
        ts = m.best_timestamp()
        cmd_path = H.extract_command_path(cmdline)
        observables = [{"kind": "scheduled_task", "value": task_name},
                       {"kind": "file_path", "value": path}]
        if cmd_path:
            observables.append({"kind": "file_path", "value": cmd_path})
            state.extra_paths.append((cmd_path, f"scheduled task {task_name}"))
        await self.emit_finding(
            ctx, title=f"Suspicious scheduled task: {task_name}"[:280],
            description=(
                f"Scheduled task definition at {path} ({origin}) launches: {cmdline[:400] or '(command not parseable)'}\n"
                f"Task URI: {task_name}. Author: {', '.join(authors)[:120] or 'unknown'}. "
                f"Reason flagged: command references script hosts, user-writable paths or remote content. "
                "Task XML was read from the evidence copy; the task was not executed."
            ),
            artifact_type="scheduled_task", severity="high" if H.TASK_SUSPICIOUS_RE.search(cmdline) else "medium",
            confidence="high" if cmdline else "medium",
            classification=Classification.SUSPICIOUS_INDICATOR.value, tool=f"python + {origin} parser",
            evidence_id=state.evidence_id, file_path=path, timestamp=ts,
            supporting_evidence=[{"type": "scheduled_task_xml", "task_uri": task_name, "command": cmdline[:800],
                                  "author": ", ".join(authors)[:120], "path": path}],
            mitre=["T1053.005"], observables=observables,
            dedupe_key=f"disk-task:{state.evidence_id}:{path}:{stable_hash(cmdline)}",
        )
        state.counters["findings"] += 1

    # ---- registry hives ----
    async def _handle_registry(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        path = "/" + m.path.lstrip("/")
        base = m.name.lower()
        if base in SKIP_HIVES:
            state.limit(f"Registry hive '{m.name}' skipped: SAM/SECURITY hives are not parsed to avoid exposing credential material")
            return
        if m.size > 300 * 1024 * 1024:
            state.limit(f"Registry hive too large to parse: {path[:120]} ({m.size} bytes)")
            return
        data = await asyncio.to_thread(self._read_member, state, m, 300 * 1024 * 1024)
        if not data:
            state.limit(f"Registry hive unreadable: {path[:160]}")
            return
        try:
            entries = await asyncio.to_thread(parse_hive_bytes, data, m.name)
            state.tools_used.add("regipy")
        except RegistryParseError as exc:
            state.limit(f"Registry parse failed for {path[:120]}: {str(exc)[:140]}")
            return
        state.counters["registry_entries"] += len(entries)
        await self.progress(ctx, "registry", f"Analysed registry hive {m.name}: {len(entries)} keys",
                            80, evidence_id=state.evidence_id)
        findings = 0
        hive_prefix = m.name.upper()
        for entry in entries:
            ctx.raise_if_cancelled()
            key = str(entry.get("path") or "")
            key_l = key.lower()
            full_key = key if key_l.startswith(hive_prefix.lower()) else f"{hive_prefix}\\{key.lstrip(chr(92))}"
            for val in entry.get("values") or []:
                vname = str(val.get("name") or "(default)")
                vname_l = vname.lower()
                vdata = str(val.get("value") or "")
                verdict = self._registry_value_verdict(key_l, vname_l, vdata)
                if verdict is None:
                    continue
                severity, reason, mitre = verdict
                if findings >= MAX_REGISTRY_FINDINGS:
                    state.limit(f"Registry finding cap reached ({MAX_REGISTRY_FINDINGS}); additional entries not reported")
                    break
                state.counters["registry_suspicious"] += 1
                cmd_path = H.extract_command_path(vdata)
                observables = [{"kind": "registry_key", "value": full_key}]
                if cmd_path:
                    observables.append({"kind": "file_path", "value": cmd_path})
                    state.extra_paths.append((cmd_path, f"registry autorun {full_key}"))
                ts = entry.get("timestamp")
                if ts and ts.startswith("1970"):
                    ts = None
                await self.emit_finding(
                    ctx, title=f"Registry persistence: {full_key} [{vname}]"[:280],
                    description=(
                        f"Registry value found in hive {m.name} ({path}):\n"
                        f"Key: {full_key}\nValue name: {vname}\nValue data: {vdata[:300]}\n"
                        f"Reason flagged: {reason}. Registry value data is reproduced only for autorun/configuration "
                        "entries; hive contents were parsed offline with regipy and no secrets were extracted."
                    ),
                    artifact_type="registry_autorun", severity=severity, confidence="high",
                    classification=Classification.SUSPICIOUS_INDICATOR.value, tool="regipy",
                    evidence_id=state.evidence_id, file_path=path, timestamp=ts,
                    supporting_evidence=[{"type": "registry_value", "hive": m.name, "key": full_key,
                                          "value_name": vname, "value_data": vdata[:600],
                                          "timestamp": entry.get("timestamp")}],
                    mitre=mitre, observables=observables,
                    dedupe_key=f"disk-reg:{state.evidence_id}:{full_key}:{vname}:{stable_hash(vdata)}",
                )
                state.counters["findings"] += 1
                findings += 1
            if findings >= MAX_REGISTRY_FINDINGS:
                break

    @staticmethod
    def _registry_value_verdict(key_l: str, vname_l: str, vdata: str) -> Optional[Tuple[str, str, List[str]]]:
        data_l = vdata.lower()
        suspicious_data = bool(H.SUSPICIOUS_AUTORUN_VALUE_RE.search(vdata)) or any(t in data_l for t in H.USER_WRITABLE_TOKENS)
        if any(key_l.endswith(suf) for suf in H.AUTORUN_KEY_SUFFIXES):
            if suspicious_data or key_l.endswith("policies\\explorer\\run"):
                return ("high" if H.SUSPICIOUS_AUTORUN_VALUE_RE.search(vdata) else "medium",
                        "Run/RunOnce autorun value points to a user-writable path or script host",
                        ["T1547.001"])
            return None
        if "\\currentcontrolset\\services\\" in key_l or key_l.startswith("controlset00") and "\\services\\" in key_l:
            if vname_l in ("imagepath", "servicedll") and suspicious_data:
                return ("high", "Windows service binary path points to a user-writable path or script host",
                        ["T1543.003"])
            return None
        if key_l.endswith("\\winlogon") and vname_l in ("shell", "userinit", "notify", "taskman"):
            default_ok = (vname_l == "shell" and data_l.strip() == "explorer.exe") or \
                         (vname_l == "userinit" and data_l.strip().startswith("c:\\windows\\system32\\userinit.exe"))
            if not default_ok and (suspicious_data or vname_l == "notify"):
                return ("high", "Winlogon value altered to launch non-default command", ["T1547.004"])
            return None
        if "\\image file execution options\\" in key_l and vname_l == "debugger":
            return ("high", "Image File Execution Options 'Debugger' hijack (debugger executes instead of target)",
                    ["T1546.012"])
        if (key_l.endswith("\\appinit_dlls") or vname_l in ("appinit_dlls", "loadappinitdlls")):
            if vname_l == "appinit_dlls" and vdata.strip() and vdata.strip() != "(default)":
                return ("high", "AppInit_DLLs injection entry present", ["T1546.010"])
            return None
        if key_l.endswith("\\command") and vname_l == "(default)" and "\\windows nt\\currentversion\\winlogon" in key_l:
            return ("medium", "Winlogon shell command override", ["T1547.004"])
        return None

    # ---- browser artifacts ----
    async def _handle_chromium_history(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        path = "/" + m.path.lstrip("/")
        data = await asyncio.to_thread(self._read_member, state, m, 64 * 1024 * 1024)
        if not data:
            return
        parsed = await asyncio.to_thread(parse_chrome_history, data)
        downloads = parsed.get("downloads") or []
        state.tools_used.add("sqlite3 (read-only copy)")
        # Suspicious downloads: executable/script target or URL with executable extension
        flagged = 0
        for d in downloads:
            target = (d.get("target_path") or d.get("current_path") or "")
            ext = H.extension(target)
            if ext in H.EXEC_EXTS or ext in H.SCRIPT_EXTS or ext == "lnk":
                if flagged >= MAX_BROWSER_DOWNLOAD_FINDINGS:
                    break
                flagged += 1
                urls = d.get("urls") or ([d["tab_url"]] if d.get("tab_url") else [])
                iocs = [{"type": "url", "value": u} for u in urls[:6]]
                observables = [{"kind": "file_path", "value": target}] if target else []
                for u in urls[:6]:
                    observables.append({"kind": "url", "value": u})
                await self.emit_finding(
                    ctx, title=f"Executable/script downloaded via browser: {Path(target.replace(chr(92), '/')).name}"[:280],
                    description=(
                        f"Browser History artifact {path} records a download of a {ext} file.\n"
                        f"Target path: {target}\nSource URLs: {', '.join(urls)[:500] or 'n/a'}\n"
                        f"Download start (UTC): {d.get('start_time_utc')}. Received bytes: {d.get('received_bytes')} "
                        f"of {d.get('total_bytes')}. MIME: {d.get('mime_type')}. Danger type: {d.get('danger_type')}.\n"
                        "Presence of a download is a factual observation; the file may be benign. Correlate the hash/path "
                        "with disk and network findings."
                    ),
                    artifact_type="browser_download", severity="medium", confidence="high",
                    classification=Classification.CONFIRMED_OBSERVATION.value, tool="sqlite3 (History copy)",
                    evidence_id=state.evidence_id, file_path=path, timestamp=d.get("start_time_utc"),
                    supporting_evidence=[{"type": "chromium_download", **{k: d.get(k) for k in
                                          ("target_path", "current_path", "tab_url", "referrer", "received_bytes",
                                           "total_bytes", "state", "danger_type", "mime_type", "urls")}}],
                    iocs=iocs, observables=observables,
                    dedupe_key=f"disk-browser-dl:{state.evidence_id}:{target}:{stable_hash(urls[:2])}",
                )
                state.counters["findings"] += 1
                state.extra_paths.append((target, f"browser download in {path}"))
        download_count = len(downloads)
        url_count = len(parsed.get("urls") or [])
        summary_desc = (
            f"Chromium-family History database at {path} ({origin}) parsed from a read-only SQLite copy. "
            f"Downloads recorded: {download_count} (executable/script downloads flagged: {flagged}); recent URLs: {url_count}."
        )
        if parsed.get("error"):
            summary_desc += f" Parser note: {parsed['error']}"
        await self.emit_finding(
            ctx, title=f"Browser history artifact: {path}"[:280], description=summary_desc,
            artifact_type="browser_history", severity="info", confidence="high",
            classification=Classification.CONFIRMED_OBSERVATION.value, tool="sqlite3 (History copy)",
            evidence_id=state.evidence_id, file_path=path, timestamp=m.best_timestamp(),
            supporting_evidence=[{"type": "browser_history_summary", "downloads": download_count,
                                  "urls": url_count, "error": parsed.get("error"),
                                  "top_urls": [{"url": u.get("url"), "title": u.get("title"),
                                                "last_visit_utc": u.get("last_visit_utc")} for u in (parsed.get("urls") or [])[:10]]}],
            dedupe_key=f"disk-browser-summary:{state.evidence_id}:{path}",
        )
        state.counters["findings"] += 1

    async def _handle_firefox_places(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        path = "/" + m.path.lstrip("/")
        data = await asyncio.to_thread(self._read_member, state, m, 64 * 1024 * 1024)
        if not data:
            return
        parsed = await asyncio.to_thread(parse_firefox_places, data)
        state.tools_used.add("sqlite3 (read-only copy)")
        urls = parsed.get("urls") or []
        await self.emit_finding(
            ctx, title=f"Browser history artifact: {path}"[:280],
            description=f"Firefox places database at {path} ({origin}) parsed from a read-only SQLite copy. "
                        f"Recent URLs recovered: {len(urls)}. " + (f"Parser note: {parsed.get('error')}" if parsed.get("error") else ""),
            artifact_type="browser_history", severity="info", confidence="high",
            classification=Classification.CONFIRMED_OBSERVATION.value, tool="sqlite3 (places.sqlite copy)",
            evidence_id=state.evidence_id, file_path=path, timestamp=m.best_timestamp(),
            supporting_evidence=[{"type": "browser_history_summary", "urls": len(urls),
                                  "top_urls": [{"url": u.get("url"), "title": u.get("title"),
                                                "last_visit_utc": u.get("last_visit_utc")} for u in urls[:10]]}],
            dedupe_key=f"disk-browser-summary:{state.evidence_id}:{path}",
        )
        state.counters["findings"] += 1

    async def _handle_credential_store_presence(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        path = "/" + m.path.lstrip("/")
        low = path.lower()
        default_profile = ("/user data/" in low or "/.mozilla/firefox/" in low or "/profiles/" in low
                           or "/google/chrome/" in low or "/microsoft/edge/" in low or "/chromium/" in low)
        unusual = (not default_profile) or any(t in low for t in ("/temp/", "/tmp/", "/users/public/", "/$recycle.bin/", "/recycler/"))
        # Note: file contents are intentionally never read for these artifact names.
        if not unusual:
            return
        await self.emit_finding(
            ctx, title=f"Browser credential store outside normal profile location: {m.name}"[:280],
            description=(
                f"A browser credential-related artifact ({m.name}) was found at {path} ({origin}), outside a normal "
                "browser profile path. SENTINEL did NOT read or expose the contents of this file. "
                "Copies of browser credential stores in temp/public/recycled locations are a common credential-theft indicator."
            ),
            artifact_type="credential_store_location", severity="high", confidence="medium",
            classification=Classification.SUSPICIOUS_INDICATOR.value, tool="deterministic path heuristics",
            evidence_id=state.evidence_id, file_path=path, timestamp=m.best_timestamp(),
            supporting_evidence=[{"type": "path_indicator", "path": path, "content_read": False,
                                  "reason": "credential store artifact outside normal browser profile path"}],
            mitre=["T1555.003"], observables=[{"kind": "file_path", "value": path}, {"kind": "filename", "value": m.name}],
            dedupe_key=f"disk-credsloc:{state.evidence_id}:{path}",
        )
        state.counters["findings"] += 1

    # ---- linux account / history / cron artifacts ----
    async def _handle_passwd(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        path = "/" + m.path.lstrip("/")
        data = await asyncio.to_thread(self._read_member, state, m, 1024 * 1024)
        if not data:
            return
        text = data.decode("utf-8", errors="replace")
        extra_root = []
        users = []
        for line in text.splitlines():
            parts = line.split(":")
            if len(parts) < 7:
                continue
            user, _, uid, gid, gecos, home, shell = parts[:7]
            users.append({"user": user, "uid": uid, "gid": gid, "home": home, "shell": shell})
            if uid == "0" and user != "root":
                extra_root.append({"user": user, "uid": uid, "shell": shell, "home": home})
        if extra_root:
            await self.emit_finding(
                ctx, title="Additional UID 0 (root-equivalent) account in /etc/passwd",
                description=f"/etc/passwd ({origin}) defines {len(extra_root)} non-root account(s) with UID 0: "
                            + ", ".join(a["user"] for a in extra_root) + ". This is a strong privilege/persistence indicator.",
                artifact_type="account_artifact", severity="high", confidence="high",
                classification=Classification.SUSPICIOUS_INDICATOR.value, tool="python",
                evidence_id=state.evidence_id, file_path=path, timestamp=m.best_timestamp(),
                supporting_evidence=[{"type": "passwd_accounts", "extra_uid0": extra_root, "user_count": len(users)}],
                mitre=["T1136.001"], observables=[{"kind": "file_path", "value": path}] +
                [{"kind": "user", "value": a["user"]} for a in extra_root],
                dedupe_key=f"disk-passwd:{state.evidence_id}:{path}:{stable_hash([a['user'] for a in extra_root])}",
            )
            state.counters["findings"] += 1
        elif users:
            await self.emit_finding(
                ctx, title="/etc/passwd account inventory", description=f"/etc/passwd ({origin}) lists {len(users)} accounts; no non-root UID 0 account was observed. /etc/shadow was not read.",
                artifact_type="account_artifact", severity="info", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value, tool="python",
                evidence_id=state.evidence_id, file_path=path, timestamp=m.best_timestamp(),
                supporting_evidence=[{"type": "passwd_accounts", "users": users[:60]}],
                dedupe_key=f"disk-passwd-info:{state.evidence_id}:{path}",
            )
            state.counters["findings"] += 1

    async def _handle_authorized_keys(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        path = "/" + m.path.lstrip("/")
        data = await asyncio.to_thread(self._read_member, state, m, 1024 * 1024)
        if not data:
            return
        text = data.decode("utf-8", errors="replace")
        keys = []
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) >= 2 and (parts[0].startswith(("ssh-", "ecdsa-", "sk-"))):
                keys.append({"type": parts[0], "comment": " ".join(parts[2:])[:80],
                             "fingerprint_sha256": hashlib.sha256(line.encode()).hexdigest()[:32]})
        await self.emit_finding(
            ctx, title=f"SSH authorized_keys persistence file: {path}"[:280],
            description=f"{path} ({origin}) contains {len(keys)} authorized SSH public key(s). "
                        "Authorized keys grant non-interactive access; validate against baseline administrators. "
                        "Only key type/comment and a fingerprint are recorded; the raw key line is not reproduced.",
            artifact_type="ssh_authorized_keys", severity="high" if keys else "medium", confidence="high",
            classification=Classification.SUSPICIOUS_INDICATOR.value, tool="python",
            evidence_id=state.evidence_id, file_path=path, timestamp=m.best_timestamp(),
            supporting_evidence=[{"type": "authorized_keys", "keys": keys[:20]}], mitre=["T1098.004"],
            observables=[{"kind": "file_path", "value": path}],
            dedupe_key=f"disk-authkeys:{state.evidence_id}:{path}:{stable_hash([k['fingerprint_sha256'] for k in keys])}",
        )
        state.counters["findings"] += 1

    async def _handle_shell_history(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        path = "/" + m.path.lstrip("/")
        data = await asyncio.to_thread(self._read_member, state, m, 2 * 1024 * 1024)
        if not data:
            return
        text = data.decode("utf-8", errors="replace")
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        suspicious_cmds = []
        rx = re.compile(r"(?i)(curl|wget|base64|nc\s|ncat|/dev/tcp|chmod\s+\+x|mimikatz|lsass|shadow|crontab|crontab\s+-|systemctl|useradd|sudoers|ssh-keygen|authorized_keys|history\s+-c|rm\s+-rf\s+/var/log)")
        for ln in lines:
            if rx.search(ln):
                suspicious_cmds.append(ln[:200])
        if not suspicious_cmds:
            return
        await self.emit_finding(
            ctx, title=f"Suspicious shell history commands: {path}"[:280],
            description=f"Shell history file {path} ({origin}) contains {len(suspicious_cmds)} command(s) matching "
                        "suspicious execution/download/persistence/credential patterns:\n" + "\n".join(suspicious_cmds[:10]),
            artifact_type="shell_history", severity="medium", confidence="medium",
            classification=Classification.SUSPICIOUS_INDICATOR.value, tool="python",
            evidence_id=state.evidence_id, file_path=path, timestamp=m.best_timestamp(),
            supporting_evidence=[{"type": "shell_history_commands", "matches": suspicious_cmds[:20],
                                  "total_lines": len(lines)}],
            observables=[{"kind": "file_path", "value": path}],
            dedupe_key=f"disk-history:{state.evidence_id}:{path}:{stable_hash(suspicious_cmds[:5])}",
        )
        state.counters["findings"] += 1

    async def _handle_cron_file(self, ctx: AgentContext, state: _ScanState, m: _Member, origin: str) -> None:
        path = "/" + m.path.lstrip("/")
        data = await asyncio.to_thread(self._read_member, state, m, 512 * 1024)
        if not data:
            return
        text = data.decode("utf-8", errors="replace")
        hits = H.detect_text_patterns(text)
        suspicious_lines = []
        for ln in text.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            if H.TASK_SUSPICIOUS_RE.search(s) or any(t in s.lower() for t in ("/tmp/", "/dev/shm/", "/var/tmp/", "curl ", "wget ", "base64", "nc ", "/dev/tcp")):
                suspicious_lines.append(s[:220])
        if not hits and not suspicious_lines:
            return
        sev = "high" if hits and any(h["severity"] in ("high", "critical") for h in hits) else "medium"
        mitre = sorted({m_ for h in hits for m_ in h.get("mitre", [])} | {"T1053.003"})
        observables = [{"kind": "file_path", "value": path}]
        url_iocs = []
        for ln in suspicious_lines[:10]:
            path_hit = H.extract_command_path(ln)
            if path_hit:
                state.extra_paths.append((path_hit, f"cron entry in {path}"))
        extracted = extract_iocs("\n".join(suspicious_lines))
        for u in extracted["urls"][:8]:
            observables.append({"kind": "url", "value": u})
            url_iocs.append({"type": "url", "value": u})
        await self.emit_finding(
            ctx, title=f"Suspicious scheduled execution in {Path(path).name}: {path}"[:280],
            description=f"Cron/startup configuration {path} ({origin}) contains {len(suspicious_lines)} suspicious line(s):\n"
                        + "\n".join(suspicious_lines[:10]) +
                        ("\nPattern matches: " + "; ".join(h["description"] for h in hits) if hits else ""),
            artifact_type="cron_persistence", severity=sev, confidence="high" if hits else "medium",
            classification=Classification.SUSPICIOUS_INDICATOR.value, tool="python",
            evidence_id=state.evidence_id, file_path=path, timestamp=m.best_timestamp(),
            supporting_evidence=[{"type": "cron_lines", "matches": suspicious_lines[:20],
                                  "pattern_matches": hits}],
            mitre=mitre, iocs=url_iocs, observables=observables,
            dedupe_key=f"disk-cron:{state.evidence_id}:{path}:{stable_hash(suspicious_lines[:5])}",
        )
        state.counters["findings"] += 1


def candidates_cap_reached(state: _ScanState) -> bool:
    return state.counters["candidates"] >= 120
