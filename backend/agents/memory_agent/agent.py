"""Memory forensics agent (Agent 2): Volatility 3 on Windows RAM dumps.

Plugins used (availability is validated against the installed Volatility):
  windows.info, windows.pslist, windows.pstree, windows.psscan, windows.cmdline,
  windows.dlllist, windows.netscan, windows.handles, windows.malfind, windows.filescan

Design notes
------------
- Plugins run in worker threads (blocking subprocess) with bounded concurrency;
  results are cached per evidence SHA-256 + Volatility version.
- Every detection is deterministic and evidence-based. Findings carry plugin
  provenance (plugin, cached flag, Volatility version, row offsets).
- ``windows.malfind --dump`` region dumps and ``windows.dumpfiles`` cached file
  dumps are stored as read-only, hash-verified analysis copies and published as
  MALWARE_CANDIDATE events for the Malware Agent.
- Missing tools, unavailable plugins, timeouts and symbol failures are reported
  honestly as limitations; no memory findings are fabricated for data that was
  not parsed.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import logging
import re
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from backend.agents.base import AgentCancelled, AgentContext, BaseAgent, stable_hash
from backend.agents.disk_agent import heuristics as disk_heuristics
from backend.agents.network_agent.agent import SUSPICIOUS_PORTS as NET_SUSPICIOUS_PORTS
from backend.forensic_tools.strings import is_public_ip, normalize_ip
from backend.forensic_tools.volatility_adapter import (
    REQUIRED_WINDOWS_PLUGINS, VolatilityAdapter,
)
from backend.schemas.models import Classification

logger = logging.getLogger(__name__)

MAX_FINDINGS_PER_CATEGORY = 60
MAX_DLL_GROUPS = 40
MAX_NET_PROCESS_GROUPS = 80
MAX_HANDLE_FINDINGS = 40
MAX_MALFIND_FINDINGS = 60
MAX_FILESCAN_FINDINGS = 50
MAX_MUTEX_OBSERVABLES = 400
MAX_DUMPFILES_PIDS = 3
MAX_DUMPFILES_PER_PID = 6

USER_WRITABLE_TOKENS = (
    "/temp/", "/tmp/", "/appdata/", "/users/public/", "/programdata/", "/$recycle.bin/",
    "/recycler/", "/perflogs/", "/windows/temp/", "/dev/shm/", "/var/tmp/",
)
SCRIPT_EXTS = {"ps1", "psm1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
               "sh", "py", "pl", "rb", "php", "jsp", "asp", "aspx", "cgi"}
SUSPICIOUS_FILE_EXTS = disk_heuristics.EXEC_EXTS | SCRIPT_EXTS | {"lnk", "reg"}

# High-confidence parent expectations for core Windows binaries.
CORE_PARENT_EXPECTATIONS: Dict[str, Set[str]] = {
    "services.exe": {"wininit.exe"},
    "lsass.exe": {"wininit.exe"},
    "lsm.exe": {"wininit.exe"},
    "svchost.exe": {"services.exe"},
    "spoolsv.exe": {"services.exe"},
    "winlogon.exe": {"smss.exe"},
    "wininit.exe": {"smss.exe"},
    "csrss.exe": {"smss.exe"},
    "taskhostw.exe": {"svchost.exe", "taskhost.exe", "sihost.exe"},
}
# Parents that should (almost) never spawn shells / script hosts / LOLBins.
SHELL_CHILDREN = {"cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe",
                  "mshta.exe", "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe",
                  "installutil.exe", "msbuild.exe", "net.exe", "net1.exe", "schtasks.exe",
                  "wmic.exe", "curl.exe", "certoc.exe", "msxsl.exe", "forfiles.exe"}
RISKY_PARENTS: Dict[str, Set[str]] = {
    "spoolsv.exe": SHELL_CHILDREN,
    "services.exe": SHELL_CHILDREN - {"net.exe", "net1.exe", "schtasks.exe", "mshta.exe"},
    "lsass.exe": SHELL_CHILDREN | {"svchost.exe", "rundll32.exe", "explorer.exe"},
    "winlogon.exe": SHELL_CHILDREN,
    "wininit.exe": SHELL_CHILDREN,
    "w3wp.exe": SHELL_CHILDREN,
    "sqlservr.exe": SHELL_CHILDREN,
    "httpd.exe": SHELL_CHILDREN,
    "nginx.exe": SHELL_CHILDREN,
    "tomcat.exe": SHELL_CHILDREN,
    "mshta.exe": SHELL_CHILDREN,
    "wscript.exe": {"cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe",
                    "certutil.exe", "bitsadmin.exe", "mshta.exe", "wmic.exe"},
    "cscript.exe": {"cmd.exe", "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe",
                    "certutil.exe", "bitsadmin.exe", "mshta.exe", "wmic.exe"},
}
OFFICE_BROWSER_RE = re.compile(
    r"(?i)^(winword|excel|powerpnt|outlook|msaccess|mspub|onenote|acrord32|acrobat|chrome|firefox|"
    r"iexplore|msedge|brave|opera|7zfm|winrar|vlc|wmplayer|java|javaw)\.exe$")

SUSPICIOUS_LISTEN_PORTS = {4444, 4445, 1337, 31337, 6660, 6661, 6662, 6663, 6664, 6665, 6666, 6667,
                           6668, 6669, 6697, 9001, 9050, 1080, 23, 21, 512, 513, 514}
STANDARD_EGRESS_PORTS = {80, 443, 53, 123, 25, 587, 993, 995, 465, 5222, 5228, 3478, 3479, 5349,
                         8443, 8080, 853, 5353, 1900, 5355}

_MALFIND_NUM_RE = re.compile(r"pid\.(\d+)\.vad\.0x([0-9a-fA-F]+)-0x([0-9a-fA-F]+)\.dmp$")
_LSASS_RE = re.compile(r"(?i)\blsass(?:\.exe)?\b")
_BASENAMED_RE = re.compile(r"(?i)^.*\\BaseNamedObjects\\")
_DEVICE_PREFIX_RE = re.compile(r"(?i)^\\device\\harddiskvolume\d+")
_EXEC_NAME_RE = re.compile(r"(?i)^.*\.(exe|dll|ps1|vbs|js|bat|cmd|hta|scr|com|jar|lnk)$")


def _to_int(value: Any, default: int = 0) -> int:
    try:
        if value is None or value == "":
            return default
        return int(value)
    except (TypeError, ValueError):
        try:
            return int(float(value))
        except (TypeError, ValueError):
            return default


def _pid(row: Dict[str, Any]) -> Optional[int]:
    v = row.get("PID")
    if v is None:
        v = row.get("Pid")
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _norm_winpath(path: str) -> str:
    """Normalize a Windows device/drive path to a lower-case slash path."""
    if not path:
        return ""
    p = str(path).strip().strip('"')
    p = _DEVICE_PREFIX_RE.sub("", p)
    p = p.replace("\\", "/")
    if not p.startswith("/"):
        p = "/" + p
    return re.sub(r"/{2,}", "/", p).lower()


def _is_user_writable(norm_path: str) -> bool:
    if not norm_path:
        return False
    for tok in USER_WRITABLE_TOKENS:
        if tok == "/appdata/":
            if "/appdata/local/temp/" in norm_path or "/appdata/roaming/" in norm_path or "/appdata/local/" in norm_path:
                if "/appdata/local/microsoft/windowsapps/" in norm_path or "/appdata/local/programs/" in norm_path:
                    continue
                return True
            continue
        if tok in norm_path:
            return True
    return False


def _file_ext(norm_path: str) -> str:
    base = norm_path.rstrip("/").rsplit("/", 1)[-1]
    if "." not in base:
        return ""
    return base.rsplit(".", 1)[-1].lower()


def _proc_name(row: Dict[str, Any]) -> str:
    name = row.get("ImageFileName") or row.get("Name") or row.get("Process") or ""
    return str(name).strip()


def _magic_kind(data: bytes) -> str:
    if data[:2] == b"MZ":
        return "MZ/PE executable header"
    if data[:4] == b"\x7fELF":
        return "ELF executable header"
    if data[:4] == b"PK\x03\x04":
        return "ZIP archive"
    return "non-PE bytes"


class MemoryAgent(BaseAgent):
    agent_id = "memory_agent"
    display_name = "Memory Forensics Agent"

    # ------------------------------------------------------------------ #
    # entry point
    # ------------------------------------------------------------------ #
    async def run(self, ctx: AgentContext) -> Dict[str, Any]:
        started = time.monotonic()
        payload = (ctx.db.get_task(ctx.task_id) or {}).get("payload", {})
        if payload.get("evidence_id"):
            evidence_ids = [payload["evidence_id"]]
        else:
            evidence_ids = [e["evidence_id"] for e in ctx.db.list_evidence(ctx.investigation_id)
                            if e["kind"] == "memory" and not e.get("parent_evidence_id")]
        if not evidence_ids:
            await self.progress(ctx, "init", "No memory evidence assigned", 100)
            return {"processed_evidence": 0, "note": "no memory evidence"}

        state: Dict[str, Any] = {
            "findings": 0, "candidates": 0, "limitations": [], "plugins": [],
            "flagged_pids": {}, "processed_evidence": 0, "sources": [],
        }
        await self.progress(ctx, "init", f"Analysing {len(evidence_ids)} memory image(s) with Volatility 3", 3)
        for idx, ev_id in enumerate(evidence_ids):
            ctx.raise_if_cancelled()
            ev = ctx.evidence.get_evidence(ev_id)
            name = ev["original_filename"]
            base_pct = 4 + 88 * idx / len(evidence_ids)
            span = 88 / len(evidence_ids)
            await self.progress(ctx, "evidence", f"Memory evidence {name}", base_pct, evidence_id=ev_id)
            try:
                path = await asyncio.to_thread(ctx.evidence.resolve_copy, ev_id)
            except Exception as exc:
                state["limitations"].append(f"Memory evidence {name} could not be verified/opened: {exc}")
                await self.emit_finding(
                    ctx, title=f"Memory evidence integrity/availability problem: {name}"[:280],
                    description=(f"Evidence {ev_id} ({name}) could not be opened for analysis: "
                                 f"{type(exc).__name__}: {str(exc)[:300]}. No memory findings were produced for it."),
                    artifact_type="evidence_integrity", severity="high", confidence="high",
                    classification=Classification.CONFIRMED_OBSERVATION.value, tool="evidence store",
                    evidence_id=ev_id, dedupe_key=f"mem-evidence-fail:{ev_id}:{stable_hash(str(exc))}",
                )
                state["findings"] += 1
                continue
            try:
                await self._analyze_evidence(ctx, ev, path, state, base_pct, span)
            except AgentCancelled:
                raise
            except Exception as exc:
                logger.exception("memory analysis failed for %s", name)
                state["limitations"].append(f"Memory analysis of {name} failed: {type(exc).__name__}: {str(exc)[:200]}")
                await self.emit_finding(
                    ctx, title=f"Memory analysis failed for {name}"[:280],
                    description=(f"Memory Agent could not complete analysis of evidence {ev_id} ({name}): "
                                 f"{type(exc).__name__}: {str(exc)[:400]}. Partial results already emitted remain valid; "
                                 "no findings were fabricated for the unanalysed portion."),
                    artifact_type="tool_limitation", severity="medium", confidence="high",
                    classification=Classification.CONFIRMED_OBSERVATION.value, tool="Volatility 3",
                    evidence_id=ev_id, dedupe_key=f"mem-analysis-fail:{ev_id}:{stable_hash(str(exc))}",
                )
                state["findings"] += 1
            state["processed_evidence"] += 1
            await self.progress(ctx, "evidence_done", f"Finished memory evidence {name}",
                                base_pct + span, evidence_id=ev_id)

        duration = round(time.monotonic() - started, 2)
        await self.emit_finding(
            ctx, title="Memory analysis summary",
            description=self._summary_text(state, duration),
            artifact_type="memory_summary", severity="info", confidence="high",
            classification=Classification.CONFIRMED_OBSERVATION.value, tool="Volatility 3",
            evidence_id=evidence_ids[0] if evidence_ids else None,
            supporting_evidence=[{"type": "memory_summary", "plugins": state["plugins"],
                                  "limitations": list(state["limitations"]),
                                  "findings_by_agent": state["findings"],
                                  "candidates": state["candidates"], "duration_seconds": duration}],
            dedupe_key=f"mem-summary:{ctx.investigation_id}:{','.join(sorted(evidence_ids))}",
        )
        state["findings"] += 1
        await self.progress(ctx, "done", "Memory analysis complete", 100)
        return {
            "processed_evidence": state["processed_evidence"], "findings": state["findings"],
            "candidates": state["candidates"], "plugins": state["plugins"],
            "limitations": list(state["limitations"]), "duration_seconds": duration,
        }

    def _summary_text(self, state: Dict[str, Any], duration: float) -> str:
        lines = [f"Memory Agent completed in {duration}s over {state['processed_evidence']} memory image(s)."]
        if state["plugins"]:
            lines.append("Volatility 3 plugins:")
            for p in state["plugins"]:
                status = ("ok" if p.get("ok") else ("unavailable" if p.get("unavailable") else "failed"))
                cached = " (cached result)" if p.get("cached") else ""
                lines.append(f"- {p['plugin']}: {status}{cached}, rows={p.get('row_count', 0)}, "
                             f"duration_ms={p.get('duration_ms', 0)}"
                             + (f", error={str(p.get('error'))[:200]}" if p.get("error") else ""))
        else:
            lines.append("No Volatility plugin results were produced.")
        lines.append(f"Findings emitted: {state['findings']}; malware candidates published: {state['candidates']}.")
        if state["limitations"]:
            lines.append("Limitations: " + "; ".join(state["limitations"]))
        else:
            lines.append("Limitations: none recorded.")
        return "\n".join(lines)[:3900]

    async def _emit(self, ctx: AgentContext, state: Dict[str, Any], **kwargs: Any) -> Optional[Dict[str, Any]]:
        f = await self.emit_finding(ctx, **kwargs)
        state["findings"] += 1
        return f

    # ------------------------------------------------------------------ #
    # single evidence analysis
    # ------------------------------------------------------------------ #
    async def _analyze_evidence(self, ctx: AgentContext, ev: Dict[str, Any], path: Path,
                                state: Dict[str, Any], base_pct: float, span: float) -> None:
        ev_id = ev["evidence_id"]
        name = ev["original_filename"]
        work_dir = ctx.work_dir / f"memory_{ev_id}"
        work_dir.mkdir(parents=True, exist_ok=True)

        await self.progress(ctx, "vol_init", "Validating Volatility 3 and plugin availability",
                            base_pct + span * 0.02, evidence_id=ev_id)
        adapter = await asyncio.to_thread(
            VolatilityAdapter, ctx.settings, path, ev["sha256"], work_dir,
        )
        if not adapter.available:
            state["limitations"].append(
                f"Volatility 3 is not installed/available; memory image {name} was not analysed")
            await self._emit(
                ctx, state, title="Memory analysis unavailable: Volatility 3 not installed",
                description=("Volatility 3 ('vol' or 'vol.exe') was not found, so memory evidence "
                             f"{ev_id} ({name}) could not be analysed. No memory findings were produced. "
                             "Install it with 'pip install volatility3' (a 'vol' launcher is created in the Python Scripts "
                             "directory) or set SENTINEL_VOL_BIN to the Volatility executable."),
                artifact_type="tool_limitation", severity="medium", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value, tool="Volatility 3",
                evidence_id=ev_id, dedupe_key=f"mem-novol:{ev_id}",
            )
            return

        avail = dict(adapter.plugin_availability)
        requested = [p.strip() for p in (ctx.settings.memory_plugins or "").split(",") if p.strip()]
        plugins = requested or list(REQUIRED_WINDOWS_PLUGINS)
        missing = [p for p in plugins if not avail.get(p, False)]
        runnable = [p for p in plugins if avail.get(p, False)]
        if missing:
            state["limitations"].append(
                "Volatility plugins unavailable in installed version: " + ", ".join(missing))

        # ---- run plugins with bounded concurrency ----
        results: Dict[str, Dict[str, Any]] = {}
        timeout = float(ctx.settings.memory_plugin_timeout_seconds)
        concurrency = int(ctx.settings.memory_plugin_concurrency)
        sem = asyncio.Semaphore(concurrency)

        async def _one(plugin: str) -> Tuple[str, Dict[str, Any]]:
            async with sem:
                res = await asyncio.to_thread(adapter.run_plugin, plugin, timeout, False)
                return plugin, res

        pending: Set[asyncio.Task] = {asyncio.create_task(_one(p)) for p in runnable}
        total = max(1, len(runnable))
        completed = 0
        await self.progress(ctx, "vol_plugins", f"Running {len(runnable)} Volatility plugin(s) "
                            f"(concurrency={concurrency})", base_pct + span * 0.05, evidence_id=ev_id)
        try:
            while pending:
                if ctx.cancelled():
                    for t in pending:
                        t.cancel()
                    raise AgentCancelled("memory_agent cancelled")
                done, pending = await asyncio.wait(pending, timeout=0.5, return_when=asyncio.FIRST_COMPLETED)
                for t in done:
                    try:
                        plugin, res = t.result()
                    except Exception as exc:  # pragma: no cover - defensive
                        logger.exception("volatility task crashed")
                        state["limitations"].append(f"Volatility task crashed: {type(exc).__name__}: {exc}")
                        completed += 1
                        continue
                    results[plugin] = res
                    completed += 1
                    status = "ok" if res.get("ok") else ("unavailable" if res.get("unavailable") else "failed")
                    await self.progress(
                        ctx, "vol_plugin", f"{plugin}: {status} ({res.get('row_count', 0)} rows"
                        f"{', cached' if res.get('cached') else ''})",
                        base_pct + span * (0.05 + 0.55 * completed / total), evidence_id=ev_id, plugin=plugin,
                    )
        except AgentCancelled:
            for t in pending:
                t.cancel()
            raise

        # record plugin provenance
        for plugin, res in results.items():
            entry = {
                "plugin": plugin, "ok": bool(res.get("ok")), "unavailable": bool(res.get("unavailable")),
                "cached": bool(res.get("cached")), "row_count": int(res.get("row_count") or 0),
                "duration_ms": int(res.get("duration_ms") or 0), "error": res.get("error"),
                "engine": res.get("engine"), "evidence_id": ev_id, "evidence_filename": name,
                "evidence_sha256": ev["sha256"],
            }
            state["plugins"].append(entry)
        state["sources"].append({"evidence_id": ev_id, "filename": name,
                                 "vol_version": adapter.version,
                                 "plugins_ok": [p for p, r in results.items() if r.get("ok")],
                                 "plugins_failed": [p for p, r in results.items() if not r.get("ok")]})

        # ---- report plugin failures honestly ----
        for plugin, res in results.items():
            if res.get("ok"):
                continue
            err = str(res.get("error") or "unknown error")
            state["limitations"].append(f"{plugin} did not complete: {err[:220]}")
            await self._emit(
                ctx, state, title=f"Volatility plugin did not complete: {plugin}"[:280],
                description=(f"Volatility plugin '{plugin}' could not be used on memory image {name} ({ev_id}): {err[:600]}. "
                             "No findings were derived from this plugin's data. Other plugins ran independently."),
                artifact_type="tool_limitation", severity="low", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value,
                tool=f"Volatility 3 ({adapter.version or 'unknown version'})", evidence_id=ev_id,
                dedupe_key=f"mem-plugin-fail:{ev_id}:{plugin}",
            )
        for plugin in missing:
            await self._emit(
                ctx, state, title=f"Volatility plugin unavailable: {plugin}"[:280],
                description=(f"The installed Volatility 3 ({adapter.version or 'unknown version'}) does not provide "
                             f"plugin '{plugin}', so that memory artefact class was not examined for {name}."),
                artifact_type="tool_limitation", severity="low", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value,
                tool=f"Volatility 3 ({adapter.version or 'unknown version'})", evidence_id=ev_id,
                dedupe_key=f"mem-plugin-missing:{ev_id}:{plugin}",
            )

        # ---- analyse each artefact class ----
        state["results"] = results
        state["adapter"] = adapter
        state["evidence"] = ev
        state["work_dir"] = work_dir
        state["evidence_id"] = ev_id

        info_res = results.get("windows.info")
        if info_res and info_res.get("ok"):
            pairs = self._info_pairs(info_res.get("rows") or [])
            if pairs:
                pretty = "\n".join(f"- {k}: {v}" for k, v in list(pairs.items())[:30])
                await self._emit(
                    ctx, state, title=f"Memory image system information: {name}"[:280],
                    description=(f"Volatility windows.info on {name} ({ev_id}) reports:\n{pretty[:2500]}\n"
                                 f"Provenance: Volatility 3 ({adapter.version}), cached={bool(info_res.get('cached'))}."),
                    artifact_type="memory_system_info", severity="info", confidence="high",
                    classification=Classification.CONFIRMED_OBSERVATION.value,
                    tool=f"Volatility 3 windows.info ({adapter.version})", evidence_id=ev_id,
                    supporting_evidence=[{"type": "volatility_plugin", "plugin": "windows.info",
                                          "cached": bool(info_res.get("cached")),
                                          "duration_ms": info_res.get("duration_ms"),
                                          "vol_version": adapter.version, "rows": pairs}],
                    dedupe_key=f"mem-info:{ev_id}",
                )

        steps = [
            ("processes", self._analyze_processes),
            ("dlls", self._analyze_dlls),
            ("network", self._analyze_network),
            ("handles", self._analyze_handles),
            ("malfind", self._analyze_malfind),
            ("dumpfiles", self._analyze_dumpfiles),
            ("filescan", self._analyze_filescan),
        ]
        for i, (label, fn) in enumerate(steps):
            ctx.raise_if_cancelled()
            pct = base_pct + span * (0.62 + 0.36 * i / len(steps))
            try:
                await fn(ctx, state, base_pct + span * (0.62 + 0.36 * (i + 1) / len(steps)), span)
            except AgentCancelled:
                raise
            except Exception as exc:
                logger.exception("memory analysis step %s failed", label)
                state["limitations"].append(f"Memory analysis step '{label}' failed: {type(exc).__name__}: {str(exc)[:160]}")
                await self._emit(
                    ctx, state, title=f"Memory analysis step failed: {label}"[:280],
                    description=(f"The '{label}' analysis step failed internally for {name}: {type(exc).__name__}: "
                                 f"{str(exc)[:300]}. Other steps continued; no findings were fabricated for this step."),
                    artifact_type="tool_limitation", severity="low", confidence="high",
                    classification=Classification.CONFIRMED_OBSERVATION.value, tool="Volatility 3",
                    evidence_id=ev_id, dedupe_key=f"mem-step-fail:{ev_id}:{label}:{stable_hash(str(exc))}",
                )
            await self.progress(ctx, f"analyze_{label}", f"Memory {label} analysis complete", pct, evidence_id=ev_id)

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _rows(state: Dict[str, Any], plugin: str) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        res = state.get("results", {}).get(plugin) or {}
        rows = res.get("rows") if res.get("ok") else []
        return (rows or []), res

    @staticmethod
    def _provenance(plugin: str, res: Dict[str, Any], extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        d = {"type": "volatility_plugin", "plugin": plugin, "engine": res.get("engine"),
             "vol_version": res.get("vol_version"), "cached": bool(res.get("cached")),
             "duration_ms": res.get("duration_ms"), "row_count": res.get("row_count")}
        if extra:
            d.update(extra)
        return d

    @staticmethod
    def _info_pairs(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
        pairs: Dict[str, Any] = {}
        for r in rows[:80]:
            if not isinstance(r, dict):
                continue
            if "Variable" in r and "Value" in r:
                pairs[str(r["Variable"])] = r["Value"]
            elif "Key" in r and "Value" in r:
                pairs[str(r["Key"])] = r["Value"]
            else:
                keys = [k for k in r.keys() if k != "__children"]
                if len(keys) == 1:
                    pairs[keys[0]] = r[keys[0]]
                elif len(keys) >= 2:
                    pairs[str(r.get(keys[0]))] = r.get(keys[1])
        return pairs

    async def _flag(self, ctx: AgentContext, state: Dict[str, Any], **kwargs: Any) -> Optional[Dict[str, Any]]:
        return await self._emit(ctx, state, **kwargs)

    # ------------------------------------------------------------------ #
    # processes
    # ------------------------------------------------------------------ #
    async def _analyze_processes(self, ctx: AgentContext, state: Dict[str, Any],
                                 pct: float, span: float) -> None:
        ev = state["evidence"]
        ev_id = ev["evidence_id"]
        pslist, ps_res = self._rows(state, "windows.pslist")
        psscan, scan_res = self._rows(state, "windows.psscan")
        pstree, tree_res = self._rows(state, "windows.pstree")
        cmdline, cmd_res = self._rows(state, "windows.cmdline")
        dlllist, dll_res = self._rows(state, "windows.dlllist")
        if not (pslist or psscan or cmdline or pstree):
            return

        ps_by_pid: Dict[int, Dict[str, Any]] = {}
        for r in pslist:
            pid = _pid(r)
            if pid is not None:
                ps_by_pid[pid] = r
        scan_by_pid: Dict[int, Dict[str, Any]] = {}
        for r in psscan:
            pid = _pid(r)
            if pid is not None:
                scan_by_pid[pid] = r
        cmd_by_pid: Dict[int, str] = {}
        for r in cmdline:
            pid = _pid(r)
            if pid is not None and r.get("Args"):
                cmd_by_pid[pid] = str(r.get("Args"))[:2000]

        # image paths from pstree (recursive) and dlllist main-image rows
        path_by_pid: Dict[int, str] = {}

        def _walk_tree(rows: List[Dict[str, Any]], depth: int = 0) -> List[Tuple[int, str, int]]:
            out = []
            for r in rows or []:
                if not isinstance(r, dict):
                    continue
                pid = _pid(r)
                if pid is not None:
                    p = r.get("Path") or r.get("Audit")
                    if p and str(p).lower().endswith((".exe", ".dll")):
                        path_by_pid.setdefault(pid, str(p))
                    name = _proc_name(r)
                    if name:
                        out.append((pid, name, depth))
                out.extend(_walk_tree(r.get("__children") or [], depth + 1))
            return out

        tree_flat = _walk_tree(pstree)
        for pid, _name, _depth in tree_flat:
            pass
        for r in dlllist:
            pid = _pid(r)
            if pid is None or pid in path_by_pid:
                continue
            rp = str(r.get("Path") or "")
            if rp and str(r.get("Name") or "").lower() == str(r.get("Process") or "").lower():
                path_by_pid[pid] = rp

        # command line first token may be the image path
        for pid, args in cmd_by_pid.items():
            if pid not in path_by_pid:
                m = re.match(r'\s*"([A-Za-z]:\\[^"]+\.exe)"|\s*([A-Za-z]:\\\S+\.exe)', args, re.IGNORECASE)
                if m:
                    path_by_pid[pid] = m.group(1) or m.group(2)

        # name lookup across sources
        name_by_pid: Dict[int, str] = {}
        for pid, r in scan_by_pid.items():
            name_by_pid[pid] = _proc_name(r)
        for r in pstree:
            pass
        for pid, nm, _d in tree_flat:
            name_by_pid.setdefault(pid, nm)
        for pid, r in ps_by_pid.items():
            name_by_pid[pid] = _proc_name(r) or name_by_pid.get(pid, "")
        for r in cmdline:
            pid = _pid(r)
            if pid is not None and pid not in name_by_pid and r.get("Process"):
                name_by_pid[pid] = str(r.get("Process"))

        parent_by_pid: Dict[int, int] = {}
        for src in (ps_by_pid, scan_by_pid):
            for pid, r in src.items():
                ppid = _to_int(r.get("PPID"), -1)
                if ppid >= 0:
                    parent_by_pid[pid] = ppid

        # root processes from the tree (for parent mapping robustness)
        def _walk_parents(rows: List[Dict[str, Any]], parent_pid: Optional[int]) -> None:
            for r in rows or []:
                if not isinstance(r, dict):
                    continue
                pid = _pid(r)
                if pid is not None and parent_pid is not None:
                    parent_by_pid.setdefault(pid, parent_pid)
                _walk_parents(r.get("__children") or [], pid)

        _walk_parents(pstree, None)

        all_pids = set(ps_by_pid) | set(scan_by_pid) | set(cmd_by_pid) | set(name_by_pid)
        if len(all_pids) > 6000:
            state["limitations"].append(f"Memory process table has {len(all_pids)} entries; analysis capped at 6000")
            all_pids = set(sorted(all_pids)[:6000])

        flagged = state["flagged_pids"]
        hidden_pids: List[int] = []
        emitted = 0
        suppressed = 0
        for pid in sorted(all_pids):
            name = name_by_pid.get(pid, "") or "unknown"
            low_name = name.lower()
            path = path_by_pid.get(pid, "")
            norm_path = _norm_winpath(path)
            cmdline_text = cmd_by_pid.get(pid, "")
            reasons: List[Dict[str, Any]] = []  # {text, severity, mitre}
            # 1) hidden / unlinked process
            if psscan and pslist and pid in scan_by_pid and pid not in ps_by_pid:
                scan_row = scan_by_pid[pid]
                if scan_row.get("ExitTime") in (None, ""):
                    reasons.append({
                        "text": "found by pool-tag scan (psscan) but absent from the active process list (pslist): "
                                "possible unlinked/hidden process",
                        "severity": "high", "mitre": ["T1014", "T1055"],
                    })
                    hidden_pids.append(pid)
                else:
                    reasons.append({
                        "text": f"terminated process object remembered in pool scan (ExitTime {scan_row.get('ExitTime')}) "
                                "and absent from the active list",
                        "severity": "low", "mitre": [],
                    })
            # 2) re-imaged process object (different creation times pslist vs psscan)
            if pid in ps_by_pid and pid in scan_by_pid:
                t1, t2 = ps_by_pid[pid].get("CreateTime"), scan_by_pid[pid].get("CreateTime")
                if t1 and t2 and str(t1)[:19] != str(t2)[:19]:
                    reasons.append({
                        "text": (f"pslist and psscan disagree on creation time ({t1} vs {t2}): process object may have "
                                 "been replaced / re-imaged (process hollowing or DKOM tampering)"),
                        "severity": "medium", "mitre": ["T1055.012"],
                    })
            # 3) masquerading system binary
            if path and low_name in disk_heuristics.SYSTEM_BINARY_LOCATIONS:
                m = disk_heuristics.masquerade_reasons(norm_path, low_name)
                if m:
                    reasons.append({"text": "; ".join(m), "severity": "high", "mitre": ["T1036.005"]})
            # 4) anomalous process name
            if name and name.lower() not in ("system", "registry", "memcompression", "secure system", "memory compression"):
                for reason in disk_heuristics.name_anomaly_reasons(name):
                    reasons.append({"text": reason, "severity": "medium", "mitre": ["T1036"]})
            # 5) image in user-writable directory
            if norm_path and _is_user_writable(norm_path) and _file_ext(norm_path) in ("exe", "scr", "com", "pif", "bat", "cmd", "ps1", "vbs", "js", "hta", "msi"):
                reasons.append({
                    "text": f"process image path is inside a user-writable directory ({path})",
                    "severity": "medium", "mitre": ["T1036", "T1204"],
                })
            # 6) suspicious command line patterns
            pat_hits: List[Dict[str, Any]] = []
            if cmdline_text:
                try:
                    pat_hits = disk_heuristics.detect_text_patterns(cmdline_text)
                except Exception:
                    pat_hits = []
                for hit in pat_hits:
                    reasons.append({
                        "text": f"command line matches '{hit['id']}' ({hit['description']}): excerpt ...{str(hit.get('excerpt', ''))[:160]}...",
                        "severity": str(hit.get("severity") or "medium"),
                        "mitre": list(hit.get("mitre") or []),
                    })
            # 7) parent-child anomalies
            ppid = parent_by_pid.get(pid)
            parent_name = (name_by_pid.get(ppid, "") if ppid is not None else "").lower()
            if low_name in CORE_PARENT_EXPECTATIONS and parent_name:
                expected = CORE_PARENT_EXPECTATIONS[low_name]
                if low_name == "csrss.exe" and parent_name not in ("smss.exe", "wininit.exe"):
                    pass
                elif parent_name not in expected:
                    reasons.append({
                        "text": (f"system binary {name} has unexpected parent '{parent_name or 'unknown'}' "
                                 f"(PID {ppid}); expected parent: {', '.join(sorted(expected))} — possible PPID spoofing "
                                 "or binary masquerading"),
                        "severity": "medium", "mitre": ["T1134.004", "T1036.005"],
                    })
            if parent_name in RISKY_PARENTS and low_name in RISKY_PARENTS[parent_name]:
                reasons.append({
                    "text": f"shell/script interpreter {name} spawned by {parent_name}",
                    "severity": "medium", "mitre": ["T1204", "T1059"],
                })
            if OFFICE_BROWSER_RE.match(parent_name) and low_name in SHELL_CHILDREN:
                reasons.append({
                    "text": f"shell/script interpreter {name} spawned by document/browser process {parent_name} "
                            "(possible exploitation or macro execution)",
                    "severity": "high", "mitre": ["T1204.002", "T1059"],
                })

            if not reasons:
                continue
            sev_rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            severity = max((r["severity"] for r in reasons), key=lambda s: sev_rank.get(s, 0))
            mitre: List[str] = []
            for r in reasons:
                for m in r.get("mitre") or []:
                    if m not in mitre:
                        mitre.append(m)
            # skip low-only findings unless the process is otherwise notable
            if severity == "low" and not any(r["severity"] in ("medium", "high", "critical") for r in reasons):
                continue
            flagged[pid] = {"name": name, "path": path, "cmdline": cmdline_text, "severity": severity,
                            "reasons": [r["text"] for r in reasons]}
            if emitted >= MAX_FINDINGS_PER_CATEGORY:
                suppressed += 1
                continue
            src_row = ps_by_pid.get(pid) or scan_by_pid.get(pid) or {}
            created = src_row.get("CreateTime")
            cmd_block = f"\nCommand line: {cmdline_text[:600]}" if cmdline_text else "\nCommand line: (not available)"
            prov = [self._provenance("windows.pslist", ps_res, {"pid": pid, "offset": src_row.get("Offset(V)")}),
                    self._provenance("windows.psscan", scan_res, {"pid": pid})]
            if cmdline_text:
                prov.append(self._provenance("windows.cmdline", cmd_res, {"pid": pid}))
            if path:
                prov.append(self._provenance("windows.pstree", tree_res, {"pid": pid, "image_path": path}))
            desc = (
                f"Process '{name}' (PID {pid}, PPID {ppid if ppid is not None else 'unknown'}) exhibits "
                f"{len(reasons)} suspicious characteristic(s) in the memory image:\n"
                + "\n".join(f"{i + 1}. {r['text']}" for i, r in enumerate(reasons))
                + f"\nImage path: {path or 'not available'}{cmd_block}\n"
                f"Process creation time (UTC): {created or 'not available'}. "
                "These are deterministic behavioural/structural indicators extracted from the memory image; they "
                "warrant validation against disk, network and malware analysis."
            )
            obs: List[Dict[str, Any]] = [{"kind": "process_name", "value": name}]
            if path:
                obs.append({"kind": "file_path", "value": path})
            obs.append({"kind": "filename", "value": name})
            for p in re.findall(r"[A-Za-z]:\\[^\s\"']+?\.(?:exe|dll|ps1|vbs|js|bat|cmd|hta|scr)", cmdline_text or "")[:3]:
                obs.append({"kind": "file_path", "value": p})
            iocs: List[Dict[str, Any]] = [{"type": "process_name", "value": name}]
            if path:
                iocs.append({"type": "file_path", "value": path})
            await self._flag(
                ctx, state, title=f"Suspicious process in memory: {name} (PID {pid})"[:280],
                description=desc, artifact_type="suspicious_process", severity=severity,
                confidence="medium" if severity != "high" else "medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id,
                file_path=path or None, timestamp=created, mitre=mitre[:12], iocs=iocs,
                observables=obs, supporting_evidence=prov + [
                    {"type": "process_record", "pid": pid, "ppid": ppid, "name": name, "path": path,
                     "cmdline": cmdline_text[:1200], "create_time": created, "reasons": reasons,
                     "parent_name": parent_name},
                ],
                dedupe_key=f"mem-proc:{ev_id}:{pid}:{low_name}",
            )
            emitted += 1
        if suppressed:
            state["limitations"].append(f"{suppressed} suspicious process finding(s) suppressed after cap "
                                        f"{MAX_FINDINGS_PER_CATEGORY}")

        # ---- process inventory overview (confirmed observation) ----
        ps_count, scan_count = len(ps_by_pid), len(scan_by_pid)
        exited = sum(1 for r in pslist if r.get("ExitTime") not in (None, ""))
        # compact tree rendering (top 3 levels, limited lines)
        tree_lines: List[str] = []

        def _render(rows: List[Dict[str, Any]], depth: int = 0) -> None:
            for r in rows or []:
                if len(tree_lines) >= 60 or depth > 4:
                    return
                if not isinstance(r, dict):
                    continue
                nm = _proc_name(r)
                tree_lines.append("  " * depth + f"{nm} (PID {_pid(r)})")
                _render(r.get("__children") or [], depth + 1)

        _render(pstree)
        desc = (
            f"Volatility process inventory for {ev['original_filename']} ({ev_id}): pslist={ps_count} processes, "
            f"psscan={scan_count} process objects, cmdline rows={len(cmd_by_pid)}, pstree nodes={len(tree_flat)}, "
            f"processes with ExitTime set in pslist={exited}, hidden/unlinked candidates (psscan-only, not exited)="
            f"{len(hidden_pids)}, suspicious processes flagged={len(flagged)}.\n"
            + ("Process tree (truncated):\n" + "\n".join(tree_lines[:60]) if tree_lines else "Process tree: not available (pstree plugin did not return data).")
            + f"\nProvenance: Volatility 3 {state['adapter'].version}; plugins cached flags: "
              f"pslist={bool(ps_res.get('cached'))}, psscan={bool(scan_res.get('cached'))}, "
              f"pstree={bool(tree_res.get('cached'))}, cmdline={bool(cmd_res.get('cached'))}."
        )
        await self._emit(
            ctx, state, title=f"Memory process inventory: {ps_count} processes"[:280],
            description=desc, artifact_type="memory_process_inventory", severity="info", confidence="high",
            classification=Classification.CONFIRMED_OBSERVATION.value,
            tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id,
            supporting_evidence=[
                self._provenance("windows.pslist", ps_res), self._provenance("windows.psscan", scan_res),
                self._provenance("windows.pstree", tree_res), self._provenance("windows.cmdline", cmd_res),
                {"type": "process_inventory", "pslist_count": ps_count, "psscan_count": scan_count,
                 "hidden_candidates": hidden_pids[:50], "flagged_pids": sorted(flagged)[:100],
                 "exited_processes": exited},
            ],
            dedupe_key=f"mem-process-inventory:{ev_id}",
        )
        await self.progress(ctx, "processes", f"Analysed {len(all_pids)} processes; {len(flagged)} flagged", pct)

    # ------------------------------------------------------------------ #
    # DLLs
    # ------------------------------------------------------------------ #
    async def _analyze_dlls(self, ctx: AgentContext, state: Dict[str, Any],
                            pct: float, span: float) -> None:
        ev = state["evidence"]
        ev_id = ev["evidence_id"]
        rows, res = self._rows(state, "windows.dlllist")
        if not rows:
            return
        groups: Dict[Tuple[int, str, str], Dict[str, Any]] = {}
        for r in rows:
            pid = _pid(r)
            rp = str(r.get("Path") or "")
            if pid is None or not rp:
                continue
            norm = _norm_winpath(rp)
            if not _is_user_writable(norm):
                continue
            ext = _file_ext(norm)
            if ext not in ("dll", "exe", "ocx", "cpl", "drv", "sys"):
                continue
            name = str(r.get("Name") or norm.rsplit("/", 1)[-1])
            proc = str(r.get("Process") or "")
            key = (pid, proc.lower(), norm)
            g = groups.setdefault(key, {"pid": pid, "process": proc, "path": rp, "name": name,
                                        "first_load": r.get("LoadTime"), "count": 0, "size": r.get("Size")})
            g["count"] += 1
            if r.get("LoadTime") and (not g["first_load"] or str(r["LoadTime"]) < str(g["first_load"])):
                g["first_load"] = r["LoadTime"]
        by_proc: Dict[Tuple[int, str], List[Dict[str, Any]]] = defaultdict(list)
        for g in groups.values():
            by_proc[(g["pid"], g["process"].lower())].append(g)
        emitted = 0
        for (pid, _proc_low), items in sorted(by_proc.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:MAX_DLL_GROUPS]:
            proc = items[0]["process"]
            flagged = state["flagged_pids"].get(pid)
            sev = "high" if flagged and flagged.get("severity") == "high" else "medium"
            sample = sorted(items, key=lambda g: g["path"])[:12]
            desc = (
                f"{len(items)} module(s) loaded into process '{proc}' (PID {pid}) were loaded from a user-writable "
                "directory, which is a common DLL-hijacking / sideloading / userland-injection pattern "
                "(also seen with legitimate per-user software):\n"
                + "\n".join(f"- {g['name']}: {g['path']} (LoadTime {g['first_load'] or 'unknown'}, size {g['size'] or 'unknown'})"
                            for g in sample)
                + (f"\n... and {len(items) - len(sample)} more." if len(items) > len(sample) else "")
                + ("\nThe owning process is independently flagged as suspicious in the process analysis." if flagged else "")
                + "\nThis is a heuristic indicator; verify module signatures and origin."
            )
            obs = [{"kind": "file_path", "value": g["path"]} for g in sample[:8]] + \
                  [{"kind": "filename", "value": g["name"]} for g in sample[:4]] + \
                  [{"kind": "process_name", "value": proc}]
            await self._emit(
                ctx, state, title=f"DLLs loaded from user-writable paths by {proc} (PID {pid}, {len(items)} modules)"[:280],
                description=desc, artifact_type="suspicious_dll_load", severity=sev, confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id,
                file_path=sample[0]["path"], timestamp=min((g["first_load"] for g in items if g["first_load"]), default=None),
                mitre=["T1574.002", "T1574.001"],
                iocs=[{"type": "file_path", "value": g["path"]} for g in sample[:8]],
                observables=obs,
                supporting_evidence=[self._provenance("windows.dlllist", res, {"pid": pid, "process": proc}),
                                     {"type": "module_list", "pid": pid, "process": proc,
                                      "modules": [{"name": g["name"], "path": g["path"], "load_time": g["first_load"],
                                                   "size": g["size"]} for g in sample]}],
                dedupe_key=f"mem-dll:{ev_id}:{pid}:{_proc_low}",
            )
            emitted += 1
        state["dll_summary"] = {"rows": len(rows), "user_writable_group_count": len(groups),
                                "process_groups_flagged": emitted}
        await self.progress(ctx, "dlls", f"DLL analysis: {len(rows)} rows, {len(groups)} user-writable module(s)", pct)

    # ------------------------------------------------------------------ #
    # network (netscan)
    # ------------------------------------------------------------------ #
    async def _analyze_network(self, ctx: AgentContext, state: Dict[str, Any],
                               pct: float, span: float) -> None:
        ev = state["evidence"]
        ev_id = ev["evidence_id"]
        rows, res = self._rows(state, "windows.netscan")
        if not rows:
            state["net_summary"] = {"rows": 0}
            return
        flagged = state["flagged_pids"]
        external_groups: Dict[Tuple[int, str], Dict[str, Any]] = {}
        suspicious_emitted = 0
        listen_emitted = 0
        for r in rows:
            pid = _to_int(r.get("PID"), 0)
            owner = str(r.get("Owner") or "unknown")
            proto = str(r.get("Proto") or "")
            local = str(r.get("LocalAddr") or "")
            lport = _to_int(r.get("LocalPort"), 0)
            foreign = str(r.get("ForeignAddr") or "")
            fport = _to_int(r.get("ForeignPort"), 0)
            nstate = str(r.get("State") or "")
            created = r.get("Created")
            is_listen = nstate.upper() == "LISTENING" or (foreign in ("0.0.0.0", "::", "*") and fport == 0 and "UDP" not in proto.upper())
            if is_listen:
                if (pid in flagged or lport in SUSPICIOUS_LISTEN_PORTS or lport in NET_SUSPICIOUS_PORTS) and listen_emitted < MAX_FINDINGS_PER_CATEGORY:
                    why = []
                    if pid in flagged:
                        why.append("the owning process is independently flagged as suspicious")
                    if lport in SUSPICIOUS_LISTEN_PORTS or lport in NET_SUSPICIOUS_PORTS:
                        why.append(f"the listening port {lport} is on the unusual-port watch list")
                    await self._emit(
                        ctx, state, title=f"Memory: suspicious process listening on {local}:{lport}/{proto} ({owner}, PID {pid})"[:280],
                        description=(f"Volatility netscan reports {owner} (PID {pid}) listening on {local}:{lport} "
                                     f"({proto}, state {nstate}) at {created or 'an unknown time'}. "
                                     + "; ".join(why) + ". A listening socket bound to a wildcard/public interface exposes "
                                     "the service on the network; validate whether the listener is expected."),
                        artifact_type="memory_listening_port", severity="high" if pid in flagged else "medium",
                        confidence="medium", classification=Classification.SUSPICIOUS_INDICATOR.value,
                        tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id, timestamp=created,
                        mitre=["T1571"], iocs=[{"type": "process_name", "value": owner}] +
                              ([{"type": "ip", "value": local}] if is_public_ip(local) else []),
                        observables=[{"kind": "process_name", "value": owner}] +
                                    ([{"kind": "ip", "value": local}] if normalize_ip(local) else []) +
                                    [{"kind": "filename", "value": owner}],
                        supporting_evidence=[self._provenance("windows.netscan", res, {"pid": pid}),
                                             {"type": "socket", "pid": pid, "owner": owner, "proto": proto,
                                              "local_addr": local, "local_port": lport, "state": nstate,
                                              "created": created}],
                        dedupe_key=f"mem-listen:{ev_id}:{pid}:{lport}:{proto}",
                    )
                    listen_emitted += 1
                continue
            if not is_public_ip(foreign):
                continue
            g = external_groups.setdefault((pid, owner), {"endpoints": {}, "pid": pid, "owner": owner,
                                                          "first": created, "suspicious_ports": set()})
            ep = (foreign, fport, proto, nstate)
            g["endpoints"].setdefault(ep, {"count": 0, "first": created, "last": created})
            g["endpoints"][ep]["count"] += 1
            if created and (not g["first"] or str(created) < str(g["first"])):
                g["first"] = created
            if fport in NET_SUSPICIOUS_PORTS:
                g["suspicious_ports"].add(fport)
            sev_meta = NET_SUSPICIOUS_PORTS.get(fport)
            pid_flagged = pid in flagged
            if (sev_meta or pid_flagged) and suspicious_emitted < MAX_FINDINGS_PER_CATEGORY * 2:
                meta_sev = sev_meta[0] if sev_meta else "medium"
                sev = "high" if (sev_meta and sev_meta[0] == "high") or (pid_flagged and flagged[pid].get("severity") == "high") else meta_sev
                reasons = []
                if sev_meta:
                    reasons.append(f"destination port {fport} is on the unusual-port watch list ({sev_meta[1]})")
                if pid_flagged:
                    reasons.append(f"owning process {owner} (PID {pid}) is flagged as suspicious: "
                                   + "; ".join(flagged[pid]["reasons"][:2]))
                ep_key = (pid, owner, foreign, fport, proto)
                await self._emit(
                    ctx, state, title=f"Memory: {owner} (PID {pid}) connected to external endpoint {foreign}:{fport}/{proto}"[:280],
                    description=(f"Volatility netscan reports a {proto} socket owned by {owner} (PID {pid}) "
                                 f"from {local}:{lport} to public address {foreign}:{fport} (state {nstate}), "
                                 f"created {created or 'at an unknown time'}. Reason flagged: {'; '.join(reasons)}. "
                                 "The endpoint address is not judged malicious on its own; correlate with network "
                                 "telemetry and the owning process analysis."),
                    artifact_type="suspicious_network_connection", severity=sev, confidence="medium",
                    classification=Classification.SUSPICIOUS_INDICATOR.value,
                    tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id, timestamp=created,
                    mitre=["T1071", "T1571"], iocs=[{"type": "ip", "value": foreign}],
                    observables=[{"kind": "ip", "value": foreign}, {"kind": "process_name", "value": owner},
                                 {"kind": "filename", "value": owner}],
                    supporting_evidence=[self._provenance("windows.netscan", res, {"pid": pid}),
                                         {"type": "socket", "pid": pid, "owner": owner, "proto": proto,
                                          "local_addr": local, "local_port": lport, "foreign_addr": foreign,
                                          "foreign_port": fport, "state": nstate, "created": created,
                                          "reasons": reasons}],
                    dedupe_key=f"mem-net-susp:{ev_id}:{pid}:{owner.lower()}:{foreign}:{fport}:{proto}",
                )
                suspicious_emitted += 1

        # aggregated external connections per process (ensures observables exist for correlation)
        emitted = 0
        for (pid, owner), g in sorted(external_groups.items(), key=lambda kv: (-len(kv[1]["endpoints"]), kv[0]))[:MAX_NET_PROCESS_GROUPS]:
            eps = sorted(g["endpoints"].items(), key=lambda kv: (-kv[1]["count"], kv[0]))
            ips = sorted({ep[0] for ep, _ in eps})
            nonstandard = sorted({ep[1] for ep, _ in eps if ep[1] not in STANDARD_EGRESS_PORTS})
            flagged_proc = pid in flagged
            if flagged_proc or g["suspicious_ports"]:
                sev = "high"
            elif nonstandard:
                sev = "medium"
            else:
                sev = "low"
            desc = (
                f"Process {owner} (PID {pid}) owned {sum(v['count'] for _, v in eps)} socket(s) to "
                f"{len(eps)} distinct public endpoint(s) in the memory image. Endpoints (foreign:port/proto state, count):\n"
                + "\n".join(f"- {ep[0]}:{ep[1]}/{ep[2]} {ep[3]} x{v['count']} (first created {v['first'] or 'unknown'})"
                            for ep, v in eps[:15])
                + (f"\n... and {len(eps) - 15} more endpoint(s)." if len(eps) > 15 else "")
                + "\nNon-standard destination ports: " + (", ".join(str(p) for p in nonstandard[:20]) or "none") + ". "
                + ("The owning process is independently flagged as suspicious. " if flagged_proc else "")
                + "These are confirmed socket records extracted from the memory image; whether the traffic is benign or "
                  "malicious is not asserted — public IPs are not labelled malicious without evidence."
            )
            obs = [{"kind": "ip", "value": ip} for ip in ips[:20]] + [
                {"kind": "process_name", "value": owner}, {"kind": "filename", "value": owner}]
            all_ips_public = [ip for ip in ips if is_public_ip(ip)]
            await self._emit(
                ctx, state, title=f"Memory: external network connections of {owner} (PID {pid})"[:280],
                description=desc, artifact_type="memory_network_connections",
                severity=sev, confidence="high" if sev == "low" else "medium",
                classification=(Classification.CONFIRMED_OBSERVATION.value if sev == "low"
                                else Classification.SUSPICIOUS_INDICATOR.value),
                tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id, timestamp=g["first"],
                mitre=["T1071"] if sev != "low" else [],
                iocs=[{"type": "ip", "value": ip} for ip in all_ips_public[:20]],
                observables=obs,
                supporting_evidence=[self._provenance("windows.netscan", res, {"pid": pid, "owner": owner}),
                                     {"type": "external_endpoints", "pid": pid, "owner": owner,
                                      "nonstandard_ports": nonstandard,
                                      "endpoints": [{"foreign_addr": ep[0], "foreign_port": ep[1], "proto": ep[2],
                                                     "state": ep[3], "count": v["count"], "first_created": v["first"]}
                                                    for ep, v in eps[:30]]}],
                dedupe_key=f"mem-net-proc:{ev_id}:{pid}:{owner.lower()}",
            )
            emitted += 1
        state["net_summary"] = {"rows": len(rows), "processes_with_external_connections": len(external_groups),
                                "aggregate_findings": emitted, "suspicious_endpoint_findings": suspicious_emitted}
        await self.progress(ctx, "network", f"Network analysis: {len(external_groups)} process(es) with external sockets",
                            pct)

    # ------------------------------------------------------------------ #
    # handles
    # ------------------------------------------------------------------ #
    async def _analyze_handles(self, ctx: AgentContext, state: Dict[str, Any],
                               pct: float, span: float) -> None:
        ev = state["evidence"]
        ev_id = ev["evidence_id"]
        rows, res = self._rows(state, "windows.handles")
        if not rows:
            state["handle_summary"] = {"rows": 0}
            return
        flagged = state["flagged_pids"]
        truncated = False
        if len(rows) > 600000:
            rows = rows[:600000]
            truncated = True
            state["limitations"].append("windows.handles returned >600000 rows; analysis limited to the first 600000")
        type_counts: Counter = Counter()
        lsass_groups: Dict[Tuple[int, str], Dict[str, Any]] = {}
        file_groups: Dict[Tuple[int, str, str], Dict[str, Any]] = {}
        mutexes: Dict[str, None] = {}
        pipe_count = 0
        CORE = {"lsass.exe", "wininit.exe", "services.exe", "smss.exe", "csrss.exe", "msmpeng.exe",
                "mssense.exe", "securityhealthservice.exe", "senseir.exe", "wmiprvse.exe"}
        for r in rows:
            htype = str(r.get("Type") or "")
            type_counts[htype] += 1
            name = str(r.get("Name") or "")
            if not name:
                continue
            pid = _to_int(r.get("PID"), 0)
            proc = str(r.get("Process") or "unknown")
            access = r.get("GrantedAccess")
            if htype == "Process" and _LSASS_RE.search(name):
                if proc.lower() in CORE:
                    continue
                try:
                    access_i = int(access)
                except (TypeError, ValueError):
                    access_i = 0
                g = lsass_groups.setdefault((pid, proc.lower()), {"pid": pid, "process": proc, "handles": 0,
                                                                   "masks": set(), "target": name})
                g["handles"] += 1
                g["masks"].add(access_i)
            elif htype == "File" and _EXEC_NAME_RE.match(name):
                norm = _norm_winpath(name)
                if _is_user_writable(norm) and _file_ext(norm) in SUSPICIOUS_FILE_EXTS:
                    key = (pid, proc.lower(), norm)
                    g = file_groups.setdefault(key, {"pid": pid, "process": proc, "path": name, "count": 0})
                    g["count"] += 1
            elif htype == "Mutant":
                short = _BASENAMED_RE.sub("", name).lstrip("\\").strip()
                if short and len(short) <= 128:
                    mutexes.setdefault(short, None)
            elif htype == "NamedPipe":
                pipe_count += 1

        # lsass access findings
        for (pid, _pl), g in sorted(lsass_groups.items())[:MAX_HANDLE_FINDINGS]:
            masks = ", ".join(hex(m) for m in sorted(g["masks"])[:6])
            proc_flagged = pid in flagged
            sev = "high" if proc_flagged else "medium"
            await self._emit(
                ctx, state, title=f"Non-system process holds handle(s) to lsass.exe: {g['process']} (PID {pid})"[:280],
                description=(f"Process '{g['process']}' (PID {pid}) holds {g['handles']} open handle(s) to the LSASS "
                             f"process (target handle name '{g['target']}', granted access masks {masks}). LSASS stores "
                             "credential material; non-system processes opening it with read/VM access masks are a classic "
                             "credential-dumping indicator (e.g. Mimikatz, ProcDump, comsvcs MiniDump). Some security/EDR "
                             "products legitimately open LSASS handles, but their processes are excluded only if named "
                             f"as core system binaries; '{g['process']}' is not one of the excluded names."
                             + (" The process is independently flagged as suspicious in the process analysis." if proc_flagged else "")),
                artifact_type="lsass_handle_access", severity=sev, confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id,
                mitre=["T1003.001", "T1055"],
                iocs=[{"type": "process_name", "value": g["process"]}],
                observables=[{"kind": "process_name", "value": g["process"]}, {"kind": "filename", "value": g["process"]}],
                supporting_evidence=[self._provenance("windows.handles", res, {"pid": pid}),
                                     {"type": "handle_access", "pid": pid, "process": g["process"],
                                      "target": g["target"], "handle_count": g["handles"],
                                      "granted_access_masks": [hex(m) for m in sorted(g["masks"])[:10]]}],
                dedupe_key=f"mem-lsass-handle:{ev_id}:{pid}:{_pl}",
            )
        # suspicious file handles
        emitted = 0
        for (pid, _pl, _norm), g in sorted(file_groups.items(), key=lambda kv: (-kv[1]["count"], kv[0]))[:MAX_HANDLE_FINDINGS]:
            proc_flagged = pid in flagged
            await self._emit(
                ctx, state, title=f"Process holds open handle to executable/script in user-writable path: {g['process']} (PID {pid})"[:280],
                description=(f"Process '{g['process']}' (PID {pid}) has {g['count']} open file handle(s) to "
                             f"'{g['path']}', which is an executable/script file in a user-writable directory. "
                             "An open handle indicates the process was interacting with the file while the memory "
                             "image was captured."
                             + (" The process is independently flagged as suspicious." if proc_flagged else "")),
                artifact_type="suspicious_file_handle", severity="medium", confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id, file_path=g["path"],
                mitre=["T1105"], iocs=[{"type": "file_path", "value": g["path"]}],
                observables=[{"kind": "file_path", "value": g["path"]},
                             {"kind": "filename", "value": g["path"].rsplit("\\", 1)[-1]},
                             {"kind": "process_name", "value": g["process"]}],
                supporting_evidence=[self._provenance("windows.handles", res, {"pid": pid}),
                                     {"type": "file_handle", "pid": pid, "process": g["process"],
                                      "path": g["path"], "handle_count": g["count"]}],
                dedupe_key=f"mem-file-handle:{ev_id}:{pid}:{_pl}:{stable_hash(_norm, length=10)}",
            )
            emitted += 1
        # kernel object inventory (mutants -> mutex observables for correlation)
        mutex_names = sorted(mutexes.keys())[:MAX_MUTEX_OBSERVABLES]
        if mutex_names:
            await self._emit(
                ctx, state, title=f"Named mutant (mutex) handles observed in memory ({len(mutexes)} unique)"[:280],
                description=(f"windows.handles lists {len(mutexes)} unique named mutant (mutex) objects held by processes "
                             f"in the memory image; {len(mutex_names)} are recorded as observables so they can be matched "
                             "against mutex names found during static malware analysis. Mutex names are listed in the "
                             "supporting evidence. Presence of a named mutex is a confirmed observation; it is only "
                             "suspicious in combination with other evidence.\nSample: " + ", ".join(mutex_names[:25])[:1200]),
                artifact_type="kernel_object_inventory", severity="info", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value,
                tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id,
                observables=[{"kind": "mutex", "value": m, "context": {"source": "windows.handles mutant"}} for m in mutex_names],
                supporting_evidence=[self._provenance("windows.handles", res),
                                     {"type": "handle_type_counts", "counts": dict(type_counts.most_common(15)),
                                      "unique_mutants": len(mutexes), "named_pipe_handles": pipe_count,
                                      "mutant_names": mutex_names}],
                dedupe_key=f"mem-kernel-objects:{ev_id}",
            )
        state["handle_summary"] = {"rows": len(rows), "truncated": truncated,
                                   "type_counts": dict(type_counts.most_common(12)), "lsass_groups": len(lsass_groups),
                                   "file_handle_groups": len(file_groups), "unique_mutants": len(mutexes)}
        await self.progress(ctx, "handles", f"Handle analysis: {len(rows)} handle rows", pct)

    # ------------------------------------------------------------------ #
    # malfind (+ dump)
    # ------------------------------------------------------------------ #
    async def _analyze_malfind(self, ctx: AgentContext, state: Dict[str, Any],
                               pct: float, span: float) -> None:
        ev = state["evidence"]
        ev_id = ev["evidence_id"]
        rows, res = self._rows(state, "windows.malfind")
        state["malfind_summary"] = {"rows": len(rows), "dumped": 0, "candidates": 0}
        if not rows:
            return
        adapter: VolatilityAdapter = state["adapter"]
        dumped_by_pid: Dict[int, List[Tuple[int, int, Path]]] = defaultdict(list)
        dump_error: Optional[str] = None
        if adapter.plugin_availability.get("windows.malfind", False) and ctx.settings.memory_dump_enabled:
            dump_dir = state["work_dir"] / "malfind_dump"
            await self.progress(ctx, "malfind_dump", "Dumping malfind regions with Volatility (windows.malfind --dump)",
                                pct, evidence_id=ev_id)
            try:
                dump_res = await asyncio.to_thread(
                    adapter.run_plugin, "windows.malfind", float(ctx.settings.memory_plugin_timeout_seconds),
                    False, ["--dump"], dump_dir, "", False,
                )
                if not dump_res.get("ok"):
                    dump_error = str(dump_res.get("error") or "dump run failed")[:300]
                for fp in dump_res.get("dumped_files") or []:
                    m = _MALFIND_NUM_RE.search(Path(fp).name)
                    if m:
                        dumped_by_pid[int(m.group(1))].append((int(m.group(2), 16), int(m.group(3), 16), Path(fp)))
            except Exception as exc:
                dump_error = f"{type(exc).__name__}: {str(exc)[:200]}"
            if dump_error:
                state["limitations"].append(f"windows.malfind --dump failed: {dump_error}")
            state["malfind_dump_error"] = dump_error

        max_bytes = int(ctx.settings.max_extract_mb) * 1024 * 1024
        emitted = 0
        for r in rows[:MAX_MALFIND_FINDINGS]:
            ctx.raise_if_cancelled()
            pid = _to_int(r.get("PID"), 0)
            proc = str(r.get("Process") or "unknown")
            start_raw = r.get("Start VPN") if r.get("Start VPN") is not None else r.get("StartVPN")
            end_raw = r.get("End VPN") if r.get("End VPN") is not None else r.get("EndVPN")
            try:
                start = int(str(start_raw), 0) if start_raw is not None else 0
            except ValueError:
                start = 0
            try:
                end = int(str(end_raw), 0) if end_raw is not None else 0
            except ValueError:
                end = 0
            protection = str(r.get("Protection") or "")
            tag = str(r.get("Tag") or "")
            hexdump = str(r.get("Hexdump") or "")
            disasm = str(r.get("Disasm") or "")
            size = max(0, end - start) if end and start else 0
            dumped_path: Optional[Path] = None
            for d_start, _d_end, p in dumped_by_pid.get(pid, []):
                if d_start == start or dumped_path is None:
                    dumped_path = p
                if d_start == start:
                    break
            sha256 = sha1 = md5 = None
            relpath = None
            candidate = None
            dump_note = ""
            if dumped_path is not None and dumped_path.is_file():
                try:
                    data = await asyncio.to_thread(dumped_path.read_bytes)
                except OSError as exc:
                    data = b""
                    dump_note = f" Dumped region file could not be read: {exc}."
                if data and len(data) > max_bytes:
                    dump_note = (f" Dumped region is {len(data)} bytes, above the configured extraction limit "
                                 f"({max_bytes // (1024 * 1024)} MB); it was not stored as a candidate.")
                    data = b""
                if data:
                    sha256 = hashlib.sha256(data).hexdigest()
                    sha1 = hashlib.sha1(data).hexdigest()
                    md5 = hashlib.md5(data).hexdigest()
                    fname = f"malfind_pid{pid}_{start:x}.dmp"
                    try:
                        copy = await asyncio.to_thread(
                            ctx.evidence.save_analysis_copy, ctx.investigation_id, data, fname,
                            "memory_region", f"memory_agent:malfind:pid={pid}", ev_id,
                            {"pid": pid, "process": proc, "vpn_start": hex(start), "vpn_end": hex(end),
                             "protection": protection, "tag": tag, "plugin": "windows.malfind --dump",
                             "evidence_sha256": ev["sha256"]},
                        )
                        relpath = copy["analysis_copy_relpath"]
                        candidate = {
                            "filename": fname, "sha256": sha256, "size_bytes": copy["size_bytes"],
                            "analysis_copy_relpath": relpath, "artifact_type": "memory_region",
                            "description": (f"Injected memory region from process {proc} (PID {pid}, VPN {hex(start)}-{hex(end)}, "
                                            f"protection {protection or 'unknown'}) dumped by Volatility windows.malfind --dump"),
                            "severity": "high", "confidence": "medium",
                            "source_refs": [{"plugin": "windows.malfind --dump", "pid": pid, "process": proc,
                                             "vpn_start": hex(start), "vpn_end": hex(end), "protection": protection,
                                             "tag": tag, "size_bytes": len(data), "sha256": sha256, "sha1": sha1,
                                             "md5": md5, "evidence_sha256": ev["sha256"],
                                             "bytes_preview_hex": data[:32].hex()}],
                        }
                        state["candidates"] += 1
                        state["malfind_summary"]["dumped"] += 1
                        state["malfind_summary"]["candidates"] += 1
                    except Exception as exc:
                        dump_note = f" Dumped region could not be stored as analysis copy: {type(exc).__name__}: {str(exc)[:120]}."
                        state["limitations"].append(f"malfind region pid={pid} start={hex(start)} not stored: {exc}")
            elif dump_error:
                dump_note = " The region bytes could not be dumped (see limitation for windows.malfind --dump)."
            magic = _magic_kind(bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", hexdump)[:32]) if hexdump else b"")
            desc = (
                f"Volatility windows.malfind flagged a memory region in process '{proc}' (PID {pid}) as potentially "
                f"containing injected code: VPN {hex(start)}-{hex(end)} ({size} bytes), protection {protection or 'unknown'}, "
                f"VAD tag {tag or 'unknown'}. Region start bytes: {magic}. "
                + (f"Hexdump preview: {hexdump[:200].replace(chr(10), ' ').replace(chr(13), ' ')}. " if hexdump else "")
                + ("The region bytes were dumped and stored as a read-only analysis copy"
                   + (f" (SHA-256 {sha256}), published as a malware candidate for static analysis." if sha256 else ".")
                   if dumped_path else "")
                + dump_note
                + " malfind is a heuristic: JIT engines, AV/EDR hooks and unpacked installers can produce similar "
                  "regions. The finding is therefore a suspicious indicator to be validated by static analysis of the "
                  "dumped bytes and correlation with other evidence."
            )
            obs = [{"kind": "process_name", "value": proc}, {"kind": "filename", "value": proc}]
            iocs: List[Dict[str, Any]] = [{"type": "process_name", "value": proc}]
            if sha256:
                iocs += [{"type": "sha256", "value": sha256}, {"type": "md5", "value": md5}, {"type": "sha1", "value": sha1}]
            f = await self._flag(
                ctx, state, title=f"Injected code region (malfind): {proc} (PID {pid}) at VPN {hex(start)}"[:280],
                description=desc, artifact_type="memory_injection", severity="high",
                confidence="medium" if not sha256 else "high",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id, timestamp=None,
                sha256=sha256, mitre=["T1055"] + (["T1055.002"] if magic.startswith("MZ") else []),
                iocs=iocs, observables=obs, candidate=candidate,
                supporting_evidence=[self._provenance("windows.malfind", res, {"pid": pid, "process": proc}),
                                     {"type": "malfind_region", "pid": pid, "process": proc, "vpn_start": hex(start),
                                      "vpn_end": hex(end), "size": size, "protection": protection, "tag": tag,
                                      "hexdump_preview": hexdump[:400], "disasm_preview": disasm[:400],
                                      "dumped_sha256": sha256, "analysis_copy": relpath,
                                      "bytes_preview_hex": (bytes.fromhex(re.sub(r"[^0-9a-fA-F]", "", hexdump)[:32]).hex() if hexdump else None)}],
                dedupe_key=f"mem-malfind:{ev_id}:{pid}:{hex(start)}:{hex(end)}",
            )
            if f is not None:
                emitted += 1
        if len(rows) > MAX_MALFIND_FINDINGS:
            state["limitations"].append(f"{len(rows) - MAX_MALFIND_FINDINGS} additional malfind region(s) not reported individually")
        state["malfind_summary"]["findings"] = emitted
        await self.progress(ctx, "malfind", f"malfind: {len(rows)} region(s), {state['malfind_summary']['dumped']} dumped",
                            pct)

    # ------------------------------------------------------------------ #
    # dumpfiles (cached file contents of flagged processes)
    # ------------------------------------------------------------------ #
    async def _analyze_dumpfiles(self, ctx: AgentContext, state: Dict[str, Any],
                                 pct: float, span: float) -> None:
        ev = state["evidence"]
        ev_id = ev["evidence_id"]
        adapter: VolatilityAdapter = state["adapter"]
        flagged = state["flagged_pids"]
        state["dumpfiles_summary"] = {"pids": [], "files": 0, "candidates": 0}
        if not flagged or not ctx.settings.memory_dump_enabled:
            return
        if not adapter.plugin_availability.get("windows.dumpfiles", False):
            return
        max_bytes = int(ctx.settings.max_extract_mb) * 1024 * 1024
        targets = sorted(flagged.items(), key=lambda kv: (-{"critical": 4, "high": 3, "medium": 2, "low": 1}.get(kv[1].get("severity", ""), 0), kv[0]))[:MAX_DUMPFILES_PIDS]
        for pid, info in targets:
            ctx.raise_if_cancelled()
            proc = info.get("name") or "unknown"
            out_dir = state["work_dir"] / f"dumpfiles_{pid}"
            await self.progress(ctx, "dumpfiles", f"Dumping cached file contents for flagged process {proc} (PID {pid})",
                                pct, evidence_id=ev_id)
            try:
                df_res = await asyncio.to_thread(
                    adapter.run_plugin, "windows.dumpfiles", float(ctx.settings.memory_dump_timeout_seconds),
                    False, ["--pid", str(pid)], out_dir, f"dumpfiles_{pid}", False,
                )
            except Exception as exc:
                state["limitations"].append(f"windows.dumpfiles for PID {pid} failed: {type(exc).__name__}: {exc}")
                continue
            if not df_res.get("ok"):
                err = str(df_res.get("error") or "unknown error")[:240]
                state["limitations"].append(f"windows.dumpfiles for PID {pid} did not complete: {err}")
                await self._emit(
                    ctx, state, title=f"Volatility windows.dumpfiles did not complete for PID {pid} ({proc})"[:280],
                    description=(f"Dumping cached file contents for flagged process '{proc}' (PID {pid}) failed: {err}. "
                                 "The process remains flagged; no file artifacts were extracted from it."),
                    artifact_type="tool_limitation", severity="low", confidence="high",
                    classification=Classification.CONFIRMED_OBSERVATION.value,
                    tool=f"Volatility 3 ({adapter.version})", evidence_id=ev_id,
                    dedupe_key=f"mem-dumpfiles-fail:{ev_id}:{pid}",
                )
                continue
            state["dumpfiles_summary"]["pids"].append(pid)
            files = [Path(p) for p in (df_res.get("dumped_files") or []) if Path(p).is_file()]
            kept = 0
            for fp in sorted(files, key=lambda p: p.stat().st_size, reverse=True):
                if kept >= MAX_DUMPFILES_PER_PID or ctx.cancelled():
                    break
                size = fp.stat().st_size
                if size < 16 or size > max_bytes:
                    continue
                try:
                    data = await asyncio.to_thread(fp.read_bytes)
                except OSError:
                    continue
                # only keep executable/script-like or PE artifacts
                is_pe = data[:2] == b"MZ"
                is_script = False
                if not is_pe and size < 2 * 1024 * 1024:
                    head = data[:4096].decode("utf-8", errors="ignore").strip().lower()
                    is_script = head.startswith(("#!", "powershell", "<script", "function ", "var ", "param(", "@echo", "rem ", "wscript", "dim ", "set ", "#include"))
                if not (is_pe or is_script):
                    continue
                sha256 = hashlib.sha256(data).hexdigest()
                sha1 = hashlib.sha1(data).hexdigest()
                md5 = hashlib.md5(data).hexdigest()
                # Derive a safe display filename from the vol dump file name (pid.<pid>.<off|addr>.<name>)
                vol_name = fp.name
                m = re.match(r"^pid\.\d+\.[^.]+\.(.+?)(?:\.img|\.dat|\.vacb|\.pe)?$", vol_name)
                disp = (m.group(1) if m else vol_name)[:120]
                if not disp or disp.startswith("."):
                    disp = f"dumpfiles_pid{pid}_{sha256[:8]}.bin"
                ftype = "PE executable (MZ header)" if is_pe else "script/text"
                try:
                    copy = await asyncio.to_thread(
                        ctx.evidence.save_analysis_copy, ctx.investigation_id, data, disp,
                        "memory_file", f"memory_agent:dumpfiles:pid={pid}", ev_id,
                        {"pid": pid, "process": proc, "vol_dump_name": vol_name, "plugin": "windows.dumpfiles --pid",
                         "evidence_sha256": ev["sha256"]},
                    )
                except Exception as exc:
                    state["limitations"].append(f"dumpfiles artifact for PID {pid} not stored: {type(exc).__name__}: {str(exc)[:100]}")
                    continue
                relpath = copy["analysis_copy_relpath"]
                candidate = {
                    "filename": copy["filename"], "sha256": sha256, "size_bytes": copy["size_bytes"],
                    "analysis_copy_relpath": relpath, "artifact_type": "memory_file",
                    "description": (f"File content '{disp}' dumped from memory for process {proc} (PID {pid}) via "
                                    f"Volatility windows.dumpfiles (type: {ftype})"),
                    "severity": info.get("severity") or "medium", "confidence": "medium",
                    "source_refs": [{"plugin": "windows.dumpfiles --pid", "pid": pid, "process": proc,
                                     "vol_dump_name": vol_name, "file_type": ftype, "size_bytes": len(data),
                                     "sha256": sha256, "sha1": sha1, "md5": md5,
                                     "evidence_sha256": ev["sha256"], "bytes_preview_hex": data[:32].hex()}],
                }
                state["candidates"] += 1
                state["dumpfiles_summary"]["files"] += 1
                state["dumpfiles_summary"]["candidates"] += 1
                await self._flag(
                    ctx, state, title=f"Memory-resident file dumped from flagged process {proc} (PID {pid}): {disp}"[:280],
                    description=(f"Volatility windows.dumpfiles recovered a cached file object from memory for the flagged "
                                 f"process '{proc}' (PID {pid}): {disp} ({size} bytes, {ftype}, SHA-256 {sha256}). "
                                 "The dumped bytes were stored as a read-only analysis copy and published as a malware "
                                 "candidate for static analysis (no execution). File content cached in memory indicates the "
                                 "file was accessed/mapped by the system before capture."),
                    artifact_type="memory_file_dump", severity=info.get("severity") or "medium", confidence="medium",
                    classification=Classification.SUSPICIOUS_INDICATOR.value,
                    tool=f"Volatility 3 ({adapter.version})", evidence_id=ev_id, timestamp=None,
                    sha256=sha256, mitre=["T1055", "T1105"],
                    iocs=[{"type": "sha256", "value": sha256}, {"type": "md5", "value": md5},
                          {"type": "sha1", "value": sha1}, {"type": "filename", "value": disp}],
                    observables=[{"kind": "filename", "value": disp}, {"kind": "process_name", "value": proc}],
                    candidate=candidate,
                    supporting_evidence=[self._provenance("windows.dumpfiles", df_res, {"pid": pid, "process": proc}),
                                         {"type": "dumped_file", "pid": pid, "process": proc, "vol_dump_name": vol_name,
                                          "filename": disp, "size_bytes": size, "file_type": ftype, "sha256": sha256,
                                          "sha1": sha1, "md5": md5, "analysis_copy": relpath,
                                          "bytes_preview_hex": data[:32].hex()}],
                    dedupe_key=f"mem-dumpfile:{ev_id}:{pid}:{sha256}",
                )
                kept += 1
            await self.progress(ctx, "dumpfiles_pid", f"dumpfiles PID {pid}: {kept} artifact(s) kept", pct, evidence_id=ev_id)
        await self.progress(ctx, "dumpfiles", "dumpfiles step complete", pct, evidence_id=ev_id)

    # ------------------------------------------------------------------ #
    # filescan
    # ------------------------------------------------------------------ #
    async def _analyze_filescan(self, ctx: AgentContext, state: Dict[str, Any],
                                pct: float, span: float) -> None:
        ev = state["evidence"]
        ev_id = ev["evidence_id"]
        rows, res = self._rows(state, "windows.filescan")
        if not rows:
            state["filescan_summary"] = {"rows": 0}
            return
        groups: Dict[str, Dict[str, Any]] = {}
        for r in rows:
            name = str(r.get("Name") or "")
            if not name:
                continue
            norm = _norm_winpath(name)
            ext = _file_ext(norm)
            if ext not in SUSPICIOUS_FILE_EXTS:
                continue
            base = norm.rsplit("/", 1)[-1]
            reasons: List[str] = []
            if _is_user_writable(norm) and not norm.startswith("/windows/winSxS".lower()):
                reasons.append("executable/script file object located in a user-writable directory")
            if base in disk_heuristics.SYSTEM_BINARY_LOCATIONS:
                m = disk_heuristics.masquerade_reasons(norm, base)
                if m:
                    reasons.extend(m)
            for reason in disk_heuristics.name_anomaly_reasons(base):
                reasons.append(reason)
            if not reasons:
                continue
            g = groups.setdefault(norm, {"name": name, "norm": norm, "count": 0, "offsets": [], "reasons": reasons})
            g["count"] += 1
            if len(g["offsets"]) < 3:
                g["offsets"].append(hex(_to_int(r.get("Offset(P)") or r.get("Offset"), 0)))
        emitted = 0
        for norm, g in sorted(groups.items(), key=lambda kv: (-kv[1]["count"], kv[0]))[:MAX_FILESCAN_FINDINGS]:
            name = g["name"]
            base = name.replace("\\", "/").rsplit("/", 1)[-1]
            sev = "high" if any("masquerad" in x or "system binary name" in x or "double file extension" in x or "random-looking" in x for x in g["reasons"]) else "medium"
            await self._emit(
                ctx, state, title=f"Executable/script file object resident in memory: {name}"[:280],
                description=(
                    f"Volatility windows.filescan enumerated {g['count']} FILE_OBJECT structure(s) in memory referencing "
                    f"'{name}' (sample physical offsets: {', '.join(g['offsets'])}). Reasons flagged: "
                    f"{'; '.join(g['reasons'])}. Presence of a file object in memory shows the file system metadata was "
                    "cached (the file was present/accessed while the system ran); it does not by itself prove the file "
                    "was executed or that it is malicious."
                ),
                artifact_type="memory_file_object", severity=sev, confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool=f"Volatility 3 ({state['adapter'].version})", evidence_id=ev_id, file_path=name,
                mitre=["T1036"] if sev == "high" else [],
                iocs=[{"type": "file_path", "value": name}],
                observables=[{"kind": "file_path", "value": name}, {"kind": "filename", "value": base}],
                supporting_evidence=[self._provenance("windows.filescan", res, {"name": name}),
                                     {"type": "file_object", "name": name, "count": g["count"],
                                      "physical_offsets": g["offsets"], "reasons": g["reasons"]}],
                dedupe_key=f"mem-filescan:{ev_id}:{stable_hash(norm, length=16)}",
            )
            emitted += 1
        state["filescan_summary"] = {"rows": len(rows), "suspicious_groups": len(groups), "findings": emitted}
        await self.progress(ctx, "filescan", f"filescan: {len(rows)} file objects, {len(groups)} suspicious path(s)", pct)
