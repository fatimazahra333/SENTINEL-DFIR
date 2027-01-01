"""Volatility 3 adapter: runs real ``vol`` plugins with JSON renderer.

- plugin availability is checked against the installed Volatility's own
  plugin registry;
- each plugin runs as a bounded subprocess with a hard timeout;
- results are cached by (evidence SHA-256, Volatility version, plugin) so
  repeated investigations over the same immutable image do not re-run
  identical deterministic work; provenance records ``cached``;
- symbols: local symbols directory is passed with ``-s``; online symbol
  fetching is disabled by default (``--offline``) so analysis workers do not
  make unrestricted outbound requests.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.config import Settings
from backend.forensic_tools.registry import (
    find_tool_binaries, volatility_plugin_availability,
)
from backend.forensic_tools.runner import (
    ToolExecutionError, ToolTimeoutError, ToolUnavailableError, run_tool,
)

logger = logging.getLogger(__name__)

REQUIRED_WINDOWS_PLUGINS = [
    "windows.info",
    "windows.pslist",
    "windows.pstree",
    "windows.psscan",
    "windows.cmdline",
    "windows.dlllist",
    "windows.netscan",
    "windows.handles",
    "windows.malfind",
    "windows.filescan",
]

# Optional plugins probed in addition to the required ones (dumpfiles is needed
# to extract cached file contents from flagged processes; if an older/newer
# Volatility does not list it, the agent reports that honestly).
EXTRA_WINDOWS_PLUGINS = [
    "windows.dumpfiles",
]

_version_lock = threading.Lock()
_version_cache: Dict[str, str] = {}


def vol_binary(settings: Settings) -> Optional[str]:
    return find_tool_binaries(settings).get("vol")


def volatility_version(settings: Settings) -> str:
    binary = vol_binary(settings)
    if not binary:
        return ""
    with _version_lock:
        if binary in _version_cache:
            return _version_cache[binary]
    version = "unknown"
    try:
        res = run_tool([binary, "--version"], timeout=30, max_output_chars=2000)
        m = re.search(r"Volatility 3 Framework\s+([0-9][\w.\-]*)", res.stdout + res.stderr)
        if m:
            version = m.group(1)
    except Exception:
        pass
    with _version_lock:
        _version_cache[binary] = version
    return version


class VolatilityAdapter:
    def __init__(self, settings: Settings, image_path: str | Path, evidence_sha256: str,
                 work_dir: str | Path, use_cache: bool = True):
        self.settings = settings
        self.image_path = str(image_path)
        self.evidence_sha256 = evidence_sha256
        self.work_dir = Path(work_dir)
        self.binary = vol_binary(settings)
        self.version = volatility_version(settings) if self.binary else ""
        self.use_cache = use_cache
        sub = hashlib.sha256(evidence_sha256.encode()).hexdigest()[:16]
        self.cache_dir = settings.data_dir / "cache" / "volatility" / sub
        probe = REQUIRED_WINDOWS_PLUGINS + EXTRA_WINDOWS_PLUGINS
        self.plugin_availability = (
            volatility_plugin_availability(settings, probe) if self.binary else
            {p: False for p in probe}
        )

    @property
    def available(self) -> bool:
        return bool(self.binary)

    def _cache_path(self, plugin: str, tag: str = "") -> Path:
        safe_ver = re.sub(r"[^A-Za-z0-9_.\-]", "_", self.version or "unknown")
        safe_tag = re.sub(r"[^A-Za-z0-9_.\-]", "_", tag)
        return self.cache_dir / f"{safe_ver}__{plugin}{('__' + safe_tag) if safe_tag else ''}.json"

    def _command(self, plugin: str, plugin_args: Optional[List[str]] = None,
                 output_dir: Optional[Path] = None) -> List[str]:
        cmd = [self.binary, "-q", "-f", self.image_path, "-s", str(self.settings.symbols_dir),
               "-r", "json"]
        if output_dir is not None:
            cmd.extend(["-o", str(output_dir)])
        if not self.settings.allow_symbol_fetch:
            cmd.append("--offline")
        cmd.append(plugin)
        if plugin_args:
            cmd.extend(plugin_args)
        return cmd

    def run_plugin(self, plugin: str, timeout: Optional[float] = None,
                   refresh: bool = False, plugin_args: Optional[List[str]] = None,
                   output_dir: Optional[Path] = None, cache_tag: str = "",
                   allow_cache: bool = True) -> Dict[str, Any]:
        """Run one Volatility plugin and return a normalized result dict.

        Result keys: plugin, ok, rows, columns, row_count, cached, duration_ms,
        error, unavailable, engine, vol_version, dumped_files (when an output
        directory was supplied, files are created by Volatility there).
        """
        started = time.monotonic()
        base: Dict[str, Any] = {
            "plugin": plugin, "ok": False, "rows": [], "columns": [], "row_count": 0,
            "cached": False, "duration_ms": 0, "error": None, "unavailable": False,
            "engine": f"Volatility 3 Framework {self.version}".strip(),
            "vol_version": self.version, "dumped_files": [],
        }
        if not self.binary:
            base.update(error="Volatility 3 is not installed (pip install volatility3)", unavailable=True)
            return base
        if not self.plugin_availability.get(plugin, False):
            base.update(error=f"plugin {plugin} is not available in the installed Volatility 3",
                        unavailable=True)
            return base
        cache_path = self._cache_path(plugin, cache_tag)
        use_cache = self.use_cache and allow_cache and not plugin_args and output_dir is None
        if use_cache and not refresh and cache_path.is_file():
            try:
                cached = json.loads(cache_path.read_text(encoding="utf-8"))
                rows = cached.get("rows") or []
                base.update(
                    ok=bool(cached.get("ok", True)), rows=rows,
                    columns=list(rows[0].keys()) if rows and isinstance(rows[0], dict) else [],
                    row_count=len(rows), cached=True,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    error=cached.get("error"),
                )
                return base
            except Exception:
                logger.warning("ignoring unreadable volatility cache %s", cache_path)
        timeout = float(timeout or self.settings.tool_timeout_seconds)
        if output_dir is not None:
            output_dir.mkdir(parents=True, exist_ok=True)
        before_files = set(str(p) for p in output_dir.rglob("*")) if output_dir is not None else set()
        cmd = self._command(plugin, plugin_args=plugin_args, output_dir=output_dir)
        try:
            res = run_tool(cmd, timeout=timeout, max_output_chars=256 * 1024 * 1024,
                           cwd=self.work_dir if self.work_dir.exists() else None)
        except ToolTimeoutError as exc:
            base.update(error=str(exc), duration_ms=int((time.monotonic() - started) * 1000))
            return base
        except ToolUnavailableError as exc:
            base.update(error=str(exc), unavailable=True,
                        duration_ms=int((time.monotonic() - started) * 1000))
            return base
        except ToolExecutionError as exc:
            base.update(error=str(exc)[:500], duration_ms=int((time.monotonic() - started) * 1000))
            return base
        if res.returncode != 0:
            err_text = (res.stderr or res.stdout or "").strip()
            tail = "\n".join(err_text.splitlines()[-6:])[:800]
            unavailable = bool(re.search(
                r"unable to (?:validate|find|locate).*(?:symbol|requirement)|unsatisfied requirement|"
                r"symbol table.*(?:missing|not found)|no suitable.*symbol", err_text, re.IGNORECASE))
            base.update(error=f"vol {plugin} failed (exit {res.returncode}): {tail}",
                        unavailable=unavailable,
                        duration_ms=int((time.monotonic() - started) * 1000))
            return base
        # stdout should be a JSON array; tolerate preceding banner lines / JSONL.
        rows: List[Dict[str, Any]] = []
        text = res.stdout.strip()
        try:
            parsed = json.loads(text) if text else []
            if isinstance(parsed, dict):
                parsed = [parsed]
            if isinstance(parsed, list):
                rows = [r for r in parsed if isinstance(r, dict)]
        except ValueError:
            rows = []
            for line in text.splitlines():
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    obj = json.loads(line)
                    if isinstance(obj, dict):
                        rows.append(obj)
                except ValueError:
                    continue
            if not rows:
                base.update(error=f"vol {plugin} returned unparseable JSON output",
                            duration_ms=int((time.monotonic() - started) * 1000))
                return base
        columns = []
        for r in rows[:1]:
            columns = [k for k in r.keys() if k != "__children"]
        duration_ms = int((time.monotonic() - started) * 1000)
        dumped: List[str] = []
        if output_dir is not None and output_dir.is_dir():
            dumped = sorted(str(p) for p in output_dir.rglob("*") if p.is_file() and str(p) not in before_files)
        base.update(ok=True, rows=rows, columns=columns, row_count=len(rows),
                    duration_ms=duration_ms, dumped_files=dumped)
        if use_cache:
            try:
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                payload = {"plugin": plugin, "ok": True, "rows": rows, "vol_version": self.version,
                           "evidence_sha256": self.evidence_sha256, "duration_ms": duration_ms}
                tmp = cache_path.with_suffix(".tmp")
                tmp.write_text(json.dumps(payload, default=str), encoding="utf-8")
                tmp.replace(cache_path)
            except Exception as exc:
                logger.warning("could not write volatility cache: %s", exc)
        return base
