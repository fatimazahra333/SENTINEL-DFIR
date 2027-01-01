"""Safe subprocess execution helpers.

Rules enforced here:
- argument lists only (never ``shell=True``); sample files are only ever passed
  as positional arguments to static-analysis tools, never to a shell/interpreter;
- hard timeouts with process-tree termination;
- bounded captured output;
- binary resolution checks the SENTINEL tools directory before ``PATH``.
"""

from __future__ import annotations

import logging
import os
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

logger = logging.getLogger(__name__)


class ToolError(Exception):
    """Base error for external tool interaction."""


class ToolUnavailableError(ToolError):
    """The requested engine/binary is not installed or cannot be executed."""


class ToolTimeoutError(ToolError):
    """The engine exceeded its time budget."""


class ToolExecutionError(ToolError):
    """The engine ran but returned an error status."""

    def __init__(self, message: str, returncode: Optional[int] = None,
                 stderr: str = "", stdout: str = ""):
        super().__init__(message)
        self.returncode = returncode
        self.stderr = stderr
        self.stdout = stdout


@dataclass
class ToolResult:
    args: List[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False


def _candidate_names(names: Sequence[str]) -> List[str]:
    out: List[str] = []
    for name in names:
        out.append(name)
        if os.name == "nt" and not name.lower().endswith((".exe", ".bat", ".cmd", ".com")):
            out.append(name + ".exe")
    return out


def resolve_binary(explicit: Optional[str], names: Sequence[str], tool_bin_dir: Optional[Path] = None) -> Optional[str]:
    """Resolve a tool binary: explicit path/name, then tools/bin, then PATH."""
    if explicit:
        p = Path(explicit)
        if p.is_file():
            return str(p.resolve())
        found = shutil.which(explicit)
        if found:
            return found
        return None
    candidates: List[Path] = []
    if tool_bin_dir is not None:
        for name in _candidate_names(names):
            candidates.append(tool_bin_dir / name)
            candidates.append(tool_bin_dir / Path(name).stem / name)
    for cand in candidates:
        if cand.is_file():
            return str(cand.resolve())
    for name in _candidate_names(names):
        found = shutil.which(name)
        if found:
            return found
    return None


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                timeout=15, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        else:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            except Exception:
                proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def run_tool(args: Sequence[str], timeout: float = 300.0, cwd: Optional[str | Path] = None,
             env: Optional[Dict[str, str]] = None, max_output_chars: int = 64 * 1024 * 1024,
             input_bytes: Optional[bytes] = None) -> ToolResult:
    """Run a tool with a list of arguments, hard timeout and bounded output."""
    if not args:
        raise ValueError("run_tool requires at least the executable")
    exe = str(args[0])
    resolved = exe if Path(exe).is_file() else shutil.which(exe)
    if not resolved:
        raise ToolUnavailableError(f"Executable not found: {exe}")
    argv = [resolved] + [str(a) for a in args[1:]]
    start = time.monotonic()
    env_copy = os.environ.copy()
    env_copy.setdefault("PYTHONIOENCODING", "utf-8")
    if env:
        env_copy.update(env)
    creationflags = 0
    if os.name == "nt":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(cwd) if cwd else None,
            env=env_copy,
            shell=False,
            creationflags=creationflags,
            start_new_session=(os.name != "nt"),
        )
    except FileNotFoundError as exc:
        raise ToolUnavailableError(f"Executable not found: {exe}") from exc
    except OSError as exc:
        raise ToolUnavailableError(f"Cannot execute {exe}: {exc}") from exc

    timed_out = False
    try:
        out_b, err_b = proc.communicate(input=input_bytes, timeout=max(0.1, float(timeout)))
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(proc)
        try:
            out_b, err_b = proc.communicate(timeout=10)
        except Exception:
            out_b, err_b = b"", b""
    duration_ms = int((time.monotonic() - start) * 1000)

    def _dec(raw: bytes) -> str:
        if not raw:
            return ""
        for enc in ("utf-8", "utf-16", "cp1252", "latin-1"):
            try:
                text = raw.decode(enc)
                break
            except (UnicodeDecodeError, LookupError):
                continue
        else:
            text = raw.decode("utf-8", errors="replace")
        if len(text) > max_output_chars:
            text = text[:max_output_chars] + "\n...[output truncated by SENTINEL]"
        return text.replace("\x00", "")

    stdout, stderr = _dec(out_b), _dec(err_b)
    if timed_out:
        raise ToolTimeoutError(f"{Path(exe).name} timed out after {timeout:.0f}s")
    return ToolResult(args=argv, returncode=int(proc.returncode or 0), stdout=stdout,
                      stderr=stderr, duration_ms=duration_ms, timed_out=False)


def python_executable() -> str:
    return sys.executable
