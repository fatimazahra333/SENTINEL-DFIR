"""FLOSS obfuscated-string extraction adapter (standalone binary)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List

from backend.config import Settings
from backend.forensic_tools.registry import find_tool_binaries
from backend.forensic_tools.runner import (
    ToolExecutionError, ToolUnavailableError, run_tool,
)

logger = logging.getLogger(__name__)

MAX_PER_KIND = 150
MAX_STRING_LEN = 300


class FlossUnavailable(ToolUnavailableError):
    pass


class FlossNotApplicable(Exception):
    """FLOSS cannot extract strings from this file type/format."""


def floss_binary(settings: Settings):
    return find_tool_binaries(settings).get("floss")


def _collect(node: Any, out: List[str], seen: set) -> None:
    """FLOSS JSON nodes vary by version: strings, lists, dicts of encodings."""
    if isinstance(node, str):
        s = node.strip()
        if 1 <= len(s) <= MAX_STRING_LEN and s not in seen:
            seen.add(s)
            out.append(s)
    elif isinstance(node, list):
        for item in node:
            _collect(item, out, seen)
    elif isinstance(node, dict):
        for value in node.values():
            _collect(value, out, seen)


def run_floss(path: str | Path, settings: Settings, timeout: float = 180.0,
              min_length: int = 6) -> Dict[str, Any]:
    binary = floss_binary(settings)
    if not binary:
        raise FlossUnavailable("FLOSS binary not found (tools/bin or PATH)")
    target = Path(path)
    if not target.is_file():
        raise ToolExecutionError(f"FLOSS target missing: {path}")
    res = run_tool([binary, "-j", "-q", "-n", str(int(min_length)), str(target)], timeout=timeout)
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or "").strip()
        low = msg.lower()
        if any(k in low for k in ("unsupported file type", "unsupported", "not a pe", "invalid pe", "cannot be", "failed to read", "unrecognized", "does not appear", "invalid file", "no executable")):
            raise FlossNotApplicable(msg.splitlines()[-1][:300] if msg else "unsupported file format")
        raise ToolExecutionError(f"FLOSS failed ({res.returncode}): {msg[:400]}", returncode=res.returncode,
                                 stderr=res.stderr, stdout=res.stdout[:2000])
    try:
        data = json.loads(res.stdout) if res.stdout.strip() else {}
    except ValueError as exc:
        raise ToolExecutionError(f"FLOSS returned invalid JSON: {exc}", returncode=res.returncode,
                                 stderr=res.stderr, stdout=res.stdout[:2000]) from exc

    strings = data.get("strings") or {}
    if not isinstance(strings, dict):
        strings = {}
    result: Dict[str, Any] = {
        "engine": "FLOSS",
        "version": str((data.get("metadata") or {}).get("version") or ""),
        "static_strings": [],
        "stack_strings": [],
        "tight_strings": [],
        "decoded_strings": [],
        "counts": {},
    }
    for out_key, src_keys in (
        ("static_strings", ("static_strings", "static")),
        ("stack_strings", ("stack_strings", "stack")),
        ("tight_strings", ("tight_strings", "tight")),
        ("decoded_strings", ("decoded_strings", "decoded")),
    ):
        out: List[str] = []
        seen: set = set()
        for sk in src_keys:
            _collect(strings.get(sk), out, seen)
        result["counts"][out_key] = len(out)
        result[out_key] = out[:MAX_PER_KIND]
    return result
