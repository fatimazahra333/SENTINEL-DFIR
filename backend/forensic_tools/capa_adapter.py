"""capa static capability identification adapter (standalone binary)."""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.config import Settings
from backend.forensic_tools.registry import find_tool_binaries
from backend.forensic_tools.runner import (
    ToolExecutionError, ToolTimeoutError, ToolUnavailableError, run_tool,
)

logger = logging.getLogger(__name__)

MAX_CAPABILITIES = 80


class CapaUnavailable(ToolUnavailableError):
    pass


class CapaNotApplicable(Exception):
    """capa ran but could not analyze the file format (e.g. plain text/script)."""


def capa_binary(settings: Settings) -> Optional[str]:
    return find_tool_binaries(settings).get("capa")


def run_capa(path: str | Path, settings: Settings, timeout: float = 180.0) -> Dict[str, Any]:
    """Run capa against an analysis copy. Never executes the sample.

    Returns structured capabilities, ATT&CK techniques and MBC mappings.
    Raises CapaUnavailable if capa is not installed, CapaNotApplicable if the
    file format is unsupported by capa, ToolExecutionError/TimeoutError on
    genuine failures.
    """
    binary = capa_binary(settings)
    if not binary:
        raise CapaUnavailable("capa binary not found (tools/bin or PATH)")
    target = Path(path)
    if not target.is_file():
        raise ToolExecutionError(f"capa target missing: {path}")
    try:
        res = run_tool([binary, "-j", "--color", "never", str(target)], timeout=timeout)
    except ToolTimeoutError:
        raise
    if res.returncode != 0:
        msg = (res.stderr or res.stdout or "").strip()
        low = msg.lower()
        # capa returns non-zero for unsupported/lima/not-a-supported-file situations
        if any(k in low for k in ("unsupported", "not a supported", "unrecognized", "not supported", "no valid", "failed to parse", "not a pe", "invalid pe", "corrupt")):
            raise CapaNotApplicable(msg.splitlines()[-1][:300] if msg else "unsupported file format")
        raise ToolExecutionError(f"capa failed ({res.returncode}): {msg[:400]}", returncode=res.returncode,
                                 stderr=res.stderr, stdout=res.stdout)
    try:
        data = json.loads(res.stdout) if res.stdout.strip() else {}
    except ValueError as exc:
        raise ToolExecutionError(f"capa returned invalid JSON: {exc}", returncode=res.returncode,
                                 stderr=res.stderr, stdout=res.stdout[:2000]) from exc

    caps: List[Dict[str, Any]] = []
    attack: Dict[str, str] = {}
    mbc: Dict[str, str] = {}
    rules = data.get("rules") or {}
    for rule_name, rule in rules.items():
        if not isinstance(rule, dict):
            continue
        meta = rule.get("meta") or {}
        ns = str(meta.get("namespace") or "")
        techniques = []
        for entry in [ns] + list(meta.get("attack") or []):
            text = str(entry)
            tid = text.split(":")[0].strip()
            if tid.startswith("T") and tid[1:].isdigit():
                techniques.append(tid)
                if ":" in text:
                    attack[tid] = text.split(":", 1)[1].strip()
        for entry in meta.get("mbc") or []:
            text = str(entry)
            bid = text.split(":")[0].strip()
            if bid:
                mbc[bid] = text.split(":", 1)[1].strip() if ":" in text else ""
        cap_name = meta.get("name") or rule_name
        caps.append({
            "rule": rule_name,
            "name": cap_name,
            "namespace": ns,
            "attack": sorted(set(techniques)),
            "description": str(meta.get("description") or "")[:300],
            "scope": str(meta.get("scope") or ""),
        })
        if len(caps) >= MAX_CAPABILITIES:
            break
    caps.sort(key=lambda c: c["name"])
    meta_info = data.get("meta") or {}
    return {
        "engine": "capa",
        "capa_version": str(meta_info.get("version") or meta_info.get("timestamp") or ""),
        "file_format": str(meta_info.get("analysis", {}).get("format") if isinstance(meta_info.get("analysis"), dict) else ""),
        "capabilities": caps,
        "capability_count": len(caps),
        "attack_techniques": [{"technique_id": k, "technique_name": v} for k, v in sorted(attack.items())],
        "mbc": [{"id": k, "name": v} for k, v in sorted(mbc.items())],
        "analysis_notes": ["static capability identification; describes potential behavior, not proof of execution"],
    }
