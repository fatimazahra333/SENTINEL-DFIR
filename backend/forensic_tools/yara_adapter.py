"""YARA adapter: standalone ``yara64`` binary first, ``yara-python`` second."""

from __future__ import annotations

import logging
import re
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from backend.config import Settings
from backend.forensic_tools.registry import find_tool_binaries
from backend.forensic_tools.runner import (
    ToolExecutionError, ToolUnavailableError, resolve_binary, run_tool,
)

logger = logging.getLogger(__name__)

_RULE_BLOCK_RE = re.compile(r"rule\s+([A-Za-z_]\w*)\s*(?::\s*([A-Za-z0-9_\s]+))?\{", re.MULTILINE)
_META_LINE_RE = re.compile(r'^\s*([A-Za-z_]\w*)\s*=\s*"((?:[^"\\]|\\.)*)"\s*$', re.MULTILINE)
_LINE_RE = re.compile(r"^(?:[A-Za-z_]\w*:)?(?P<rule>[A-Za-z_]\w*)(?:\s+\[(?P<tags>[^\]]*)\])?$")


def rule_files(settings: Settings, rules_path: Optional[Path] = None) -> List[Path]:
    base = Path(rules_path) if rules_path else settings.yara_rules_dir
    if base.is_file():
        return [base]
    if not base.is_dir():
        return []
    return sorted([p for p in base.iterdir() if p.suffix.lower() in {".yar", ".yara"}])


def load_rules_meta(settings: Settings, rules_path: Optional[Path] = None) -> Dict[str, Dict[str, Any]]:
    """Parse rule names, tags and string meta from our YARA rule files."""
    meta: Dict[str, Dict[str, Any]] = {}
    for f in rule_files(settings, rules_path):
        try:
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        # Strip block comments so commented-out rules are ignored.
        text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
        matches = list(_RULE_BLOCK_RE.finditer(text))
        for i, m in enumerate(matches):
            name = m.group(1)
            tags = [t for t in (m.group(2) or "").replace(",", " ").split() if t]
            start = m.end()
            end = matches[i + 1].start() if i + 1 < len(matches) else len(text)
            body = text[start:end]
            meta_block = re.search(r"meta\s*:(.*?)(?:strings\s*:|condition\s*:)", body, flags=re.DOTALL)
            fields: Dict[str, str] = {}
            if meta_block:
                for km in _META_LINE_RE.finditer(meta_block.group(1)):
                    fields[km.group(1)] = km.group(2).replace('\\"', '"')
            mitre = [t.strip() for t in fields.get("mitre", "").split(",") if t.strip()]
            meta[name] = {
                "rule": name,
                "tags": tags,
                "description": fields.get("description", ""),
                "severity": fields.get("severity", "medium").lower(),
                "mitre": mitre,
                "family": fields.get("family", "").strip() or None,
                "references": [r.strip() for r in fields.get("reference", "").split(",") if r.strip()],
                "source_file": f.name,
            }
    return meta


def _combined_rules_file(settings: Settings, rules_path: Optional[Path]) -> Path:
    files = rule_files(settings, rules_path)
    if not files:
        raise ToolUnavailableError(f"No YARA rule files found under {settings.yara_rules_dir}")
    parts = [f"// ---- {p.name} ----\n" + p.read_text(encoding="utf-8", errors="replace") for p in files]
    tmp_dir = settings.data_dir / "tmp"
    tmp_dir.mkdir(parents=True, exist_ok=True)
    out = tmp_dir / f"combined_rules_{uuid.uuid4().hex[:8]}.yar"
    out.write_text("\n\n".join(parts), encoding="utf-8")
    return out


def _scan_with_python_module(targets: Sequence[Path], settings: Settings,
                             rules_path: Optional[Path]) -> List[Dict[str, Any]]:
    import yara  # type: ignore

    files = rule_files(settings, rules_path)
    if not files:
        raise ToolUnavailableError("No YARA rule files available")
    filepaths = {f"ns{i}": str(f) for i, f in enumerate(files)}
    compiled = yara.compile(filepaths=filepaths)
    hits: List[Dict[str, Any]] = []
    for target in targets:
        for m in compiled.match(str(target)):
            hits.append({
                "rule": m.rule,
                "tags": list(m.tags or []),
                "namespace": m.namespace,
                "target": str(target),
                "strings": [
                    {"identifier": s.identifier, "offset": s.instances[0].offset if s.instances else None}
                    for s in (m.strings or [])[:20]
                ],
            })
    return hits


def scan_paths(targets: Sequence[Path], settings: Settings, rules_path: Optional[Path] = None,
               timeout_per_file: float = 60.0, max_file_bytes: int = 256 * 1024 * 1024) -> List[Dict[str, Any]]:
    """Scan files with YARA. Returns matched rule dicts enriched with rule metadata.

    Raises ToolUnavailableError if neither the yara binary nor yara-python exists.
    """
    targets = [Path(t) for t in targets if Path(t).is_file()]
    if not targets:
        return []
    bins = find_tool_binaries(settings)
    yara_bin = bins.get("yara")
    if not yara_bin:
        try:
            import yara as _yp  # noqa: F401
        except Exception as exc:
            raise ToolUnavailableError(
                "YARA is not installed (no yara64 binary in tools/bin/PATH and no yara-python module)"
            ) from exc
        hits = _scan_with_python_module(targets, settings, rules_path)
        meta = load_rules_meta(settings, rules_path)
        return [_enrich(h, meta, "yara-python") for h in hits]

    rules_file = _combined_rules_file(settings, rules_path)
    meta = load_rules_meta(settings, rules_path)
    hits: List[Dict[str, Any]] = []
    try:
        for target in targets:
            if target.stat().st_size > max_file_bytes:
                logger.info("YARA skipped oversized file %s", target)
                continue
            res = run_tool([yara_bin, "-w", "-q", str(rules_file), str(target)],
                           timeout=timeout_per_file)
            # Exit codes: 0 = no matches, 1 = matches, 2+ = error.
            if res.returncode not in (0, 1):
                raise ToolExecutionError(
                    f"yara failed with exit code {res.returncode}: {res.stderr.strip()[:300]}",
                    returncode=res.returncode, stderr=res.stderr, stdout=res.stdout)
            target_str = str(target)
            for raw_line in res.stdout.splitlines():
                line = raw_line.strip()
                if not line or line.startswith("warning"):
                    continue
                if line.endswith(target_str):
                    line = line[: -len(target_str)].strip()
                elif " " in line and line.rsplit(" ", 1)[-1].endswith(target.name):
                    line = line.rsplit(" ", 1)[0].strip()
                m = _LINE_RE.match(line)
                if not m:
                    continue
                tags = [t.strip() for t in (m.group("tags") or "").replace(",", " ").split() if t.strip()]
                hits.append(_enrich({
                    "rule": m.group("rule"), "tags": tags, "target": target_str,
                    "strings": [],
                }, meta, "yara64"))
    finally:
        try:
            rules_file.unlink(missing_ok=True)
        except OSError:
            pass
    return hits


def _enrich(hit: Dict[str, Any], meta: Dict[str, Dict[str, Any]], engine: str) -> Dict[str, Any]:
    info = meta.get(hit["rule"], {})
    out = dict(hit)
    out["engine"] = engine
    out["tags"] = list(dict.fromkeys((hit.get("tags") or []) + (info.get("tags") or [])))
    out["description"] = info.get("description", "")
    out["severity"] = info.get("severity", "medium")
    out["mitre"] = info.get("mitre", [])
    out["family"] = info.get("family")
    return out


def yara_available(settings: Settings) -> bool:
    if find_tool_binaries(settings).get("yara"):
        return True
    try:
        import yara as _yp  # noqa: F401
        return True
    except Exception:
        return False
