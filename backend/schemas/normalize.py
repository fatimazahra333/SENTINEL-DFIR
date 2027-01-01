"""Observable normalization shared by agents and the correlation engine."""

from __future__ import annotations

import re
from typing import Optional

from backend.forensic_tools.strings import (
    normalize_domain, normalize_file_path, normalize_ip, normalize_registry_key, normalize_url,
)

_HEX_RE = re.compile(r"^[0-9a-f]+$")

OBSERVABLE_KINDS = {
    "sha256", "sha1", "md5", "imphash", "ip", "domain", "url", "file_path",
    "registry_key", "process_name", "pid", "email", "mutex", "yara_rule",
    "user", "filename", "service", "scheduled_task",
}

# Kinds that are meaningful across independent agents.
CROSS_AGENT_KINDS = {
    "sha256", "sha1", "md5", "imphash", "ip", "domain", "url", "file_path",
    "registry_key", "mutex", "email", "filename", "pid",
}

HASH_KINDS = {"sha256", "sha1", "md5", "imphash"}
HEX_LEN = {"sha256": 64, "sha1": 40, "md5": 32, "imphash": 32}


def normalize_observable(kind: str, value) -> Optional[str]:
    """Return a canonical form for an observable or None if invalid."""
    if kind not in OBSERVABLE_KINDS or value is None:
        return None
    raw = str(value).strip()
    if not raw:
        return None
    if kind in HEX_LEN:
        low = raw.lower()
        if len(low) != HEX_LEN[kind] or not _HEX_RE.match(low):
            return None
        return low
    if kind == "ip":
        return normalize_ip(raw)
    if kind == "domain":
        d = normalize_domain(raw)
        if "." not in d or len(d) < 4 or len(d) > 253 or " " in d:
            return None
        return d
    if kind == "url":
        u = normalize_url(raw)
        return u if len(u) >= 8 else None
    if kind in ("file_path", "filename"):
        p = normalize_file_path(raw)
        if len(p) < 2:
            return None
        if kind == "filename":
            p = p.rsplit("/", 1)[-1]
            return p or None
        return p
    if kind == "registry_key":
        return normalize_registry_key(raw) or None
    if kind == "process_name":
        return raw.replace("\\", "/").rsplit("/", 1)[-1].strip().lower() or None
    if kind == "pid":
        return raw if raw.isdigit() else None
    if kind == "email":
        return raw.lower() if "@" in raw else None
    if kind == "mutex":
        return raw.lower()
    if kind == "user":
        return raw.lower()
    if kind in ("yara_rule", "service", "scheduled_task"):
        return raw
    return raw
