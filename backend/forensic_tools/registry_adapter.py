"""Offline Windows registry hive parsing via regipy (read-only, on copies)."""

from __future__ import annotations

import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

MAX_ENTRIES = 25000


class RegistryParseError(Exception):
    pass


def _iso(ts: Any) -> Optional[str]:
    if ts is None:
        return None
    try:
        if isinstance(ts, datetime):
            dt = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc).isoformat(timespec="seconds")
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat(timespec="seconds")
    except Exception:
        return None


def _val_to_text(value: Any, max_len: int = 240) -> str:
    if isinstance(value, (bytes, bytearray)):
        if len(value) > 0 and all(32 <= b < 127 or b == 0 for b in value[:200]):
            try:
                return value.decode("utf-16le", errors="ignore").strip("\x00")[:max_len]
            except Exception:
                pass
        return "hex:" + bytes(value[:48]).hex()
    if isinstance(value, list):
        return ", ".join(_val_to_text(v, 80) for v in value[:8])[:max_len]
    text = str(value)
    return text[:max_len]


def parse_hive_bytes(data: bytes, hive_name: str = "hive") -> List[Dict[str, Any]]:
    """Parse a registry hive copy into a flat list of keys with values.

    Secrets are never extracted: value data under ``LSA``/``SECURITY`` secret
    subkeys and SAM user hashes are not read by SENTINEL; callers filter paths.
    """
    try:
        from regipy.registry import RegistryHive
    except Exception as exc:  # pragma: no cover
        raise RegistryParseError("regipy is not installed") from exc
    tmp = Path(tempfile.gettempdir()) / f"sentinel_hive_{uuid.uuid4().hex[:10]}.hive"
    tmp.write_bytes(data)
    entries: List[Dict[str, Any]] = []
    try:
        hive = RegistryHive(str(tmp))
        for nk in hive.recurse_subkeys(as_json=False, fetch_values=True):
            path = str(getattr(nk, "path", "") or "")
            values: List[Dict[str, Any]] = []
            try:
                for v in getattr(nk, "values", None) or []:
                    vname = str(getattr(v, "name", "") or "(default)")
                    raw_value = getattr(v, "value", None)
                    vtype = str(getattr(v, "value_type", "") or "")
                    values.append({
                        "name": vname,
                        "type": vtype,
                        "value": _val_to_text(raw_value),
                    })
                    if len(values) >= 40:
                        break
            except Exception:
                pass
            entries.append({
                "path": path,
                "hive": hive_name,
                "timestamp": _iso(getattr(nk, "timestamp", None)),
                "values": values,
            })
            if len(entries) >= MAX_ENTRIES:
                break
    except Exception as exc:
        raise RegistryParseError(f"regipy could not parse {hive_name}: {type(exc).__name__}: {exc}") from exc
    finally:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
    return entries
