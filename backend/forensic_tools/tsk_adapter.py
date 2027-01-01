"""Disk image adapter: The Sleuth Kit (pytsk3) with pure-Python fallbacks.

Supported inputs:
- raw / DD / IMG images (read-only)
- E01 / EWF segment sets: pytsk3 when compiled with libewf, otherwise
  ``dissect.evidence`` streams the logical image to a private raw working copy
- fixed VHD (converted to a private raw working copy)
Unsupported (explicit error, never simulated):
- VHDX, dynamic/differencing VHD, archives other than ZIP (handled by caller)
"""

from __future__ import annotations

import logging
import os
import re
import shutil
import stat
import struct
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

logger = logging.getLogger(__name__)


class DiskImageError(Exception):
    """The disk image could not be opened/processed."""


class UnsupportedImageError(DiskImageError):
    """The image format is not supported by the installed engines."""


def _pytsk():
    try:
        import pytsk3  # type: ignore
        return pytsk3
    except Exception as exc:  # pragma: no cover
        raise DiskImageError("pytsk3 is not installed (pip install pytsk3)") from exc


EWF_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"
_EWF_NAME_RE = re.compile(r"^(?P<base>.+)\.(?P<letter>[eslESL])(?P<num>\d{2,3})$")


def _ewf_segments(path: Path) -> List[Path]:
    m = _EWF_NAME_RE.match(path.name)
    if not m:
        return [path]
    base, letter = m.group("base"), m.group("letter").lower()
    segs: List[Tuple[int, Path]] = []
    for p in path.parent.iterdir():
        pm = _EWF_NAME_RE.match(p.name)
        if pm and pm.group("base") == base and pm.group("letter").lower() == letter:
            segs.append((int(pm.group("num")), p))
    segs.sort()
    return [p for _, p in segs] or [path]


def _make_readonly_workcopy(path: Path) -> None:
    try:
        os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
        os.chmod(path, stat.S_IREAD)
    except OSError:
        pass


def _convert_ewf_to_raw(original: Path, work_dir: Path) -> Path:
    """Stream an EWF/E01 set to a raw working copy using dissect.evidence."""
    from backend.forensic_tools.runner import ToolUnavailableError
    try:
        from dissect.evidence import EWF  # type: ignore
    except Exception as exc:
        raise UnsupportedImageError("E01/EWF support requires either libewf-enabled pytsk3 or dissect.evidence") from exc
    segments = _ewf_segments(original)
    work_dir.mkdir(parents=True, exist_ok=True)
    out_path = work_dir / f"ewf_{original.stem[:40]}_raw.img"
    # Check available space first (avoid filling the disk with a half-converted image).
    try:
        ewf_probe = EWF([str(s) for s in segments])
        needed = int(ewf_probe.size)
        free = shutil.disk_usage(work_dir).free
        if needed > free - 256 * 1024 * 1024:
            raise DiskImageError(
                f"Not enough free disk space to convert E01 to raw working copy: need {needed // (1024*1024)} MB")
    except DiskImageError:
        raise
    except Exception as exc:
        raise DiskImageError(f"Cannot parse EWF image {original.name}: {exc}") from exc
    try:
        ewf = EWF([str(s) for s in segments])
        with open(out_path, "wb") as out:
            src = ewf.open()
            try:
                while True:
                    chunk = src.read(8 * 1024 * 1024)
                    if not chunk:
                        break
                    out.write(chunk)
            finally:
                try:
                    src.close()
                except Exception:
                    pass
        _make_readonly_workcopy(out_path)
        return out_path
    except DiskImageError:
        raise
    except Exception as exc:
        try:
            out_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise DiskImageError(f"EWF to raw conversion failed: {type(exc).__name__}: {exc}") from exc


def _convert_fixed_vhd_to_raw(original: Path, work_dir: Path) -> Path:
    size = original.stat().st_size
    if size < 1024:
        raise DiskImageError("VHD file too small")
    with open(original, "rb") as fh:
        fh.seek(size - 512)
        footer = fh.read(512)
    if len(footer) != 512 or footer[:8] != b"conectix":
        raise DiskImageError("Invalid VHD footer (missing 'conectix' cookie)")
    data_size = struct.unpack(">Q", footer[48:56])[0]
    disk_type = struct.unpack(">I", footer[60:64])[0]
    if disk_type != 2:
        raise UnsupportedImageError(
            f"Dynamic/differencing VHD (type {disk_type}) is not supported by installed engines; "
            "convert it to raw with qemu-img or use a mounted directory")
    raw_size = min(data_size, size - 512) if data_size else size - 512
    free = shutil.disk_usage(work_dir).free
    if raw_size > free - 128 * 1024 * 1024:
        raise DiskImageError("Not enough free disk space to convert fixed VHD to a raw working copy")
    work_dir.mkdir(parents=True, exist_ok=True)
    out_path = work_dir / f"vhd_{original.stem[:40]}_raw.img"
    with open(original, "rb") as src, open(out_path, "wb") as out:
        remaining = raw_size
        while remaining > 0:
            chunk = src.read(min(8 * 1024 * 1024, remaining))
            if not chunk:
                break
            out.write(chunk)
            remaining -= len(chunk)
    _make_readonly_workcopy(out_path)
    return out_path


@dataclass
class FileRecord:
    path: str
    name: str
    size: int = 0
    is_dir: bool = False
    is_symlink: bool = False
    deleted: bool = False
    meta_addr: Optional[int] = None
    mode: Optional[int] = None
    uid: Optional[int] = None
    gid: Optional[int] = None
    mtime: Optional[int] = None
    atime: Optional[int] = None
    ctime: Optional[int] = None
    crtime: Optional[int] = None

    def timestamps(self) -> Dict[str, Optional[str]]:
        out = {}
        for key in ("mtime", "atime", "ctime", "crtime"):
            ts = getattr(self, key)
            out[key] = epoch_to_iso(ts)
        return out


def epoch_to_iso(ts: Optional[int]) -> Optional[str]:
    if ts is None:
        return None
    try:
        ts = int(ts)
    except (TypeError, ValueError):
        return None
    if ts <= 0:
        return None
    try:
        return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")
    except (OverflowError, OSError, ValueError):
        return None


class DiskImage:
    """Read-only access to a disk image via pytsk3."""

    def __init__(self, path: str | Path, work_dir: str | Path):
        self.pytsk3 = _pytsk()
        self.original = Path(path)
        self.work_dir = Path(work_dir)
        self._converted_path: Optional[Path] = None
        self.image_path: Path = self.original
        self.engine = "pytsk3"
        self.format_note = ""
        self.img_info = None
        self._open()

    # ------------------------------------------------------------------ #
    def _detect_format(self) -> str:
        ext = self.original.suffix.lower()
        with open(self.original, "rb") as fh:
            head = fh.read(16)
        if ext in {".e01", ".ex01", ".s01", ".l01"} or head[:8] == EWF_MAGIC:
            # First try pytsk3 directly (works if pytsk3 was built with libewf).
            try:
                info = self.pytsk3.Img_Info(url=str(self.original))
                _ = info.get_size()
                self.img_info = info
                self.format_note = "E01 opened directly by pytsk3/libewf"
                return "ewf-direct"
            except Exception:
                self.img_info = None
            return "ewf"
        if ext == ".vhd":
            return "vhd"
        if ext == ".vhdx":
            raise UnsupportedImageError(
                "VHDX is not supported by the installed engines; convert to raw with qemu-img "
                "(qemu-img convert -f vhdx -O raw in.vhdx out.raw) or provide a mounted directory")
        return "raw"

    def _open(self) -> None:
        if not self.original.is_file():
            raise DiskImageError(f"Disk image not found: {self.original}")
        fmt = self._detect_format()
        if fmt == "ewf-direct":
            return
        if fmt == "ewf":
            self._converted_path = _convert_ewf_to_raw(self.original, self.work_dir)
            self.image_path = self._converted_path
            self.engine = "pytsk3 + dissect.evidence (EWF->raw working copy)"
            self.format_note = "E01/EWF streamed to a private raw working copy with dissect.evidence"
        elif fmt == "vhd":
            self._converted_path = _convert_fixed_vhd_to_raw(self.original, self.work_dir)
            self.image_path = self._converted_path
            self.engine = "pytsk3 + fixed-VHD->raw working copy"
            self.format_note = "Fixed VHD copied (data area only) to a private raw working copy"
        else:
            self.format_note = "raw/DD/IMG opened directly read-only"
        try:
            self.img_info = self.pytsk3.Img_Info(url=str(self.image_path))
            _ = self.img_info.get_size()
        except Exception as exc:
            raise DiskImageError(f"pytsk3 could not open image: {exc}") from exc

    def close(self) -> None:
        self.img_info = None
        if self._converted_path and self._converted_path.exists():
            try:
                os.chmod(self._converted_path, stat.S_IWRITE | stat.S_IREAD)
                self._converted_path.unlink()
            except OSError:
                pass
            self._converted_path = None

    def __enter__(self) -> "DiskImage":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @property
    def size_bytes(self) -> int:
        try:
            return int(self.img_info.get_size())
        except Exception:
            return self.original.stat().st_size

    # ------------------------------------------------------------------ #
    def open_fs(self, offset: int = 0):
        return self.pytsk3.FS_Info(self.img_info, offset=int(offset))

    def partitions(self) -> List[Dict[str, Any]]:
        """Enumerate partitions and detect which offsets contain a filesystem."""
        pytsk3 = self.pytsk3
        result: List[Dict[str, Any]] = []
        volume_error: Optional[str] = None
        try:
            vol = pytsk3.Volume_Info(self.img_info)
            for part in vol:
                length = int(getattr(part, "len", 0) or 0)
                if length <= 0:
                    continue
                block = int(getattr(part, "block", 512) or 512)
                start = int(getattr(part, "start", 0) or 0)
                addr = int(getattr(part, "addr", 0) or 0)
                desc = str(getattr(part, "desc", "") or "")
                flags = getattr(part, "flags", None)
                flags_int = int(flags) if flags is not None else 0
                offset = start * block
                info = {
                    "index": len(result), "slot_addr": addr, "description": desc,
                    "start_sector": start, "sector_size": block, "length_sectors": length,
                    "offset_bytes": offset, "size_bytes": length * block,
                    "flags": flags_int, "filesystem": None,
                }
                if length > 0 and desc not in ("Primary Table", "Safety Table", "Unallocated", "GPT Header", "GPT Partition Table", "GPT Backup Header"):
                    try:
                        fs = self.open_fs(offset)
                        info["filesystem"] = self.fs_info(fs)
                    except Exception as exc:
                        info["fs_error"] = str(exc)[:200]
                result.append(info)
        except Exception as exc:
            volume_error = f"{type(exc).__name__}: {exc}"
        if not any(p.get("filesystem") for p in result):
            # whole-image filesystem or unrecognized partition table
            try:
                fs = self.open_fs(0)
                info = self.fs_info(fs)
                if not result:
                    result.append({
                        "index": 0, "slot_addr": 0, "description": "Whole image (no partition table)",
                        "start_sector": 0, "sector_size": 512,
                        "length_sectors": self.size_bytes // 512, "offset_bytes": 0,
                        "size_bytes": self.size_bytes, "flags": 0, "filesystem": info,
                    })
                else:
                    result.insert(0, {
                        "index": -1, "slot_addr": 0, "description": "Filesystem at offset 0",
                        "start_sector": 0, "sector_size": 512,
                        "length_sectors": self.size_bytes // 512, "offset_bytes": 0,
                        "size_bytes": self.size_bytes, "flags": 0, "filesystem": info,
                    })
            except Exception as exc:
                if not result:
                    raise DiskImageError(
                        f"No filesystem recognized (volume system: {volume_error or 'empty'}; offset 0: {exc})"
                    ) from exc
        return result

    def fs_info(self, fs) -> Dict[str, Any]:
        info = fs.info
        return {
            "type": str(getattr(info, "ftype", "")),
            "block_size": int(getattr(info, "block_size", 0) or 0),
            "block_count": int(getattr(info, "block_count", 0) or 0),
            "root_inum": int(getattr(info, "root_inum", 0) or 0),
            "first_inum": int(getattr(info, "first_inum", 0) or 0),
            "last_inum": int(getattr(info, "last_inum", 0) or 0),
        }

    # ------------------------------------------------------------------ #
    def walk(self, fs, max_files: int = 50000, max_depth: int = 24) -> Iterator[FileRecord]:
        """Iteratively walk a filesystem; never follows symlinks."""
        pytsk3 = self.pytsk3
        fs_type_dir = getattr(pytsk3, "TSK_FS_META_TYPE_DIR", 2)
        fs_type_reg = getattr(pytsk3, "TSK_FS_META_TYPE_REG", 1)
        fs_type_lnk = getattr(pytsk3, "TSK_FS_META_TYPE_LNK", 5)
        flag_alloc = getattr(pytsk3, "TSK_FS_META_FLAG_ALLOC", 0x01)

        count = 0
        try:
            root = fs.open_dir(path="/")
        except Exception as exc:
            raise DiskImageError(f"Could not open root directory: {exc}") from exc
        stack: List[Tuple[str, Any, int]] = [("/", root, 0)]
        while stack:
            prefix, directory, depth = stack.pop()
            idx = 0
            while True:
                try:
                    entry = directory[idx]
                except StopIteration:
                    break
                except Exception:
                    break
                idx += 1
                try:
                    name_raw = entry.info.name.name
                    name = name_raw.decode("utf-8", "replace") if isinstance(name_raw, (bytes, bytearray)) else str(name_raw)
                except Exception:
                    continue
                if name in (".", "..", "", "$OrphanFiles") or "\x00" in name:
                    continue
                meta = entry.info.meta
                if meta is None:
                    continue
                try:
                    mtype = int(meta.type)
                except Exception:
                    mtype = 0
                if mtype not in (fs_type_dir, fs_type_reg, fs_type_lnk):
                    continue
                path = (prefix.rstrip("/") + "/" + name) or ("/" + name)
                path = "/" + path.lstrip("/")
                flags = int(getattr(meta, "flags", 0) or 0)
                rec = FileRecord(
                    path=path, name=name, size=int(getattr(meta, "size", 0) or 0),
                    is_dir=(mtype == fs_type_dir), is_symlink=(mtype == fs_type_lnk),
                    deleted=((flags & flag_alloc) == 0) if flags else False,
                    meta_addr=int(getattr(meta, "addr", 0) or 0) or None,
                    mode=int(getattr(meta, "mode", 0) or 0) or None,
                    uid=getattr(meta, "uid", None), gid=getattr(meta, "gid", None),
                    mtime=_int_or_none(getattr(meta, "mtime", None)),
                    atime=_int_or_none(getattr(meta, "atime", None)),
                    ctime=_int_or_none(getattr(meta, "ctime", None)),
                    crtime=_int_or_none(getattr(meta, "crtime", None)),
                )
                if mtype == fs_type_dir and not rec.is_symlink:
                    if depth < max_depth and not rec.deleted:
                        try:
                            sub = fs.open_dir(path=path)
                            stack.append((path, sub, depth + 1))
                        except Exception:
                            pass
                    yield rec
                else:
                    yield rec
                count += 1
                if count >= max_files:
                    return

    def read_file(self, fs, rec: FileRecord, max_bytes: int) -> bytes:
        """Read up to max_bytes from a file record (live or deleted)."""
        if rec.is_dir or rec.is_symlink:
            return b""
        size = max(0, min(int(rec.size or 0), int(max_bytes)))
        if size <= 0:
            return b""
        f = None
        if not rec.deleted:
            try:
                f = fs.open(rec.path)
            except Exception:
                f = None
        if f is None and rec.meta_addr:
            try:
                f = fs.open_meta(inode=rec.meta_addr)
            except Exception:
                f = None
        if f is None:
            return b""
        chunks: List[bytes] = []
        got = 0
        try:
            while got < size:
                want = min(1024 * 1024, size - got)
                try:
                    data = f.read_random(got, want)
                except Exception:
                    break
                if not data:
                    break
                chunks.append(bytes(data))
                got += len(data)
        finally:
            try:
                f.close()
            except Exception:
                pass
        return b"".join(chunks)[:size]


def _int_or_none(value: Any) -> Optional[int]:
    if value is None:
        return None
    try:
        v = int(value)
        return v if v > 0 else None
    except (TypeError, ValueError):
        return None
