"""Runtime detection of installed forensic engines and parsers."""

from __future__ import annotations

import importlib.util
import platform
import shutil
import sys
from functools import lru_cache
from typing import Any, Dict, List, Optional

from backend.config import Settings
from backend.forensic_tools.runner import resolve_binary, run_tool


def _module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def _module_version(name: str) -> Optional[str]:
    try:
        mod = __import__(name)
        for attr in ("__version__", "version", "VERSION"):
            val = getattr(mod, attr, None)
            if isinstance(val, str):
                return val
    except Exception:
        pass
    return None


def _binary_version(path: Optional[str], args: List[str], timeout: float = 15.0) -> Optional[str]:
    if not path:
        return None
    try:
        res = run_tool([path] + args, timeout=timeout, max_output_chars=2000)
    except Exception:
        return None
    text = (res.stdout or res.stderr or "").strip().splitlines()
    return text[0][:160] if text else "available"


def find_tool_binaries(settings: Settings) -> Dict[str, Optional[str]]:
    b = settings.tool_bin_dir
    return {
        "yara": resolve_binary(settings.yara_bin, ["yara64.exe", "yara64", "yara"], b),
        "capa": resolve_binary(settings.capa_bin, ["capa.exe", "capa"], b),
        "floss": resolve_binary(settings.floss_bin, ["floss.exe", "floss"], b),
        "vol": resolve_binary(settings.vol_bin, ["vol.exe", "vol"], b),
        "tshark": resolve_binary(settings.tshark_bin, ["tshark.exe", "tshark"], b),
        "zeek": resolve_binary(None, ["zeek.exe", "zeek"], b),
        "suricata": resolve_binary(None, ["suricata.exe", "suricata"], b),
        "tcpdump": resolve_binary(None, ["tcpdump.exe", "tcpdump"], b),
        "log2timeline": resolve_binary(None, ["log2timeline.py", "log2timeline.exe", "log2timeline"], b),
    }


@lru_cache(maxsize=4)
def _probe_cached(tool_bin: str, vol_bin: Optional[str], yara_bin: Optional[str],
                  capa_bin: Optional[str], floss_bin: Optional[str]) -> Dict[str, Dict[str, Any]]:
    bins = {
        "yara": yara_bin, "capa": capa_bin, "floss": floss_bin, "vol": vol_bin,
    }
    return bins


def tool_status(settings: Settings, probe_versions: bool = False) -> List[Dict[str, Any]]:
    """Return a factual inventory of forensic tools (never simulated)."""
    bins = find_tool_binaries(settings)
    items: List[Dict[str, Any]] = []

    def add(name: str, category: str, available: bool, location: Optional[str],
            purpose: str, note: str = "", version: Optional[str] = None) -> None:
        items.append({
            "name": name, "category": category, "available": bool(available),
            "location": location, "purpose": purpose, "note": note,
            "version": version,
        })

    # ---- disk ----
    tsk_ok = _module_available("pytsk3")
    add("pytsk3 (The Sleuth Kit Python bindings)", "disk", tsk_ok, None,
        "Partition/filesystem enumeration and file metadata for raw/DD/IMG/E01 images",
        "E01 supported only when libewf is compiled in; SENTINEL falls back to dissect.evidence for E01",
        _module_version("pytsk3"))
    dissect_ok = _module_available("dissect.evidence")
    add("dissect.evidence", "disk", dissect_ok, None,
        "Pure-Python EWF/E01 reader (fallback when TSK lacks libewf); directory snapshot ZIP ingestion",
        "Installed" if dissect_ok else "Install dissect.evidence", _module_version("dissect.evidence"))
    regipy_ok = _module_available("regipy")
    add("regipy", "disk", regipy_ok, None,
        "Offline Windows registry hive parsing (Run keys, services, autoruns)",
        "Installed" if regipy_ok else "Install regipy", _module_version("regipy"))
    l2t = bins.get("log2timeline")
    add("Plaso (log2timeline.py)", "disk", bool(l2t), l2t,
        "Super-timeline generation", "Not installed: SENTINEL builds its timeline from native file-system metadata (MACB) instead")
    add("python zipfile", "disk", True, None,
        "ZIP evidence/archive scanning with traversal + size-limit protection", "")

    # ---- memory ----
    vol_ok = bool(bins.get("vol"))
    vol_ver = _binary_version(bins.get("vol"), ["--version"]) if (probe_versions and vol_ok) else None
    add("Volatility 3", "memory", vol_ok, bins.get("vol"),
        "Windows memory forensics plugins (info/pslist/pstree/psscan/cmdline/dlllist/netscan/handles/malfind/filescan)",
        "Installed" if vol_ok else "Install with: pip install volatility3", vol_ver)
    if vol_ok:
        required = ["windows.info", "windows.pslist", "windows.pstree", "windows.psscan",
                    "windows.cmdline", "windows.dlllist", "windows.netscan", "windows.handles",
                    "windows.malfind", "windows.filescan"]
        plugin_avail = volatility_plugin_availability(settings, required)
        for plugin, ok in plugin_avail.items():
            add(f"volatility3 plugin: {plugin}", "memory", ok, bins.get("vol"),
                f"Volatility 3 {plugin} plugin", "Available" if ok else "Plugin not listed by vol")

    # ---- network ----
    scapy_ok = _module_available("scapy")
    add("Scapy", "network", scapy_ok, None,
        "PCAP/PCAPNG parsing, TCP session reassembly, HTTP/DNS/TLS extraction",
        "Installed" if scapy_ok else "Install scapy", _module_version("scapy"))
    add("Zeek", "network", bool(bins.get("zeek")), bins.get("zeek"),
        "Offline PCAP to Zeek-log conversion / native Zeek log analysis",
        "Not installed: SENTINEL parses existing Zeek logs directly; install Zeek to generate logs from PCAP")
    add("Suricata", "network", bool(bins.get("suricata")), bins.get("suricata"),
        "Offline PCAP to EVE JSON / native EVE JSON analysis",
        "Not installed: SENTINEL parses Suricata EVE JSON and flags Suricata alerts; install Suricata to generate EVE from PCAP")
    add("TShark", "network", bool(bins.get("tshark")), bins.get("tshark"),
        "Independent PCAP cross-check adapter",
        "Not installed: Scapy handles PCAP/PCAPNG natively; adapter activates automatically when tshark is on PATH")

    # ---- malware ----
    yara_py = _module_available("yara")
    add("YARA (yara64 binary)", "malware", bool(bins.get("yara")) or yara_py,
        bins.get("yara"),
        "Signature scanning of extracted artifacts and suspicious files",
        "Standalone yara64 binary in tools/bin" if bins.get("yara") else (
            "yara-python module available" if yara_py else "Install YARA or place yara64 in tools/bin"),
        _binary_version(bins.get("yara"), ["--version"]) if (probe_versions and bins.get("yara")) else None)
    add("capa", "malware", bool(bins.get("capa")), bins.get("capa"),
        "Capability identification for PE/ELF/scripts mapped to ATT&CK",
        "Standalone capa binary in tools/bin" if bins.get("capa") else "Install capa and place in tools/bin",
        _binary_version(bins.get("capa"), ["--version"]) if (probe_versions and bins.get("capa")) else None)
    add("FLOSS", "malware", bool(bins.get("floss")), bins.get("floss"),
        "Obfuscated/stack/decoded string extraction",
        "Standalone floss binary in tools/bin" if bins.get("floss") else "Install FLOSS and place in tools/bin",
        _binary_version(bins.get("floss"), ["--version"]) if (probe_versions and bins.get("floss")) else None)
    pefile_ok = _module_available("pefile")
    add("pefile", "malware", pefile_ok, None,
        "PE headers, sections, imports, imphash, compile timestamp",
        "Installed" if pefile_ok else "Install pefile", _module_version("pefile"))
    add("Python hashlib/strings", "malware", True, None,
        "SHA-256/SHA-1/MD5 hashing, ASCII/UTF-16LE string extraction and IOC regexes", "")

    # ---- AI ----
    add("Groq API (optional reasoning)", "ai", bool(settings.groq_api_key), settings.groq_base_url,
        "Evidence interpretation, hypotheses, MITRE suggestions and report narrative",
        "GROQ_API_KEY configured" if settings.groq_api_key else
        "GROQ_API_KEY not configured: deterministic analysis, correlation and reports still work",
        settings.groq_model)
    return items


def volatility_plugin_availability(settings: Settings, plugins: List[str]) -> Dict[str, bool]:
    """Check which plugins the installed Volatility lists (no memory image needed)."""
    vol = resolve_binary(settings.vol_bin, ["vol.exe", "vol"], settings.tool_bin_dir)
    if not vol:
        return {p: False for p in plugins}
    available: set = set()
    try:
        # Asking for an invalid plugin makes argparse print the valid choices.
        res = run_tool([vol, "--plugins", "__sentinel_probe__"], timeout=30, max_output_chars=200000)
        text = res.stderr + res.stdout
    except Exception as exc:  # ToolExecutionError/ToolTimeoutError have output
        text = ""
        for attr in ("stderr", "stdout"):
            text += getattr(exc, attr, "") or ""
    if not text:
        return {p: False for p in plugins}
    for plugin in plugins:
        # argparse choices include both "windows.pslist.PsList" and aliases.
        if plugin + "." in text or plugin + "," in text or plugin + " " in text:
            available.add(plugin)
    return {p: (p in available) for p in plugins}


def volatility_ready(settings: Settings) -> bool:
    return bool(resolve_binary(settings.vol_bin, ["vol.exe", "vol"], settings.tool_bin_dir))


def environment_summary(settings: Settings, probe_versions: bool = True) -> Dict[str, Any]:
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "tools": tool_status(settings, probe_versions=probe_versions),
    }
