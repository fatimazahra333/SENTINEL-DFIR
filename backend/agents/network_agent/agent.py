"""Network forensics agent (Agent 3).

Real engines / parsers:
- Scapy for PCAP/PCAPNG (flows, DNS, TCP reassembly, HTTP object extraction,
  TLS ClientHello SNI);
- Zeek TSV/JSON logs (conn/dns/http/ssl/files/notice/weird);
- Suricata EVE JSON (flow/dns/http/tls/fileinfo/alert/anomaly/netflow);
- NetFlow v5/v9 CSV exports and IPFIX JSON;
- DNS JSON logs, firewall key=value logs, Squid and Apache/CLF access logs.

All detections are deterministic, evidence-based and explainable. Unfamiliar
IPs/domains are never labelled malicious; port/volume/timing heuristics are
reported as suspicious indicators with the reasoning stated. Extracted HTTP
payloads are saved as read-only analysis copies and published as
MALWARE_CANDIDATE events for the Malware Agent.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import math
import re
import statistics
import time
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from backend.agents.base import AgentContext, BaseAgent, stable_hash
from backend.agents.network_agent import log_parsers, pcap_parser
from backend.agents.network_agent.models import NetworkDataset, epoch_iso, parse_epoch
from backend.forensic_tools.strings import is_public_ip, normalize_ip
from backend.schemas.models import Classification

logger = logging.getLogger(__name__)

MAX_FINDINGS_PER_RULE = 60
MAX_ALERT_GROUPS = 80

BENIGN_DOMAINS = {
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com", "msftconnecttest.com",
    "digicert.com", "verisign.com", "globalsign.com", "sectigo.com", "letsencrypt.org", "ocsp.com",
    "mozilla.org", "mozilla.net", "mozilla.com", "google.com", "gstatic.com", "googleapis.com",
    "googleusercontent.com", "youtube.com", "apple.com", "icloud.com", "adobe.com", "amazonaws.com",
    "akamai.net", "akamaiedge.net", "cloudflare.com", "cloudfront.net", "github.com", "githubusercontent.com",
    "ubuntu.com", "debian.org", "canonical.com", "redhat.com", "example.com", "example.net", "example.org",
    "w3.org", "ietf.org", "iana.org", "root-servers.net", "arpa",
}

SUSPICIOUS_PORTS: Dict[int, Tuple[str, str]] = {
    4444: ("high", "commonly used reverse-shell / Metasploit handler port"),
    4445: ("high", "commonly used reverse-shell handler port"),
    1337: ("medium", "commonly used backdoor/handler port"),
    31337: ("high", "historically backdoor-associated port (Back Orifice / 'elite')"),
    6667: ("high", "IRC port historically abused for botnet command-and-control"),
    6660: ("high", "IRC port historically abused for botnet command-and-control"),
    6661: ("high", "IRC port historically abused for botnet command-and-control"),
    6662: ("high", "IRC port historically abused for botnet command-and-control"),
    6663: ("high", "IRC port historically abused for botnet command-and-control"),
    6664: ("high", "IRC port historically abused for botnet command-and-control"),
    6665: ("high", "IRC port historically abused for botnet command-and-control"),
    6666: ("high", "IRC port historically abused for botnet command-and-control"),
    6668: ("high", "IRC port historically abused for botnet command-and-control"),
    6669: ("high", "IRC port historically abused for botnet command-and-control"),
    6697: ("medium", "IRC-over-TLS port historically abused for botnet command-and-control"),
    9001: ("medium", "Tor default ORPort or generic proxy listener"),
    9050: ("medium", "Tor SOCKS proxy port"),
    1080: ("low", "SOCKS proxy port"),
    445: ("medium", "SMB exposed to an external host"),
    139: ("medium", "NetBIOS session service to an external host"),
    3389: ("medium", "RDP to an external host"),
    5985: ("medium", "WinRM over HTTP to an external host"),
    5986: ("medium", "WinRM over HTTPS to an external host"),
    23: ("high", "Telnet (cleartext remote administration) to an external host"),
    21: ("medium", "FTP control channel to an external host"),
    69: ("low", "TFTP to an external host"),
    512: ("medium", "r-exec service to an external host"),
    513: ("medium", "rlogin to an external host"),
    514: ("medium", "rsh/syslog to an external host"),
    1433: ("medium", "Microsoft SQL Server exposed to an external host"),
    1521: ("medium", "Oracle database listener exposed to an external host"),
    3306: ("medium", "MySQL exposed to an external host"),
    5432: ("medium", "PostgreSQL exposed to an external host"),
    6379: ("medium", "Redis exposed to an external host"),
    27017: ("medium", "MongoDB exposed to an external host"),
    11211: ("medium", "memcached exposed to an external host"),
}

ADMIN_PORTS = {22, 23, 135, 139, 445, 3389, 5985, 5986, 1433, 3306, 5432, 6379, 512, 513, 514}
INBOUND_ADMIN_PORTS = {21, 22, 23, 135, 139, 445, 3389, 5985, 5986, 1433, 1521, 3306, 5432, 6379, 27017}
HTTP_PORTS = {80, 8080, 8000, 8888, 3128, 591, 8001, 8008, 8081}

EXEC_EXTS = {".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".msi", ".msp", ".bat", ".cmd", ".ps1",
             ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".jar", ".elf", ".so",
             ".lnk", ".docm", ".xlsm", ".pptm", ".dotm", ".xlsb", ".zip", ".rar", ".7z", ".cab", ".iso",
             ".img", ".vhd", ".reg", ".hta"}
EXEC_MIMES = ("application/x-msdownload", "application/x-dosexec", "application/octet-stream",
              "application/x-executable", "application/x-elf", "application/x-msi", "application/java-archive",
              "application/x-sh", "application/x-powershell", "text/x-powershell", "application/hta",
              "application/vnd.microsoft.portable-executable", "application/x-msdos-program",
              "application/x-rar", "application/x-7z-compressed", "application/zip", "application/javascript",
              "text/javascript", "application/x-shockwave-flash", "application/vnd.ms-cab-compressed")

SCRIPTED_UA_RE = re.compile(
    r"(?i)(curl/|wget/|python-requests|python-urllib|python-httpx|aiohttp|go-http-client|powershell|"
    r"winhttp|bitsadmin|microsoft bits|certutil|libwww-perl|java/|okhttp|node-fetch|axios|httpie|"
    r"postmanruntime|insomnia/|sqlmap|nikto|nmap|masscan|zgrab|libcurl)")
STRONG_DOWNLOADER_UA_RE = re.compile(r"(?i)(powershell|winhttp|bitsadmin|microsoft bits|certutil|mshta|wscript|cscript)")
NON_BROWSER_UA_RE = re.compile(r"(?i)^(?!mozilla/)")

SUSPICIOUS_URI_RE = re.compile(
    r"(?i)(?:/\.\./|%2e%2e%2f|%2e%2e/|/etc/passwd|/windows/win\.ini|\b(?:cmd|exec|shell|passthru|eval|system)\s*=|"
    r"powershell|mshta|regsvr32|certutil|bitsadmin|wget\s+http|curl\s+http|base64_decode|mimikatz|"
    r"union(?:\s|%20)+select|/wp-content/uploads/[^?]*\.(?:php|jsp|asp|aspx)|"
    r"/\.(?:php|jsp|asp|aspx|env|git)/|/wp-admin/|xmlrpc\.php|"
    r"(?:\.php|\.jsp|\.asp|\.aspx)\?[^ ]*(?:cmd|exec|shell|run|command)=|"
    r"(?:password|passwd|pwd|pass)=[^&\s]{1,})")
CREDENTIAL_QUERY_RE = re.compile(r"(?i)[?&](?:password|passwd|pwd|pass|token|api_key)=[^&\s]{1,}")
BASE64ISH_RE = re.compile(r"[A-Za-z0-9+/_\-]{120,}={0,2}")


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(str(value).strip("[]"))
        return True
    except ValueError:
        return False


def _benign_domain(domain: str) -> bool:
    d = (domain or "").lower().strip(".")
    return any(d == b or d.endswith("." + b) for b in BENIGN_DOMAINS)


def _base_domain(domain: str) -> str:
    parts = [p for p in (domain or "").lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    # common two-level public suffixes (approximation without a PSL download)
    if parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: Dict[str, int] = defaultdict(int)
    for ch in text:
        counts[ch] += 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _ext_of(name: str) -> str:
    base = (name or "").split("?", 1)[0].rsplit("/", 1)[-1]
    return ("." + base.rsplit(".", 1)[-1].lower()) if "." in base else ""


def _fmt_bytes(n: int) -> str:
    n = int(n or 0)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n} B" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n} B"


def _magic_type(data: bytes) -> str:
    if data[:2] == b"MZ":
        return "PE executable (MZ header)"
    if data[:4] == b"\x7fELF":
        return "ELF executable"
    if data[:4] == b"PK\x03\x04":
        return "ZIP archive"
    if data[:4] == b"%PDF":
        return "PDF document"
    if data[:4] == b"\xd0\xcf\x11\xe0":
        return "OLE compound document"
    if data[:2] == b"\xff\xfe" or data[:2] == b"\xfe\xff" or (data[:200] and data[:200].count(b"\x00") > 20):
        try:
            text = data[:2000].decode("utf-16", errors="ignore").lower()
            if any(t in text for t in ("powershell", "wscript", "cscript", "cmd.exe", "mshta", "http")):
                return "UTF-16 encoded script/command text"
        except Exception:
            pass
    head = data[:4000].decode("utf-8", errors="ignore").strip().lower()
    if head.startswith("#!"):
        return "script with shebang (" + head.splitlines()[0][:60] + ")"
    if data[:4] == b"GIF8":
        return "GIF image"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG image"
    if data[:3] == b"\xff\xd8\xff":
        return "JPEG image"
    if data[:2] == b"BM":
        return "BMP image"
    if head.startswith(("<!doctype html", "<html", "<?xml", "<script", "function ", "var ", "const ")):
        return "Text/HTML or script text"
    if head.startswith(("$", "@(", "& ", "echo ", "rem ", "::", "import ", "from ", "#!/")):
        return "Script text"
    return "unrecognised/binary data"


def _has_magic_bytes(data: bytes) -> bool:
    return (data[:2] == b"MZ" or data[:4] == b"\x7fELF" or data[:4] == b"PK\x03\x04"
            or data[:4] == b"\xd0\xcf\x11\xe0" or data[:4] == b"%PDF")


class NetworkAgent(BaseAgent):
    agent_id = "network_agent"
    display_name = "Network Forensics Agent"

    async def run(self, ctx: AgentContext) -> Dict[str, Any]:
        started = time.monotonic()
        payload = (ctx.db.get_task(ctx.task_id) or {}).get("payload", {})
        if payload.get("evidence_id"):
            evidence_ids = [payload["evidence_id"]]
        else:
            evidence_ids = [e["evidence_id"] for e in ctx.db.list_evidence(ctx.investigation_id)
                            if e["kind"] == "network" and not e.get("parent_evidence_id")]
        if not evidence_ids:
            await self.progress(ctx, "init", "No network evidence assigned", 100)
            return {"processed_evidence": 0, "note": "no network evidence"}

        ds = NetworkDataset()
        state: Dict[str, Any] = {
            "findings": 0, "candidates": 0, "limitations": ds.limitations,
            "counters": ds.counters, "sources": ds.sources,
        }
        await self.progress(ctx, "init", f"Parsing {len(evidence_ids)} network evidence file(s)", 5)

        for idx, ev_id in enumerate(evidence_ids):
            ctx.raise_if_cancelled()
            ev = ctx.evidence.get_evidence(ev_id)
            name = ev["original_filename"]
            await self.progress(ctx, "parse", f"Parsing {name}", 8 + 37 * idx / len(evidence_ids), evidence_id=ev_id)
            try:
                path = await asyncio.to_thread(ctx.evidence.resolve_copy, ev_id)
            except Exception as exc:
                ds._limit(f"Network evidence {name} could not be verified/opened: {exc}")
                continue
            try:
                stats = await asyncio.to_thread(self._parse_evidence, path, ev, ds, ev_id, ctx)
            except Exception as exc:
                logger.exception("failed to parse network evidence %s", name)
                stats = {"format": "error", "error": f"{type(exc).__name__}: {exc}", "rows": 0, "skipped": 0}
                ds._limit(f"Network evidence {name} could not be parsed: {type(exc).__name__}: {str(exc)[:200]}")
                await self.emit_finding(
                    ctx, title=f"Network evidence parse failure: {name}"[:280],
                    description=f"Evidence {ev_id} ({name}) could not be fully parsed: {type(exc).__name__}: {str(exc)[:400]}. "
                                "No findings were fabricated for this file.",
                    artifact_type="tool_limitation", severity="medium", confidence="high",
                    classification=Classification.CONFIRMED_OBSERVATION.value, tool="network parsers",
                    evidence_id=ev_id, dedupe_key=f"net-parse-fail:{ev_id}",
                )
                state["findings"] += 1
            stats["evidence_id"] = ev_id
            stats["filename"] = name
            ds.add_source(name, str(stats.get("format", "unknown")), int(stats.get("rows", stats.get("packets", 0)) or 0),
                          [stats["error"]] if stats.get("error") else [])
            if ds.sources:
                ds.sources[-1]["evidence_id"] = ev_id
            if stats.get("error"):
                ds._limit(f"{name}: {stats['error']}")
            if stats.get("truncated"):
                ds._limit(f"{name}: capture was truncated at the packet cap; later packets were not analysed")
            elif stats.get("format") == "unknown":
                ds._limit(f"{name}: format not recognised as a supported PCAP/PCAPNG/Zeek/Suricata/NetFlow/firewall/proxy/HTTP log; file was not analysed")

        # Evidence overview finding (always emitted, even on parse failure)
        src_lines = []
        for s in ds.sources:
            warn = (" | warning: " + "; ".join(s["warnings"])) if s.get("warnings") else ""
            src_lines.append(f"- {s['name']}: format={s['format']}, records={s['records']}{warn}")
        await self.emit_finding(
            ctx, title="Network evidence parsing overview",
            description=(
                f"Parsed {len(ds.sources)} network evidence source(s):\n" + ("\n".join(src_lines) or "- none parsed")
                + f"\nAggregated: {ds.counters['flows']} flow records, {ds.counters['dns']} DNS records, "
                f"{ds.counters['http']} HTTP records, {ds.counters['tls']} TLS SNI records, {ds.counters['alerts']} IDS alerts, "
                f"{ds.counters['file_hashes']} IDS file-hash records, {ds.counters['extracted']} HTTP payloads extracted."
                + ("\nLimitations: " + "; ".join(ds.limitations) if ds.limitations else "")
            ),
            artifact_type="network_overview", severity="info", confidence="high",
            classification=Classification.CONFIRMED_OBSERVATION.value, tool="Scapy + Zeek/Suricata/NetFlow parsers",
            evidence_id=ds.sources[0]["evidence_id"] if ds.sources else (evidence_ids[0] if evidence_ids else None),
            supporting_evidence=[{"type": "network_sources", "sources": ds.sources,
                                  "counters": dict(ds.counters), "limitations": list(ds.limitations)}],
            dedupe_key=f"net-overview:{ctx.investigation_id}:{','.join(sorted(e['evidence_id'] for e in ds.sources))}",
        )
        state["findings"] += 1

        # Heuristic analysis
        await self.progress(ctx, "analyze", "Running deterministic network heuristics", 50)
        ip_domains = self._build_ip_domains(ds)
        ti = self._load_threat_intel(ctx)
        analysis_steps = [
            ("flows", self._analyze_suspicious_ports, 55),
            ("beaconing", self._analyze_beaconing, 62),
            ("scans", self._analyze_scans, 68),
            ("dns", self._analyze_dns, 74),
            ("http", self._analyze_http, 80),
            ("extracted", self._analyze_extracted, 86),
            ("ids", self._analyze_ids, 91),
            ("firewall", self._analyze_firewall, 94),
            ("lateral", self._analyze_lateral, 96),
            ("exfil", self._analyze_exfiltration, 97),
            ("ti", self._apply_threat_intel, 98),
        ]
        for label, fn, pct in analysis_steps:
            ctx.raise_if_cancelled()
            try:
                await fn(ctx, ds, state, ip_domains, ti)
            except Exception as exc:  # one heuristic failing must not abort the agent
                logger.exception("network heuristic %s failed", label)
                ds._limit(f"Heuristic '{label}' failed internally: {type(exc).__name__}: {str(exc)[:160]}")
                state["findings"] += 0
            await self.progress(ctx, f"analyze_{label}", f"Completed heuristic: {label}", pct)

        duration = round(time.monotonic() - started, 2)
        tools = ["Scapy"] + sorted({s["format"] for s in ds.sources if s["format"] not in ("pcap", "pcapng", "unknown", "error")})
        await self.emit_finding(
            ctx, title="Network analysis summary",
            description=(
                f"Network Agent completed in {duration}s over {len(ds.sources)} source(s). "
                f"Records: flows={ds.counters['flows']}, dns={ds.counters['dns']}, http={ds.counters['http']}, "
                f"tls={ds.counters['tls']}, alerts={ds.counters['alerts']}, file_hashes={ds.counters['file_hashes']}, "
                f"extracted_payloads={ds.counters['extracted']}. Findings emitted by heuristics: {state['findings']}. "
                f"Malware candidates published: {state['candidates']}. Threat-intel file: {'loaded' if ti else 'not configured'}. "
                f"Limitations: {'; '.join(ds.limitations) if ds.limitations else 'none recorded'}."
            ),
            artifact_type="network_summary", severity="info", confidence="high",
            classification=Classification.CONFIRMED_OBSERVATION.value, tool=", ".join(tools),
            evidence_id=ds.sources[0]["evidence_id"] if ds.sources else evidence_ids[0],
            supporting_evidence=[{"type": "network_summary", "counters": dict(ds.counters),
                                  "limitations": list(ds.limitations), "duration_seconds": duration}],
            dedupe_key=f"net-summary:{ctx.investigation_id}:{','.join(sorted(e['evidence_id'] for e in ds.sources))}",
        )
        state["findings"] += 1
        await self.progress(ctx, "done", "Network analysis complete", 100)
        return {"processed_evidence": len(evidence_ids), "counters": dict(ds.counters),
                "findings": state["findings"], "candidates": state["candidates"],
                "limitations": list(ds.limitations), "duration_seconds": duration}

    # ------------------------------------------------------------------ #
    # parsing
    # ------------------------------------------------------------------ #
    @staticmethod
    def _parse_evidence(path: Path, ev: Dict[str, Any], ds: NetworkDataset, ev_id: str, ctx: AgentContext) -> Dict[str, Any]:
        name = ev["original_filename"]
        with open(path, "rb") as fh:
            head = fh.read(8)
        is_pcap = head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                               b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a")
        if is_pcap:
            max_obj = int(ctx.settings.max_extract_mb) * 1024 * 1024
            stats = pcap_parser.parse_pcap(str(path), ds, ev_id, max_obj)
            stats.setdefault("rows", stats.get("packets", 0))
            # evidence timestamps for capture window are stored on the evidence metadata
            if stats.get("first_epoch") or stats.get("last_epoch"):
                try:
                    existing = ctx.db.get_evidence(ev_id) or {}
                    md = dict(existing.get("metadata") or {})
                    md["capture_start_utc"] = epoch_iso(stats.get("first_epoch"))
                    md["capture_end_utc"] = epoch_iso(stats.get("last_epoch"))
                    md["packet_count"] = stats.get("packets", 0)
                    ctx.db.update_evidence(ev_id, metadata_json=md)
                except Exception:
                    pass
            return stats
        stats = log_parsers.parse_log_file(Path(path), ds, ev_id, name)
        return stats

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #
    def _build_ip_domains(self, ds: NetworkDataset) -> Dict[str, Set[str]]:
        mapping: Dict[str, Set[str]] = defaultdict(set)
        for rec in ds.dns_records:
            for ans in rec.get("answers") or []:
                ip = normalize_ip(str(ans).replace("CNAME:", ""))
                if ip and rec.get("query"):
                    mapping[ip].add(rec["query"])
        for rec in ds.tls_records:
            if rec.get("dst_ip") and rec.get("sni"):
                mapping[rec["dst_ip"]].add(rec["sni"])
        for rec in ds.http_records:
            host = (rec.get("host") or "").lower()
            if host and not _is_ip(host) and rec.get("dst_ip"):
                mapping[rec["dst_ip"]].add(host)
        return mapping

    def _load_threat_intel(self, ctx: AgentContext) -> Dict[Tuple[str, str], Dict[str, Any]]:
        path = ctx.settings.threat_intel_file
        if not path:
            return {}
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception as exc:
            logger.warning("threat intel file could not be loaded: %s", exc)
            return {}
        out: Dict[Tuple[str, str], Dict[str, Any]] = {}
        if isinstance(raw, dict):
            for kind, values in raw.items():
                kind_l = str(kind).lower()
                if isinstance(values, dict):
                    for value, info in values.items():
                        entry = info if isinstance(info, dict) else {"label": str(info)}
                        out[(kind_l, str(value).lower())] = entry
                elif isinstance(values, list):
                    for info in values:
                        if isinstance(info, dict) and info.get("value"):
                            out[(kind_l, str(info["value"]).lower())] = info
        elif isinstance(raw, list):
            for info in raw:
                if isinstance(info, dict) and info.get("type") and info.get("value"):
                    out[(str(info["type"]).lower(), str(info["value"]).lower())] = info
        return out

    def _ip_obs(self, ip: str, context: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        norm = normalize_ip(ip)
        if not norm:
            return None
        return {"kind": "ip", "value": ip, "context": context or {}}

    def _domain_obs(self, domain: str, context: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        d = (domain or "").strip().lower().rstrip(".")
        if not d or _is_ip(d) or "." not in d:
            return None
        return {"kind": "domain", "value": d, "context": context or {}}

    def _obs_for_ip(self, ip: str, ip_domains: Dict[str, Set[str]], context: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        o = self._ip_obs(ip, context)
        if o:
            out.append(o)
        for d in sorted(ip_domains.get(normalize_ip(ip) or "", set()))[:5]:
            if not _benign_domain(d):
                do = self._domain_obs(d, context)
                if do:
                    out.append(do)
        return out

    def _domains_for_ip(self, ip: str, ip_domains: Dict[str, Set[str]]) -> List[str]:
        return sorted(d for d in ip_domains.get(normalize_ip(ip) or "", set()) if not _benign_domain(d))[:5]

    async def _emit(self, ctx: AgentContext, state: Dict[str, Any], **kwargs) -> Optional[Dict[str, Any]]:
        if state["findings"] > 3000:
            if not any("finding cap" in l for l in state["limitations"]):
                state["limitations"].append("Network finding cap (3000) reached; additional findings were suppressed")
            return None
        f = await self.emit_finding(ctx, **kwargs)
        state["findings"] += 1
        return f

    # ------------------------------------------------------------------ #
    # 1. suspicious ports on external flows
    # ------------------------------------------------------------------ #
    async def _analyze_suspicious_ports(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                                        ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        groups: Dict[Tuple[str, str, int, str], Dict[str, Any]] = {}
        for flow in ds.flows.values():
            src_pub, dst_pub = is_public_ip(flow.src_ip), is_public_ip(flow.dst_ip)
            if not (src_pub or dst_pub):
                continue
            outbound = (not src_pub) and dst_pub
            inbound = src_pub and (not dst_pub)
            if not (outbound or inbound):
                continue
            meta = SUSPICIOUS_PORTS.get(flow.dst_port)
            if outbound and meta:
                key = (flow.src_ip, flow.dst_ip, flow.dst_port, flow.proto)
                g = groups.setdefault(key, {"severity": meta[0], "reasons": [], "flows": [], "dir": "outbound"})
                g["flows"].append(flow)
                if meta[1] not in g["reasons"]:
                    g["reasons"].append(meta[1])
                g["severity"] = "high" if "high" in (g["severity"], meta[0]) else (meta[0] if "medium" in (g["severity"], meta[0]) else g["severity"])
            elif inbound and flow.dst_port in INBOUND_ADMIN_PORTS and (flow.bytes_rev > 0 or flow.bytes_fwd > 0 or flow.packets_rev > 0):
                key = (flow.src_ip, flow.dst_ip, flow.dst_port, flow.proto)
                g = groups.setdefault(key, {"severity": "medium", "reasons": [f"inbound traffic to administration/service port {flow.dst_port}"], "flows": [], "dir": "inbound"})
                g["flows"].append(flow)
        emitted = 0
        for (src, dst, dport, proto), g in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2]))[:MAX_FINDINGS_PER_RULE]:
            flows = g["flows"]
            first = min((f.first_epoch for f in flows if f.first_epoch is not None), default=None)
            last = max((f.last_epoch for f in flows if f.last_epoch is not None), default=None)
            sent = sum(f.bytes_fwd for f in flows)
            recv = sum(f.bytes_rev for f in flows)
            ev_id = flows[0].source or None
            domains = self._domains_for_ip(dst, ip_domains) + self._domains_for_ip(src, ip_domains)
            subject_ip = dst if g["dir"] == "outbound" else src
            subject = f"{subject_ip}:{dport}/{proto}"
            title = (f"Outbound connection to unusual external endpoint {subject}" if g["dir"] == "outbound"
                     else f"Inbound connection from external host {subject} to internal port {dport}")
            desc = (
                f"{len(flows)} aggregated flow(s) {g['dir']} between {src} and {dst} on port {dport}/{proto}. "
                f"Reason flagged: {'; '.join(g['reasons'])}. "
                f"Traffic: {_fmt_bytes(sent)} sent, {_fmt_bytes(recv)} received, first seen {epoch_iso(first) or 'unknown'}, "
                f"last seen {epoch_iso(last) or 'unknown'}."
            )
            if domains:
                desc += f" Domain names associated with these IPs from DNS/HTTP/TLS telemetry: {', '.join(domains)}."
            desc += (" This is a port/behaviour heuristic, not proof of malicious activity; validate the destination and "
                     "correlate with host and malware findings.")
            observables = self._obs_for_ip(src, ip_domains, {"direction": g["dir"]}) + self._obs_for_ip(dst, ip_domains, {"direction": g["dir"]})
            iocs = []
            if is_public_ip(subject_ip):
                iocs.append({"type": "ip", "value": subject_ip})
            for d in domains:
                iocs.append({"type": "domain", "value": d})
            await self._emit(
                ctx, state, title=title[:280], description=desc, artifact_type="suspicious_network_connection",
                severity=g["severity"], confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic network heuristics (port analysis)", evidence_id=ev_id,
                timestamp=epoch_iso(first), supporting_evidence=[{
                    "type": "aggregated_flows", "direction": g["dir"], "src_ip": src, "dst_ip": dst,
                    "dst_port": dport, "proto": proto, "flow_count": len(flows),
                    "bytes_sent": sent, "bytes_received": recv, "first_seen": epoch_iso(first),
                    "last_seen": epoch_iso(last), "reasons": g["reasons"],
                    "flows": [f.to_dict() for f in flows[:5]],
                }], iocs=iocs[:20], observables=observables,
                dedupe_key=f"net-port:{src}:{dst}:{dport}:{proto}:{g['dir']}",
            )
            emitted += 1
        if emitted:
            await self.progress(ctx, "port_findings", f"Flagged {emitted} unusual-port flow groups", 60)

    # ------------------------------------------------------------------ #
    # 2. beaconing detection
    # ------------------------------------------------------------------ #
    async def _analyze_beaconing(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                                 ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        min_conns = int(ctx.settings.beacon_min_connections)
        candidates: List[Tuple[float, Tuple[str, str, int, str], Dict[str, Any]]] = []
        for key, times in ds.conn_times.items():
            src, dst, dport, proto = key[:4]
            if not is_public_ip(dst) or is_public_ip(src):
                continue
            ts = sorted(t for t in times if t is not None)
            if len(ts) < min_conns:
                continue
            diffs = [b - a for a, b in zip(ts, ts[1:]) if b > a]
            if len(diffs) < min_conns - 1:
                continue
            span = ts[-1] - ts[0]
            mean = statistics.fmean(diffs)
            stdev = statistics.pstdev(diffs)
            cv = (stdev / mean) if mean > 0 else 99.0
            too_fast = mean < 2.0 and span < 120.0
            if span < 60.0 or too_fast:
                continue
            if cv <= 0.35:
                candidates.append((cv, key, {"times": ts, "diffs": diffs, "mean": mean, "stdev": stdev,
                                             "cv": cv, "span": span}))
        candidates.sort(key=lambda item: (item[0], item[1]))
        for cv, key, info in candidates[:MAX_FINDINGS_PER_RULE]:
            src, dst, dport, proto = key[:4]
            ev_id = ds.flows.get((proto, src, 0, dst, dport)) or None
            # locate any flow record for this tuple to get the evidence id
            evidence_id = None
            for (p, s, sp, d, dp), fl in ds.flows.items():
                if p == proto and s == src and d == dst and dp == dport:
                    evidence_id = fl.source or evidence_id
                    break
            domains = self._domains_for_ip(dst, ip_domains)
            suspicious_port = dport in SUSPICIOUS_PORTS
            severity = "high" if (cv <= 0.15 or suspicious_port) else "medium"
            first = info["times"][0]
            title = f"Regular periodic connections (possible beaconing): {src} -> {dst}:{dport}/{proto}"
            desc = (
                f"{len(info['times'])} connection attempts from {src} to {dst}:{dport}/{proto} over "
                f"{info['span']:.0f}s exhibit a regular periodic pattern: mean interval {info['mean']:.2f}s, "
                f"standard deviation {info['stdev']:.2f}s, coefficient of variation {info['cv']:.2f}. "
                f"First seen {epoch_iso(first)}, last {epoch_iso(info['times'][-1])}. "
                + (f"Associated domains: {', '.join(domains)}. " if domains else "")
                + ("The destination port is also on the unusual-port watch list. " if suspicious_port else "")
                + "Periodic connections are a behavioural indicator commonly seen in C2 beaconing, but scheduled "
                  "software updates and telemetry can look similar. This is not proof of compromise."
            )
            obs = self._obs_for_ip(dst, ip_domains, {"role": "beacon_destination"}) + self._obs_for_ip(src, ip_domains, {"role": "beacon_source"})
            iocs = [{"type": "ip", "value": dst}] + [{"type": "domain", "value": d} for d in domains]
            await self._emit(
                ctx, state, title=title[:280], description=desc, artifact_type="possible_beaconing",
                severity=severity, confidence="medium" if info["cv"] > 0.12 else "medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic timing statistics (connection intervals)", evidence_id=evidence_id,
                timestamp=epoch_iso(first), supporting_evidence=[{
                    "type": "beacon_statistics", "src_ip": src, "dst_ip": dst, "dst_port": dport, "proto": proto,
                    "connection_count": len(info["times"]), "span_seconds": round(info["span"], 2),
                    "mean_interval_s": round(info["mean"], 3), "stdev_interval_s": round(info["stdev"], 3),
                    "coefficient_of_variation": round(info["cv"], 3),
                    "sample_intervals_s": [round(d, 3) for d in info["diffs"][:15]],
                    "sample_timestamps_utc": [epoch_iso(t) for t in info["times"][:15]],
                }], mitre=["T1071", "T1571"], iocs=iocs, observables=obs,
                dedupe_key=f"net-beacon:{src}:{dst}:{dport}:{proto}",
            )

    # ------------------------------------------------------------------ #
    # 3. port scans & sweeps
    # ------------------------------------------------------------------ #
    async def _analyze_scans(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                             ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        min_ports = int(ctx.settings.scan_min_ports)
        min_hosts = int(ctx.settings.scan_min_hosts)
        # ---- per source/destination port diversity from SYN packets ----
        for (src, dst), ports in sorted(ds.scan_ports.items()):
            if len(ports) < min_ports:
                continue
            no_resp = 0
            for p in ports:
                responded = False
                for (proto, s, sp, d, dp), fl in ds.flows.items():
                    if proto == "tcp" and s == src and d == dst and dp == p and (fl.bytes_rev > 0 or fl.packets_rev > 0):
                        responded = True
                        break
                if not responded:
                    no_resp += 1
            if no_resp < max(3, int(len(ports) * 0.6)):
                continue
            evidence_id = None
            readable = sorted(ports)
            for (proto, s, sp, d, dp), fl in ds.flows.items():
                if proto == "tcp" and s == src and d == dst and dp in ports:
                    evidence_id = fl.source or evidence_id
                    break
            sev = "high" if is_public_ip(dst) and not is_public_ip(src) else "medium"
            await self._emit(
                ctx, state, title=f"Possible TCP port scan: {src} -> {dst} ({len(ports)} destination ports)"[:280],
                description=(
                    f"{src} sent TCP SYN probes to {len(ports)} distinct destination ports on {dst}; {no_resp} of those "
                    f"ports show no response traffic in the captured data. Sample ports: {', '.join(str(p) for p in readable[:25])}. "
                    "This is a behavioural network scan indicator; verify whether the source is an authorised scanner."
                ),
                artifact_type="port_scan", severity=sev, confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic packet/flow analysis (SYN fan-out)", evidence_id=evidence_id,
                supporting_evidence=[{"type": "scan_observation", "src_ip": src, "dst_ip": dst,
                                      "distinct_ports": len(ports), "ports_without_response": no_resp,
                                      "ports_sample": readable[:100]}],
                mitre=["T1046"], iocs=[{"type": "ip", "value": src}, {"type": "ip", "value": dst}],
                observables=self._obs_for_ip(src, ip_domains) + self._obs_for_ip(dst, ip_domains),
                dedupe_key=f"net-scan:vertical:{src}:{dst}",
            )
        # ---- horizontal scan: one source -> many hosts on same port ----
        host_ports: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
        for (src, dst), ports in ds.scan_ports.items():
            for p in ports:
                host_ports[(src, p)].add(dst)
        for (src, p), hosts in sorted(host_ports.items()):
            if len(hosts) >= min_hosts:
                evidence_id = None
                for (proto, s, sp, d, dp), fl in ds.flows.items():
                    if proto == "tcp" and s == src and dp == p and d in hosts:
                        evidence_id = fl.source or evidence_id
                        break
                await self._emit(
                    ctx, state, title=f"Possible horizontal port sweep: {src} -> {len(hosts)} hosts on port {p}"[:280],
                    description=(
                        f"{src} sent TCP SYN probes to {len(hosts)} distinct hosts on destination port {p}: "
                        f"{', '.join(sorted(hosts)[:12])}{' ...' if len(hosts) > 12 else ''}. "
                        "One-to-many probing of a single service port is a classic discovery/lateral-movement pattern."
                    ),
                    artifact_type="port_scan", severity="medium", confidence="medium",
                    classification=Classification.SUSPICIOUS_INDICATOR.value,
                    tool="deterministic packet/flow analysis (host fan-out)", evidence_id=evidence_id,
                    supporting_evidence=[{"type": "horizontal_scan", "src_ip": src, "dst_port": p,
                                          "host_count": len(hosts), "hosts_sample": sorted(hosts)[:50]}],
                    mitre=["T1046", "T1018"], iocs=[{"type": "ip", "value": src}],
                    observables=self._obs_for_ip(src, ip_domains) + [o for h in sorted(hosts)[:10] for o in self._obs_for_ip(h, ip_domains)],
                    dedupe_key=f"net-scan:horizontal:{src}:{p}",
                )
        # ---- firewall-block sweep evidence ----
        blocks = [n for n in ds.notices if n.get("kind") == "firewall_block"]
        by_pair: Dict[Tuple[str, str], Set[int]] = defaultdict(set)
        srcs: Dict[Tuple[str, str], Set[str]] = defaultdict(set)
        by_src_port: Dict[Tuple[str, int], Set[str]] = defaultdict(set)
        for n in blocks:
            try:
                dp = int(n.get("dst_port") or 0)
            except (TypeError, ValueError):
                dp = 0
            by_pair[(str(n.get("src_ip")), str(n.get("dst_ip")))].add(dp)
            by_src_port[(str(n.get("src_ip")), dp)].add(str(n.get("dst_ip")))
            srcs[(str(n.get("src_ip")), str(n.get("dst_ip")))].add(str(n.get("dst_ip")))
        for (src, dst), ports in sorted(by_pair.items()):
            if len(ports) >= min_ports:
                ev_id = next((n.get("source") for n in blocks if str(n.get("src_ip")) == src and str(n.get("dst_ip")) == dst), None)
                ts_list = [parse_epoch(n.get("ts")) for n in blocks if str(n.get("src_ip")) == src and str(n.get("dst_ip")) == dst]
                ts_list = sorted(t for t in ts_list if t is not None)
                await self._emit(
                    ctx, state, title=f"Blocked port sweep in firewall logs: {src} -> {dst} ({len(ports)} ports)"[:280],
                    description=(
                        f"Firewall logs record {len(ports)} distinct destination ports blocked from {src} to {dst}. "
                        f"Sample ports: {', '.join(str(p) for p in sorted(ports)[:25])}. "
                        + (f"Blocked events span {epoch_iso(ts_list[0])} to {epoch_iso(ts_list[-1])}. " if ts_list else "")
                        + "The firewall prevented these connections; the sweep itself is a reconnaissance/scan indicator."
                    ),
                    artifact_type="port_scan", severity="medium", confidence="high",
                    classification=Classification.SUSPICIOUS_INDICATOR.value,
                    tool="deterministic firewall log analysis", evidence_id=ev_id,
                    timestamp=epoch_iso(ts_list[0]) if ts_list else None,
                    supporting_evidence=[{"type": "firewall_blocks", "src_ip": src, "dst_ip": dst,
                                          "distinct_ports": len(ports), "ports_sample": sorted(ports)[:100],
                                          "blocked_events": sum(1 for n in blocks if str(n.get("src_ip")) == src and str(n.get("dst_ip")) == dst)}],
                    mitre=["T1046"], iocs=[{"type": "ip", "value": src}, {"type": "ip", "value": dst}],
                    observables=self._obs_for_ip(src, ip_domains) + self._obs_for_ip(dst, ip_domains),
                    dedupe_key=f"net-scan:fw:{src}:{dst}",
                )
        for (src, p), hosts in sorted(by_src_port.items()):
            if len(hosts) >= min_hosts:
                ev_id = next((n.get("source") for n in blocks if str(n.get("src_ip")) == src and str(n.get("dst_port")) == p), None)
                await self._emit(
                    ctx, state, title=f"Blocked horizontal sweep in firewall logs: {src} -> {len(hosts)} hosts on port {p}"[:280],
                    description=f"Firewall logs record blocked connection attempts from {src} to {len(hosts)} distinct hosts on port {p}. "
                                "This one-to-many blocked pattern is consistent with host/service discovery.",
                    artifact_type="port_scan", severity="medium", confidence="high",
                    classification=Classification.SUSPICIOUS_INDICATOR.value,
                    tool="deterministic firewall log analysis", evidence_id=ev_id,
                    supporting_evidence=[{"type": "firewall_blocks", "src_ip": src, "dst_port": p,
                                          "host_count": len(hosts), "hosts_sample": sorted(hosts)[:50]}],
                    mitre=["T1046"], iocs=[{"type": "ip", "value": src}],
                    observables=self._obs_for_ip(src, ip_domains),
                    dedupe_key=f"net-scan:fw-horizontal:{src}:{p}",
                )

    # ------------------------------------------------------------------ #
    # 4. DNS heuristics
    # ------------------------------------------------------------------ #
    async def _analyze_dns(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                           ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        by_base: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for rec in ds.dns_records:
            q = rec.get("query") or ""
            if not q or _is_ip(q) or q.endswith((".arpa", ".local", ".lan", ".internal", ".home.arpa")):
                continue
            if rec.get("qtype") == "ANSWER":
                continue
            if _benign_domain(q):
                continue
            by_base[_base_domain(q)].append(rec)

        for base, recs in sorted(by_base.items()):
            queries = sorted({r["query"] for r in recs})
            # (a) long / high-entropy subdomain labels
            flagged_long: List[Dict[str, Any]] = []
            for r in recs:
                q = r["query"]
                labels = q.split(".")
                if len(labels) < 3:
                    continue
                sub = ".".join(labels[:-2]) if not (labels[-2] in ("co", "com", "org", "net") and len(labels[-1]) == 2) else ".".join(labels[:-3])
                longest = max(labels[:-2], key=len, default="")
                if longest and (len(longest) >= 28 or (len(longest) >= 18 and _entropy(longest) >= 3.6)):
                    flagged_long.append(r)
            if flagged_long:
                sample = flagged_long[:3]
                q0 = sample[0]
                labels0 = q0["query"].split(".")
                longest0 = max(labels0[:-2], key=len, default="")
                ent = _entropy(longest0)
                tspec = "TXT/NULL" if q0.get("qtype") in ("TXT", "NULL", "ANY") else q0.get("qtype", "")
                dns_obs: List[Dict[str, Any]] = []
                for rr in sample:
                    o = self._domain_obs(rr["query"])
                    if o:
                        dns_obs.append(o)
                    for ans in (rr.get("answers") or [])[:2]:
                        if str(ans).startswith("CNAME"):
                            continue
                        ip_ans = normalize_ip(str(ans))
                        if ip_ans:
                            io_ = self._ip_obs(ip_ans)
                            if io_:
                                dns_obs.append(io_)
                if q0.get("src_ip"):
                    io_ = self._ip_obs(q0["src_ip"])
                    if io_:
                        dns_obs.append(io_)
                await self._emit(
                    ctx, state, title=f"Long/high-entropy DNS subdomain label under {base} (possible DGA or DNS tunneling)"[:280],
                    description=(
                        f"{len(flagged_long)} DNS quer{'y' if len(flagged_long) == 1 else 'ies'} for {base} use unusually long or "
                        f"high-entropy subdomain labels. Example: '{q0['query']}' (query type {tspec or 'unknown'}, longest label "
                        f"{len(longest0)} chars, entropy {ent:.2f} bits/char), observed {q0.get('timestamp') or 'at an unknown time'} "
                        f"from {q0.get('src_ip') or 'unknown source'}. Other samples: "
                        + "; ".join(r["query"][:120] for r in sample[1:]) + ". "
                        "Long random-looking labels are used by DGA domains and by DNS tunnelling/exfiltration; some CDNs and "
                        "security products do this legitimately. Treat as a suspicious indicator until validated."
                    ),
                    artifact_type="dns_anomaly", severity="medium", confidence="low" if ent < 3.6 else "medium",
                    classification=Classification.SUSPICIOUS_INDICATOR.value,
                    tool="deterministic DNS label/entropy analysis", evidence_id=q0.get("source"),
                    timestamp=q0.get("timestamp"), supporting_evidence=[{
                        "type": "dns_queries", "base_domain": base, "query_count": len(flagged_long),
                        "samples": [{"query": r["query"], "qtype": r.get("qtype"), "timestamp": r.get("timestamp"),
                                     "src_ip": r.get("src_ip"), "answers": r.get("answers", [])[:4]} for r in sample],
                        "longest_label_length": len(longest0), "entropy_bits_per_char": round(ent, 3),
                    }], mitre=["T1071.004", "T1568.002"],
                    iocs=[{"type": "domain", "value": q0["query"]}] + [{"type": "domain", "value": r["query"]} for r in sample[1:]],
                    observables=dns_obs,
                    dedupe_key=f"net-dns-long:{base}",
                )
            # (b) many unique subdomains under one base domain
            uniq = {r["query"] for r in recs if r["query"] != base}
            if len(uniq) >= 12:
                first_rec = recs[0]
                await self._emit(
                    ctx, state, title=f"High volume of unique subdomains under {base} (possible DNS tunnelling or DGA)"[:280],
                    description=(
                        f"{len(uniq)} distinct subdomains of {base} were resolved in the captured DNS telemetry "
                        f"(e.g. {', '.join(sorted(uniq)[:5])}). High subdomain cardinality under a single base domain is "
                        "characteristic of DNS tunnelling, DGA activity or algorithmically generated content-delivery hostnames. "
                        "This is a statistical indicator, not proof of maliciousness."
                    ),
                    artifact_type="dns_anomaly", severity="medium", confidence="medium",
                    classification=Classification.SUSPICIOUS_INDICATOR.value,
                    tool="deterministic DNS cardinality analysis", evidence_id=first_rec.get("source"),
                    timestamp=first_rec.get("timestamp"), supporting_evidence=[{
                        "type": "dns_subdomain_volume", "base_domain": base, "unique_subdomains": len(uniq),
                        "sample": sorted(uniq)[:30], "source_ips": sorted({r.get("src_ip") for r in recs if r.get("src_ip")})[:10],
                    }], mitre=["T1071.004", "T1568.002"],
                    iocs=[{"type": "domain", "value": base}] + [{"type": "domain", "value": q} for q in sorted(uniq)[:5]],
                    observables=[self._domain_obs(q) for q in sorted(uniq)[:15]] + [self._domain_obs(base)],
                    dedupe_key=f"net-dns-volume:{base}",
                )
            # (c) TXT/NULL queries with long payloads (tunnel indicator)
            txt_long = [r for r in recs if r.get("qtype") in ("TXT", "NULL") and (len(r["query"]) >= 40 or any(len(lbl) >= 20 for lbl in r["query"].split(".")))]
            if txt_long:
                r0 = txt_long[0]
                await self._emit(
                    ctx, state, title=f"Unusually long TXT/NULL DNS queries under {base}"[:280],
                    description=(
                        f"{len(txt_long)} TXT/NULL-type DNS queries with long names were observed under {base}. "
                        f"Example: '{r0['query'][:200]}' at {r0.get('timestamp') or 'unknown time'}. "
                        "Long TXT/NULL queries can carry encoded data (DNS tunnelling); they are also used by some "
                        "legitimate verification services."
                    ),
                    artifact_type="dns_anomaly", severity="medium", confidence="low",
                    classification=Classification.SUSPICIOUS_INDICATOR.value,
                    tool="deterministic DNS query-type analysis", evidence_id=r0.get("source"),
                    timestamp=r0.get("timestamp"), supporting_evidence=[{
                        "type": "dns_tunnel_queries", "base_domain": base, "count": len(txt_long),
                        "samples": [{"query": r["query"][:300], "qtype": r.get("qtype"), "timestamp": r.get("timestamp")} for r in txt_long[:8]],
                    }], mitre=["T1071.004", "T1048.003"],
                    observables=[self._domain_obs(r["query"]) for r in txt_long[:8]] + [self._domain_obs(base)],
                    dedupe_key=f"net-dns-txt:{base}",
                )

        # (d) observed external DNS resolutions (factual, information-only; feeds correlation)
        res_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for rec in ds.dns_records:
            q = rec.get("query") or ""
            if not q or _is_ip(q) or _benign_domain(q):
                continue
            answers = [a for a in (normalize_ip(x) for x in (rec.get("answers") or [])) if a]
            if answers:
                res_groups[q].append(rec)
        for q, recs in sorted(res_groups.items())[:MAX_FINDINGS_PER_RULE]:
            r0 = recs[0]
            answers = sorted({a for r in recs for a in (normalize_ip(x) for x in (r.get("answers") or [])) if a})
            public_answers = [a for a in answers if is_public_ip(a)]
            if not public_answers:
                continue
            obs = [self._domain_obs(q)]
            for a in public_answers[:5]:
                obs.extend(self._obs_for_ip(a, ip_domains))
            for rec in recs[:2]:
                if rec.get("src_ip"):
                    obs.extend(self._obs_for_ip(rec["src_ip"], ip_domains))
            await self._emit(
                ctx, state,
                title=f"DNS resolution observed: {q} -> {', '.join(public_answers[:3])}"[:280],
                description=(
                    f"DNS records show {q} resolved to {', '.join(answers[:6])} ({len(recs)} record(s)); "
                    f"first observed {r0.get('timestamp') or 'unknown time'}"
                    + (f" from {r0.get('src_ip')}" if r0.get("src_ip") else "") + ". "
                    "This is an observed resolution only; a domain resolving to a public IP is not by itself malicious "
                    "and no reputation is inferred. Correlate with HTTP/TLS activity, host processes and file activity."
                ),
                artifact_type="dns_resolution", severity="info", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value,
                tool="deterministic DNS log/capture analysis", evidence_id=r0.get("source"),
                timestamp=r0.get("timestamp"),
                supporting_evidence=[{"type": "dns_resolution", "query": q, "answers": answers[:10],
                                      "count": len(recs), "src_ips": sorted({r.get("src_ip") for r in recs if r.get("src_ip")})[:10],
                                      "timestamps": [r.get("timestamp") for r in recs[:5]]}],
                mitre=[], iocs=[{"type": "domain", "value": q}] + [{"type": "ip", "value": a} for a in public_answers[:5]],
                observables=obs, dedupe_key=f"net-dns-res:{q}",
            )

    # ------------------------------------------------------------------ #
    # 5. HTTP heuristics
    # ------------------------------------------------------------------ #
    async def _analyze_http(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                            ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        extracted_by_key: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for item in ds.extracted:
            from urllib.parse import urlsplit
            try:
                u = urlsplit(item.get("url") or "")
                extracted_by_key[(u.hostname or item.get("host") or "", u.path or item.get("uri") or "")] = item
            except ValueError:
                pass
        # ---- scripted / non-browser user agents (aggregated per src+dst+host+ua) ----
        ua_groups: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
        for rec in ds.http_records:
            ua = rec.get("user_agent") or ""
            if not ua:
                continue
            if SCRIPTED_UA_RE.search(ua) or STRONG_DOWNLOADER_UA_RE.search(ua):
                key = (rec.get("src_ip", ""), rec.get("dst_ip", ""), rec.get("host", ""), ua[:160])
                ua_groups[key].append(rec)
        for (src, dst, host, ua), recs in sorted(ua_groups.items())[:MAX_FINDINGS_PER_RULE]:
            r0 = recs[0]
            strong = bool(STRONG_DOWNLOADER_UA_RE.search(ua))
            domains = self._domains_for_ip(dst, ip_domains) or ([host] if host and not _is_ip(host) else [])
            await self._emit(
                ctx, state, title=f"Scripted HTTP client User-Agent observed: {ua[:80]}"[:280],
                description=(
                    f"{len(recs)} HTTP request(s) from {src} to {dst or host} used the User-Agent '{ua[:200]}'. "
                    f"Example request: {r0.get('method')} {r0.get('url', r0.get('uri'))} at {r0.get('timestamp') or 'unknown time'} "
                    f"(Host: {host or 'n/a'}). Command-line download/scripting user agents are common in both administration "
                    "and attacker tooling (PowerShell/WinHTTP/BITS/certutil are especially associated with download-and-execute chains). "
                    "Correlate with the files and processes on the host."
                ),
                artifact_type="http_user_agent", severity="medium" if strong else "low",
                confidence="medium", classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic HTTP header analysis", evidence_id=r0.get("source"), timestamp=r0.get("timestamp"),
                supporting_evidence=[{"type": "http_user_agent", "user_agent": ua[:300], "count": len(recs),
                                      "host": host, "src_ip": src, "dst_ip": dst,
                                      "samples": [{"method": r.get("method"), "uri": (r.get("uri") or "")[:200],
                                                   "timestamp": r.get("timestamp"), "status": r.get("status"),
                                                   "user_agent": r.get("user_agent")} for r in recs[:5]]}],
                mitre=["T1071.001", "T1105"],
                iocs=[{"type": "ip", "value": dst}] if is_public_ip(dst) else [],
                observables=self._obs_for_ip(src, ip_domains) + self._obs_for_ip(dst, ip_domains) +
                           ([self._domain_obs(host)] if host and not _is_ip(host) else []),
                dedupe_key=f"net-ua:{src}:{dst}:{host}:{stable_hash(ua)}",
            )

        # ---- executable/script downloads & suspicious URIs ----
        dl_groups: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
        suspicious_uri: List[Dict[str, Any]] = []
        uploads: List[Dict[str, Any]] = []
        cred_urls: List[Dict[str, Any]] = []
        for rec in ds.http_records:
            uri = rec.get("uri") or ""
            host = rec.get("host") or ""
            path_only = (uri.split("?", 1)[0] if uri else "")
            fname = path_only.rstrip("/").rsplit("/", 1)[-1]
            ext = _ext_of(fname)
            ctype = (rec.get("content_type") or "").lower()
            is_dl = ext in EXEC_EXTS or any(ctype.startswith(m) for m in EXEC_MIMES) or (
                "attachment" in (rec.get("content_disposition") or "").lower() and bool(re.search(r"\.(exe|dll|scr|ps1|bat|cmd|vbs|js|hta|msi|zip|rar|7z|iso)\b", (rec.get("content_disposition") or ""), re.I)))
            if is_dl:
                dl_groups[(rec.get("src_ip", ""), host or rec.get("dst_ip", ""), rec.get("dst_ip", ""), ext or ctype[:30])].append(rec)
            if uri and SUSPICIOUS_URI_RE.search(uri):
                suspicious_uri.append(rec)
            if uri and CREDENTIAL_QUERY_RE.search(uri):
                cred_urls.append(rec)
            if (rec.get("method") in ("POST", "PUT")) and int(rec.get("request_bytes") or 0) >= 1024 * 1024:
                uploads.append(rec)

        for (src, host, dst, ktype), recs in sorted(dl_groups.items())[:MAX_FINDINGS_PER_RULE]:
            r0 = recs[0]
            from urllib.parse import urlsplit
            purl = (r0.get("uri") or "").split("?", 1)[0]
            ext_item = extracted_by_key.get((host, purl)) or extracted_by_key.get((urlsplit(r0.get("url") or "").hostname or "", purl))
            sha = hashlib.sha256(ext_item["data"]).hexdigest() if ext_item else None
            urls = [r.get("url") or r.get("uri") for r in recs[:6] if r.get("url") or r.get("uri")]
            domains = [d for d in self._domains_for_ip(dst, ip_domains) if d != host]
            await self._emit(
                ctx, state, title=f"Executable/script download over HTTP: {host or dst} {purl[:120]}"[:280],
                description=(
                    f"{len(recs)} HTTP request(s) from {src} to {host or dst} ({dst}) requested a high-risk file type "
                    f"(.{ktype.lstrip('.') if ktype.startswith('.') else ktype}). Example URL: {urls[0] if urls else 'n/a'} "
                    f"(method {r0.get('method')}, status {r0.get('status')}, timestamp {r0.get('timestamp') or 'unknown'}, "
                    f"User-Agent '{r0.get('user_agent') or 'n/a'}'). "
                    + (f"The payload was extracted and hash-verified (SHA-256 {sha}); see the corresponding extraction finding." if sha else
                       "Payload bytes were not available in this evidence (log-only telemetry), so no hash could be computed.")
                    + " Downloading an executable is a factual observation; maliciousness depends on the file content analysis."
                ),
                artifact_type="http_executable_download", severity="high" if ktype in (".exe", ".scr", ".dll", ".msi", ".hta", ".ps1", ".bat", ".cmd", ".vbs", ".js") else "medium",
                confidence="high", classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic HTTP request analysis", evidence_id=r0.get("source"), timestamp=r0.get("timestamp"),
                sha256=sha, supporting_evidence=[{"type": "http_downloads", "host": host, "dst_ip": dst,
                                                  "file_extension": ktype, "count": len(recs),
                                                  "urls": urls, "statuses": [r.get("status") for r in recs[:6]],
                                                  "content_types": sorted({(r.get("content_type") or "")[:80] for r in recs})[:5],
                                                  "extracted_sha256": sha}],
                mitre=["T1105"],
                iocs=[{"type": "url", "value": u} for u in urls if u][:6] + ([{"type": "ip", "value": dst}] if is_public_ip(dst) else []) +
                     ([{"type": "domain", "value": host}] if host and not _is_ip(host) else []) + ([{"type": "sha256", "value": sha}] if sha else []),
                observables=self._obs_for_ip(src, ip_domains) + self._obs_for_ip(dst, ip_domains) +
                           ([self._domain_obs(host)] if host and not _is_ip(host) else []) +
                           [{"kind": "url", "value": u} for u in urls[:3] if u] + ([{"kind": "filename", "value": purl.rsplit("/", 1)[-1]}] if "/" in purl else []),
                dedupe_key=f"net-dl:{src}:{host}:{dst}:{purl}:{ktype}",
            )

        # ---- HTTP on non-standard ports (from notices and http records) ----
        ns_seen: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
        for n in ds.notices:
            if n.get("kind") == "http_nonstandard_port":
                key = (n.get("src_ip", ""), n.get("dst_ip", ""), int(n.get("dst_port") or 0))
                ns_seen.setdefault(key, {"evidence_id": n.get("evidence_id"), "count": 0})["count"] += 1
        for rec in ds.http_records:
            dp = int(rec.get("dst_port") or 0)
            if dp and dp not in HTTP_PORTS and dp not in (443, 8443) and rec.get("source"):
                key = (rec.get("src_ip", ""), rec.get("dst_ip", ""), dp)
                ns_seen.setdefault(key, {"evidence_id": rec.get("source"), "from_log": True})
        for (src, dst, dp), info in sorted(ns_seen.items())[:MAX_FINDINGS_PER_RULE]:
            examples = [r for r in ds.http_records if r.get("src_ip") == src and r.get("dst_ip") == dst and int(r.get("dst_port") or 0) == dp]
            r0 = examples[0] if examples else {}
            await self._emit(
                ctx, state, title=f"HTTP traffic on non-standard port {dp}: {src} -> {dst}"[:280],
                description=(
                    f"HTTP protocol messages were observed between {src} and {dst} on destination port {dp}, which is not a "
                    f"standard HTTP port. {len(examples) or info.get('count', 0)} request/connection record(s); example: "
                    f"{r0.get('method') or ''} {r0.get('uri') or ''} Host: {r0.get('host') or 'n/a'} "
                    f"(User-Agent '{r0.get('user_agent') or 'n/a'}', timestamp {r0.get('timestamp') or 'unknown'}). "
                    "Running HTTP on an unusual port is sometimes used to bypass egress filtering; it is also common in "
                    "legitimate internal applications and proxies."
                ),
                artifact_type="nonstandard_port_protocol", severity="medium", confidence="high" if (examples or info.get("from_log")) else "medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic protocol/port analysis", evidence_id=r0.get("source") or info.get("evidence_id"),
                timestamp=r0.get("timestamp"), supporting_evidence=[{"type": "http_nonstandard_port", "src_ip": src, "dst_ip": dst,
                                                                     "dst_port": dp, "examples": len(examples) or info.get("count", 0),
                                                                     "sample": [{"method": r.get("method"), "uri": (r.get("uri") or "")[:160],
                                                                                 "host": r.get("host"), "user_agent": r.get("user_agent"),
                                                                                 "timestamp": r.get("timestamp")} for r in examples[:4]]}],
                mitre=["T1571"], iocs=[{"type": "ip", "value": dst}] if is_public_ip(dst) else [],
                observables=self._obs_for_ip(src, ip_domains) + self._obs_for_ip(dst, ip_domains),
                dedupe_key=f"net-http-ns:{src}:{dst}:{dp}",
            )

        # ---- suspicious URI patterns (grouped by src+dst+pattern class) ----
        for rec in suspicious_uri[:MAX_FINDINGS_PER_RULE]:
            uri = rec.get("uri") or ""
            matched = SUSPICIOUS_URI_RE.search(uri)
            token = matched.group(0)[:80] if matched else ""
            cred_hit = bool(CREDENTIAL_QUERY_RE.search(uri))
            await self._emit(
                ctx, state, title=f"Suspicious HTTP request pattern: {token or uri[:80]}"[:280],
                description=(
                    f"HTTP request from {rec.get('src_ip')} to {rec.get('dst_ip')} ({rec.get('host') or 'no host'}) matches a "
                    f"suspicious URI pattern: {rec.get('method')} {uri[:300]} at {rec.get('timestamp') or 'unknown time'} "
                    f"(User-Agent '{rec.get('user_agent') or 'n/a'}', status {rec.get('status')}). "
                    + ("The URL query contains a credential-like parameter name; credentials in URLs can leak into logs and "
                       "may indicate credential submission or a credential-harvesting request (the value itself is not reproduced here). "
                       if cred_hit else "")
                    + "URI patterns such as command parameters, traversal sequences or encoded payloads are commonly probed by "
                      "attackers, but can also appear in legitimate application traffic."
                ),
                artifact_type="suspicious_http_request", severity="medium" if cred_hit else "high",
                confidence="low" if cred_hit else "medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic HTTP URI pattern analysis", evidence_id=rec.get("source"), timestamp=rec.get("timestamp"),
                supporting_evidence=[{"type": "http_request", "method": rec.get("method"), "uri": uri[:500],
                                      "host": rec.get("host"), "user_agent": (rec.get("user_agent") or "")[:200],
                                      "status": rec.get("status"), "matched_token": token, "credential_parameter": cred_hit,
                                      "url_value_redacted": bool(cred_hit)}],
                mitre=["T1190", "T1059"] if not cred_hit else ["T1552.001"],
                iocs=([{"type": "url", "value": uri.split("?", 1)[0]}] if uri.startswith("http") else []) +
                     ([{"type": "ip", "value": rec.get("dst_ip")}] if is_public_ip(rec.get("dst_ip") or "") else []),
                observables=self._obs_for_ip(rec.get("src_ip", ""), ip_domains) + self._obs_for_ip(rec.get("dst_ip", ""), ip_domains),
                dedupe_key=f"net-uri:{rec.get('src_ip')}:{rec.get('dst_ip')}:{rec.get('host')}:{token}:{stable_hash(uri[:200], length=10)}",
            )

        # ---- HTTP POST/PUT uploads >= 1 MB ----
        up_groups: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
        for rec in uploads:
            up_groups[(rec.get("src_ip", ""), rec.get("dst_ip", ""), rec.get("host", ""))].append(rec)
        for (src, dst, host), recs in sorted(up_groups.items())[:MAX_FINDINGS_PER_RULE]:
            total = sum(int(r.get("request_bytes") or 0) for r in recs)
            r0 = recs[0]
            await self._emit(
                ctx, state, title=f"Large HTTP upload to {host or dst}: {_fmt_bytes(total)} in {len(recs)} request(s)"[:280],
                description=(
                    f"{src} sent {len(recs)} HTTP {r0.get('method')} request(s) totalling {_fmt_bytes(total)} of request body to "
                    f"{host or dst} ({dst}) between {recs[0].get('timestamp') or 'unknown'} and {recs[-1].get('timestamp') or 'unknown'}. "
                    f"Example: {r0.get('method')} {r0.get('url', r0.get('uri'))} (User-Agent '{r0.get('user_agent') or 'n/a'}'). "
                    "Large outbound HTTP uploads can be legitimate backups/telemetry or data exfiltration; inspect the destination and contents."
                ),
                artifact_type="http_upload", severity="medium", confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic HTTP volume analysis", evidence_id=r0.get("source"), timestamp=r0.get("timestamp"),
                supporting_evidence=[{"type": "http_uploads", "src_ip": src, "dst_ip": dst, "host": host,
                                      "request_count": len(recs), "total_bytes": total,
                                      "samples": [{"method": r.get("method"), "uri": (r.get("uri") or "")[:200],
                                                   "request_bytes": r.get("request_bytes"), "timestamp": r.get("timestamp")} for r in recs[:5]]}],
                mitre=["T1041", "T1567.002"],
                iocs=[{"type": "ip", "value": dst}] + ([{"type": "domain", "value": host}] if host and not _is_ip(host) else []),
                observables=self._obs_for_ip(src, ip_domains) + self._obs_for_ip(dst, ip_domains) +
                           ([self._domain_obs(host)] if host and not _is_ip(host) else []),
                dedupe_key=f"net-upload:{src}:{dst}:{host}",
            )

        # ---- TLS SNI on non-standard ports ----
        tls_ns: Dict[Tuple[str, str, int, str], Dict[str, Any]] = {}
        for rec in ds.tls_records:
            if int(rec.get("dst_port") or 0) not in (443, 8443, 9443, 993, 995, 465, 587, 853):
                tls_ns.setdefault((rec.get("src_ip", ""), rec.get("dst_ip", ""), int(rec.get("dst_port") or 0), rec.get("sni", "")), rec)
        for (src, dst, dp, sni), rec in list(sorted(tls_ns.items()))[:MAX_FINDINGS_PER_RULE]:
            await self._emit(
                ctx, state, title=f"TLS with SNI '{sni}' on non-standard port {dp}"[:280],
                description=(
                    f"A TLS ClientHello from {src} to {dst}:{dp} requested SNI '{sni}' at {rec.get('timestamp') or 'unknown time'}. "
                    "TLS on non-standard ports is used for legitimate services as well as to blend with allowed egress; "
                    "the destination and domain are unverified and are not labelled malicious."
                ),
                artifact_type="tls_nonstandard_port", severity="low", confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic TLS ClientHello SNI parsing", evidence_id=rec.get("source"), timestamp=rec.get("timestamp"),
                supporting_evidence=[{"type": "tls_sni", "sni": sni, "src_ip": src, "dst_ip": dst, "dst_port": dp}],
                mitre=["T1573", "T1571"], iocs=[{"type": "domain", "value": sni}, {"type": "ip", "value": dst}] if is_public_ip(dst) else [{"type": "domain", "value": sni}],
                observables=self._obs_for_ip(src, ip_domains) + self._obs_for_ip(dst, ip_domains) + [self._domain_obs(sni)],
                dedupe_key=f"net-tls-ns:{src}:{dst}:{dp}:{sni}",
            )

    # ------------------------------------------------------------------ #
    # 6. extracted HTTP payloads -> analysis copy + MALWARE_CANDIDATE
    # ------------------------------------------------------------------ #
    async def _analyze_extracted(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                                 ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        for item in ds.extracted:
            ctx.raise_if_cancelled()
            data: bytes = item["data"]
            sha256 = hashlib.sha256(data).hexdigest()
            sha1 = hashlib.sha1(data).hexdigest()
            md5 = hashlib.md5(data).hexdigest()
            ev_id = item.get("evidence_id")
            ts = epoch_iso(item.get("timestamp"))
            ts_from_dns = None
            # try to resolve the timestamp from an HTTP record with matching url if missing
            url = item.get("url") or ""
            host = item.get("host") or ""
            uri = item.get("uri") or ""
            filename = Path((item.get("filename") or "object.bin").replace("\\", "/")).name or "object.bin"
            ftype = _magic_type(data)
            ua = item.get("user_agent") or ""
            ext = _ext_of(filename) or _ext_of(uri)
            scripted_ua = bool(SCRIPTED_UA_RE.search(ua)) or bool(STRONG_DOWNLOADER_UA_RE.search(ua))
            strong_ua = bool(STRONG_DOWNLOADER_UA_RE.search(ua))
            magic_exec = _has_magic_bytes(data)
            # severity
            if strong_ua:
                severity = "high"
            elif ext in (".exe", ".scr", ".dll", ".msi", ".hta", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".jse", ".wsf", ".lnk", ".jar"):
                severity = "high"
            elif magic_exec or scripted_ua:
                severity = "medium"
            else:
                severity = "medium"
            confidence = "high" if (magic_exec or ext in (".exe", ".dll", ".scr", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".lnk")) else "medium"
            # save the read-only analysis copy (hash-verified) and register as candidate
            candidate = None
            relpath = None
            try:
                copy = await asyncio.to_thread(
                    ctx.evidence.save_analysis_copy, ctx.investigation_id, data, filename,
                    "network_payload", f"network_agent:http:{host or item.get('dst_ip') or 'unknown'}",
                    ev_id, {"url": url, "src_ip": item.get("src_ip"), "dst_ip": item.get("dst_ip"),
                            "timestamp": ts, "parent_evidence_id": ev_id},
                )
                relpath = copy["analysis_copy_relpath"]
                candidate = {
                    "filename": filename, "sha256": copy["sha256"], "size_bytes": copy["size_bytes"],
                    "analysis_copy_relpath": relpath, "artifact_type": "network_payload",
                    "description": f"HTTP payload downloaded from {host or item.get('dst_ip')} ({url[:200]}) by {item.get('src_ip')}; "
                                   f"file type: {ftype}; filename extension: {ext or 'none'}",
                    "severity": severity, "confidence": confidence,
                    "source_refs": [{"url": url, "host": host, "uri": uri, "src_ip": item.get("src_ip"),
                                     "dst_ip": item.get("dst_ip"), "src_port": item.get("src_port"),
                                     "dst_port": item.get("dst_port"), "content_type": item.get("content_type"),
                                     "user_agent": ua[:200], "timestamp": ts, "sha256": sha256, "md5": md5, "sha1": sha1,
                                     "file_type": ftype}],
                }
                state["candidates"] += 1
            except Exception as exc:
                ds._limit(f"Could not store extracted HTTP payload {filename[:80]}: {type(exc).__name__}: {str(exc)[:120]}")
                logger.warning("extracted payload storage failed: %s", exc)
            domains = self._domains_for_ip(item.get("dst_ip", ""), ip_domains)
            if host and not _is_ip(host) and host not in domains and not _benign_domain(host):
                domains.append(host)
            desc = (
                f"An HTTP response payload delivered from {host or item.get('dst_ip')} ({item.get('dst_ip')}) to "
                f"{item.get('src_ip')} was extracted from the packet capture.\n"
                f"URL: {url[:400]}\nHTTP method/status: {item.get('method') or 'GET'} / {item.get('status') or 'unknown'}\n"
                f"Filename: {filename}; extension: {ext or 'none'}; declared content-type: {item.get('content_type') or 'n/a'}\n"
                f"Observed file type from magic bytes: {ftype}\n"
                f"Size: {len(data)} bytes; timestamps (UTC): {ts or 'unknown'}\n"
                f"User-Agent: {ua[:200] or 'n/a'}\n"
                f"Hashes: SHA-256 {sha256}; SHA-1 {sha1}; MD5 {md5}\n"
                "The payload was stored as a read-only analysis copy and published as a malware candidate for static analysis. "
                "No payload was executed. Downloading an executable does not by itself prove maliciousness."
            )
            await self.emit_finding(
                ctx, title=f"HTTP payload extracted: {filename}"[:280], description=desc,
                artifact_type="network_payload", severity=severity, confidence=confidence,
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="Scapy TCP reassembly + HTTP parsing", method="deterministic",
                evidence_id=ev_id, file_path=url or None, timestamp=ts, sha256=sha256,
                supporting_evidence=[{
                    "type": "http_payload", "url": url, "host": host, "uri": uri, "src_ip": item.get("src_ip"),
                    "dst_ip": item.get("dst_ip"), "src_port": item.get("src_port"), "dst_port": item.get("dst_port"),
                    "content_type": item.get("content_type"), "content_length": item.get("content_length"),
                    "user_agent": ua[:300], "file_type_magic": ftype, "file_extension": ext,
                    "sha256": sha256, "sha1": sha1, "md5": md5, "size_bytes": len(data),
                    "analysis_copy": relpath, "first_bytes_hex": data[:16].hex(), "timestamp": ts,
                }],
                mitre=["T1105"] + (["T1204.002"] if magic_exec else []),
                iocs=[{"type": "sha256", "value": sha256}, {"type": "md5", "value": md5},
                      {"type": "sha1", "value": sha1}, {"type": "url", "value": url}] +
                     ([{"type": "domain", "value": host}] if host and not _is_ip(host) else []) +
                     ([{"type": "ip", "value": item.get("dst_ip")}] if is_public_ip(item.get("dst_ip", "")) else []),
                observables=self._obs_for_ip(item.get("src_ip", ""), ip_domains) + self._obs_for_ip(item.get("dst_ip", ""), ip_domains) +
                           ([self._domain_obs(host)] if host and not _is_ip(host) else []) +
                           [{"kind": "url", "value": url}] + [{"kind": "filename", "value": filename}],
                candidate=candidate, dedupe_key=f"net-payload:{sha256}:{item.get('src_ip')}:{url[:120]}",
            )
            state["findings"] += 1

    # ------------------------------------------------------------------ #
    # 7. IDS alerts, Zeek notices and file hashes
    # ------------------------------------------------------------------ #
    async def _analyze_ids(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                           ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        # ---- Suricata alerts, grouped ----
        groups: Dict[Tuple[Any, ...], List[Dict[str, Any]]] = defaultdict(list)
        for a in ds.alerts:
            key = (a.get("signature_id"), a.get("signature"), a.get("src_ip"), a.get("dst_ip"), a.get("dst_port"), a.get("category"))
            groups[key].append(a)
        sev_map = {1: "high", 2: "medium", 3: "low"}
        ordered = sorted(groups.items(), key=lambda kv: (min(int((x.get("severity") or 3)) for x in kv[1]), -len(kv[1]), str(kv[0][1])))[:MAX_ALERT_GROUPS]
        for (sig_id, sig, src, dst, dport, category), alerts in ordered:
            s0 = alerts[0]
            sev_raw = min((int(x.get("severity") or 3) for x in alerts), default=3)
            severity = sev_map.get(sev_raw, "low")
            first = min((parse_epoch(x.get("ts")) for x in alerts if parse_epoch(x.get("ts")) is not None), default=None)
            last = max((parse_epoch(x.get("ts")) for x in alerts if parse_epoch(x.get("ts")) is not None), default=None)
            domains = self._domains_for_ip(dst or "", ip_domains)
            await self._emit(
                ctx, state, title=f"IDS alert: {sig}"[:280],
                description=(
                    f"Suricata EVE JSON records {len(alerts)} alert(s) for signature '{sig}' (SID {sig_id}, category "
                    f"'{category or 'n/a'}', severity {sev_raw}, action '{s0.get('action') or 'n/a'}') involving "
                    f"{src}:{s0.get('src_port')} -> {dst}:{dport} ({s0.get('proto') or '?'}/{s0.get('app_proto') or 'n/a'}). "
                    f"First seen {epoch_iso(first) or 'unknown'}, last seen {epoch_iso(last) or 'unknown'}. "
                    + (f"Associated domains: {', '.join(domains)}. " if domains else "")
                    + "This is an IDS signature alert supplied by the evidence; it is an indicator that should be validated, "
                      "not independent proof of compromise."
                ),
                artifact_type="ids_alert", severity=severity, confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="Suricata EVE JSON parser (deterministic)", evidence_id=s0.get("source"), timestamp=epoch_iso(first),
                supporting_evidence=[{"type": "suricata_alerts", "signature": sig, "signature_id": sig_id,
                                      "category": category, "severity": sev_raw, "count": len(alerts),
                                      "src_ip": src, "src_port": s0.get("src_port"), "dst_ip": dst, "dst_port": dport,
                                      "proto": s0.get("proto"), "app_proto": s0.get("app_proto"),
                                      "first_seen": epoch_iso(first), "last_seen": epoch_iso(last)}],
                mitre=[], iocs=self._iocs_for_pair(src, dst, dport, domains),
                observables=self._obs_for_ip(src or "", ip_domains) + self._obs_for_ip(dst or "", ip_domains),
                dedupe_key=f"net-ids:{sig_id}:{src}:{dst}:{dport}",
            )

        # ---- Zeek notices ----
        notice_groups: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)
        weird_groups: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for n in ds.notices:
            if n.get("kind") == "notice":
                notice_groups[(str(n.get("name") or n.get("msg") or "zeek_notice"), str(n.get("id_orig_h") or ""), str(n.get("id_resp_h") or ""))].append(n)
            elif n.get("kind") == "weird":
                weird_groups[str(n.get("name") or "weird")].append(n)
        for (name, src, dst), recs in sorted(notice_groups.items())[:MAX_FINDINGS_PER_RULE]:
            n0 = recs[0]
            ts = parse_epoch(n0.get("ts"))
            actions = n0.get("actions") or ""
            sev = "high" if any(k in name for k in ("Scan", "Attack", "Malicious", "C2", "Beacon", "Cryptominer")) else "medium"
            await self._emit(
                ctx, state, title=f"Zeek notice: {name}"[:280],
                description=(
                    f"Zeek notice.log recorded {len(recs)} event(s) named '{name}' between {src or 'unknown'} and {dst or 'unknown'} "
                    f"(port {n0.get('id_resp_p') or 'n/a'}), actions: {actions or 'n/a'}. "
                    f"Message: {(n0.get('msg') or 'n/a')[:300]}. First seen {epoch_iso(ts) or 'unknown'}. "
                    "Zeek notices are produced by the sensor's policy scripts and are indicators for triage, not confirmed compromise."
                ),
                artifact_type="zeek_notice", severity=sev, confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="Zeek notice.log parser", evidence_id=n0.get("source"), timestamp=epoch_iso(ts),
                supporting_evidence=[{"type": "zeek_notice", "name": name, "count": len(recs), "msg": (n0.get("msg") or "")[:500],
                                      "actions": actions, "src_ip": src, "dst_ip": dst, "dst_port": n0.get("id_resp_p")}],
                observables=self._obs_for_ip(src or "", ip_domains) + self._obs_for_ip(dst or "", ip_domains),
                dedupe_key=f"net-notice:{name}:{src}:{dst}",
            )
        if weird_groups and sum(len(v) for v in weird_groups.values()) > 0:
            ev_id = next((v[0].get("source") for v in weird_groups.values() if v and v[0].get("source")), None)
            await self._emit(
                ctx, state, title=f"Zeek protocol anomalies (weird.log): {sum(len(v) for v in weird_groups.values())} events"[:280],
                description=("Zeek weird.log recorded protocol anomalies: "
                             + "; ".join(f"{k} x{len(v)}" for k, v in sorted(weird_groups.items(), key=lambda kv: -len(kv[1]))[:10])
                             + ". Protocol anomalies are low-specificity observations often caused by network stack quirks or "
                               "evasion attempts; they are recorded for completeness."),
                artifact_type="network_anomaly", severity="info", confidence="medium",
                classification=Classification.CONFIRMED_OBSERVATION.value, tool="Zeek weird.log parser",
                evidence_id=ev_id, supporting_evidence=[{"type": "zeek_weird", "counts": {k: len(v) for k, v in weird_groups.items()}}],
                dedupe_key=f"net-weird:{ctx.investigation_id}",
            )

        # ---- file hashes from IDS telemetry ----
        suspicious_hashes = 0
        benign_hash_obs: List[Dict[str, Any]] = []
        for rec in ds.file_hashes:
            sha = (rec.get("sha256") or "").lower()
            md5 = (rec.get("md5") or "").lower()
            sha1 = (rec.get("sha1") or "").lower()
            fname = rec.get("filename") or ""
            mime = (rec.get("mime_type") or "").lower()
            ext = _ext_of(fname)
            suspicious = ext in EXEC_EXTS or any(m in mime for m in EXEC_MIMES) or "executable" in mime or "msdownload" in mime
            if not suspicious:
                if len(sha) == 64:
                    benign_hash_obs.append({"kind": "sha256", "value": sha, "context": {"source": rec.get("source_engine", "ids"), "filename": fname[:120]}})
                continue
            suspicious_hashes += 1
            ts = rec.get("ts")
            ts_iso = ts if isinstance(ts, str) and "T" in ts else epoch_iso(parse_epoch(ts))
            iocs = [{"type": "sha256", "value": sha}] if len(sha) == 64 else []
            iocs += [{"type": "md5", "value": md5}] if len(md5) == 32 else []
            iocs += [{"type": "sha1", "value": sha1}] if len(sha1) == 40 else []
            if fname:
                iocs.append({"type": "filename", "value": fname[:200]})
            obs = []
            if len(sha) == 64:
                obs.append({"kind": "sha256", "value": sha})
            if len(md5) == 32:
                obs.append({"kind": "md5", "value": md5})
            if fname:
                obs.append({"kind": "filename", "value": fname})
            await self._emit(
                ctx, state, title=f"Suspicious file transfer observed by IDS: {fname or mime or sha[:16]}"[:280],
                description=(
                    f"{rec.get('source_engine', 'IDS telemetry')} recorded a file transfer of a high-risk type: filename "
                    f"'{fname or 'n/a'}', MIME/type '{rec.get('mime_type') or 'n/a'}', size {rec.get('seen_bytes') or rec.get('size') or 'unknown'} bytes. "
                    f"Hashes reported by the sensor: SHA-256 {sha or 'n/a'}, MD5 {md5 or 'n/a'}, SHA-1 {sha1 or 'n/a'}. "
                    "The hash was recorded by the sensor from observed traffic; the payload bytes were not available to SENTINEL "
                    "for independent hashing. The hash is published as an observable so it can correlate with host-based findings."
                ),
                artifact_type="ids_file_transfer", severity="medium", confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool=f"{rec.get('source_engine', 'IDS')} log parser", evidence_id=rec.get("source"), timestamp=ts_iso,
                sha256=sha if len(sha) == 64 else None,
                supporting_evidence=[{"type": "ids_file_record", **{k: v for k, v in rec.items() if k in
                                      ("filename", "mime_type", "seen_bytes", "total_bytes", "size", "sha256", "md5", "sha1",
                                       "source_engine", "tx_hosts", "rx_hosts", "source", "state", "analyzers")}}],
                mitre=["T1105"], iocs=iocs[:12], observables=obs + self._obs_for_ip(rec.get("dst_ip", "") or "", ip_domains),
                dedupe_key=f"net-filehash:{sha or md5 or fname}:{rec.get('source')}",
            )
        if benign_hash_obs:
            await self._emit(
                ctx, state, title=f"File-transfer hashes observed in IDS telemetry ({len(benign_hash_obs)} records)",
                description=(
                    f"{len(benign_hash_obs)} file transfer(s) observed by network sensors were not of an obviously high-risk "
                    "type, but their SHA-256 hashes are recorded as observables so they can correlate with disk/memory/malware "
                    "analysis findings. These records are informational only."
                ),
                artifact_type="ids_file_hash_inventory", severity="info", confidence="high",
                classification=Classification.CONFIRMED_OBSERVATION.value, tool="IDS log parser",
                evidence_id=ds.file_hashes[0].get("source") if ds.file_hashes else None,
                supporting_evidence=[{"type": "ids_file_hashes", "count": len(benign_hash_obs)}],
                observables=benign_hash_obs[:200], dedupe_key=f"net-filehash-inventory:{ctx.investigation_id}",
            )

    def _iocs_for_pair(self, src: str, dst: str, dport: Any, domains: Sequence[str]) -> List[Dict[str, Any]]:
        iocs: List[Dict[str, Any]] = []
        if src and is_public_ip(src):
            iocs.append({"type": "ip", "value": src})
        if dst and is_public_ip(dst):
            iocs.append({"type": "ip", "value": dst})
        for d in domains:
            iocs.append({"type": "domain", "value": d})
        return iocs

    # ------------------------------------------------------------------ #
    # 8. firewall allows (inbound admin exposure)
    # ------------------------------------------------------------------ #
    async def _analyze_firewall(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                                ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        allows = [n for n in ds.notices if n.get("kind") == "firewall_allow"]
        groups: Dict[Tuple[str, str, int, str], List[Dict[str, Any]]] = defaultdict(list)
        for n in allows:
            try:
                dp = int(n.get("dst_port") or 0)
            except (TypeError, ValueError):
                dp = 0
            src, dst = str(n.get("src_ip")), str(n.get("dst_ip"))
            if is_public_ip(src) and not is_public_ip(dst) and dp in INBOUND_ADMIN_PORTS:
                groups[(src, dst, dp, str(n.get("proto") or ""))].append(n)
        for (src, dst, dp, proto), recs in sorted(groups.items())[:MAX_FINDINGS_PER_RULE]:
            n0 = recs[0]
            ts = parse_epoch(n0.get("ts"))
            await self._emit(
                ctx, state, title=f"Firewall allowed inbound {proto} connection from public IP {src} to {dst}:{dp}"[:280],
                description=(
                    f"Firewall logs record {len(recs)} allowed connection(s) from public IP {src} to internal host {dst} on "
                    f"administration/service port {dp}/{proto} (rule/policy: {n0.get('rule') or 'n/a'}), first seen "
                    f"{epoch_iso(ts) or 'unknown'}. Exposing administration or database services to the internet is a significant "
                    "attack-surface risk. This does not by itself prove unauthorised access."
                ),
                artifact_type="inbound_admin_exposure", severity="high" if dp in (23, 445, 3389, 5985, 5986) else "medium",
                confidence="high", classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic firewall log analysis", evidence_id=n0.get("source"), timestamp=epoch_iso(ts),
                supporting_evidence=[{"type": "firewall_allows", "src_ip": src, "dst_ip": dst, "dst_port": dp,
                                      "proto": proto, "count": len(recs), "rule": n0.get("rule")}],
                mitre=["T1133", "T1021"], iocs=self._iocs_for_pair(src, dst, dp, self._domains_for_ip(dst, ip_domains)),
                observables=self._obs_for_ip(src, ip_domains) + self._obs_for_ip(dst, ip_domains),
                dedupe_key=f"net-fw-allow:{src}:{dst}:{dp}:{proto}",
            )

    # ------------------------------------------------------------------ #
    # 9. lateral movement indicators (internal -> internal admin ports)
    # ------------------------------------------------------------------ #
    async def _analyze_lateral(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                               ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        per_src: Dict[str, Dict[str, Any]] = {}
        for flow in ds.flows.values():
            if is_public_ip(flow.src_ip) or is_public_ip(flow.dst_ip):
                continue
            if flow.dst_port not in ADMIN_PORTS or flow.src_ip == flow.dst_ip:
                continue
            if flow.bytes_fwd <= 0 and flow.packets_fwd <= 0:
                continue
            entry = per_src.setdefault(flow.src_ip, {"hosts": set(), "ports": set(), "flows": [], "evidence": set()})
            # ignore a single host being scanned by us? no: record all internal admin-port contacts
            entry["hosts"].add(flow.dst_ip)
            entry["ports"].add(flow.dst_port)
            entry["flows"].append(flow)
            if flow.source:
                entry["evidence"].add(flow.source)
        for src, info in sorted(per_src.items()):
            hosts = sorted(info["hosts"])
            if len(hosts) < 3:
                continue
            ports = sorted(info["ports"])
            high_risk = {445, 3389, 5985, 5986, 139} & set(ports)
            sev = "high" if len(hosts) >= 5 and high_risk else "medium"
            fl0 = info["flows"][0]
            first = min((f.first_epoch for f in info["flows"] if f.first_epoch is not None), default=None)
            last = max((f.last_epoch for f in info["flows"] if f.last_epoch is not None), default=None)
            await self._emit(
                ctx, state, title=f"Internal host contacted {len(hosts)} internal hosts on administration ports"[:280],
                description=(
                    f"Internal host {src} communicated with {len(hosts)} distinct internal hosts ({', '.join(hosts[:10])}"
                    f"{' ...' if len(hosts) > 10 else ''}) on administration/service ports {', '.join(str(p) for p in ports)} "
                    f"({len(info['flows'])} flow records, first seen {epoch_iso(first) or 'unknown'}, last seen {epoch_iso(last) or 'unknown'}). "
                    "One internal host touching many peers over SMB/RDP/WinRM/SSH/remote-service ports can indicate lateral movement "
                    "or use of compromised credentials, but it is also normal for management/jump hosts and vulnerability scanners. "
                    "This is a behavioural indicator that requires host-level validation."
                ),
                artifact_type="lateral_movement_indicator", severity=sev, confidence="low" if len(hosts) < 5 else "medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic internal-flow graph analysis", evidence_id=fl0.source, timestamp=epoch_iso(first),
                supporting_evidence=[{"type": "internal_admin_flows", "src_ip": src, "host_count": len(hosts),
                                      "hosts": hosts[:30], "ports": ports, "flow_count": len(info["flows"]),
                                      "first_seen": epoch_iso(first), "last_seen": epoch_iso(last),
                                      "sample_flows": [f.to_dict() for f in info["flows"][:8]]}],
                mitre=["T1021", "T1570"], iocs=[{"type": "ip", "value": src}],
                observables=[o for h in hosts[:15] for o in self._obs_for_ip(h, ip_domains)],
                dedupe_key=f"net-lateral:{src}:{len(hosts)}:{','.join(str(p) for p in ports)}",
            )

    # ------------------------------------------------------------------ #
    # 10. exfiltration (large outbound volume)
    # ------------------------------------------------------------------ #
    async def _analyze_exfiltration(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                                    ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        threshold = int(ctx.settings.exfil_min_outbound_bytes)
        per_pair: Dict[Tuple[str, str, int, str], Dict[str, Any]] = {}
        for flow in ds.flows.values():
            if is_public_ip(flow.src_ip) or not is_public_ip(flow.dst_ip):
                continue
            if flow.bytes_fwd < threshold:
                continue
            key = (flow.src_ip, flow.dst_ip, flow.dst_port, flow.proto)
            g = per_pair.setdefault(key, {"bytes": 0, "recv": 0, "flows": [], "first": None, "last": None})
            g["bytes"] += flow.bytes_fwd
            g["recv"] += flow.bytes_rev
            g["flows"].append(flow)
            if flow.first_epoch is not None and (g["first"] is None or flow.first_epoch < g["first"]):
                g["first"] = flow.first_epoch
            if flow.last_epoch is not None and (g["last"] is None or flow.last_epoch > g["last"]):
                g["last"] = flow.last_epoch
        for (src, dst, dport, proto), g in sorted(per_pair.items(), key=lambda kv: -kv[1]["bytes"])[:MAX_FINDINGS_PER_RULE]:
            domains = self._domains_for_ip(dst, ip_domains)
            sev = "high" if g["bytes"] >= threshold * 5 else "medium"
            await self._emit(
                ctx, state, title=f"Large outbound data transfer: {src} -> {dst}:{dport}/{proto} ({_fmt_bytes(g['bytes'])})"[:280],
                description=(
                    f"{src} sent {_fmt_bytes(g['bytes'])} to public endpoint {dst}:{dport}/{proto} in {len(g['flows'])} flow(s) "
                    f"between {epoch_iso(g['first']) or 'unknown'} and {epoch_iso(g['last']) or 'unknown'} "
                    f"(received back {_fmt_bytes(g['recv'])}). "
                    + (f"Associated domains: {', '.join(domains)}. " if domains else "")
                    + "Large outbound transfers can be backups, uploads or cloud sync, or data exfiltration; the volume heuristic alone "
                      "does not establish malicious exfiltration."
                ),
                artifact_type="large_outbound_transfer", severity=sev, confidence="medium",
                classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="deterministic flow-volume analysis", evidence_id=g["flows"][0].source,
                timestamp=epoch_iso(g["first"]), supporting_evidence=[{"type": "outbound_volume", "src_ip": src, "dst_ip": dst,
                    "dst_port": dport, "proto": proto, "bytes_sent": g["bytes"], "bytes_received": g["recv"],
                    "flow_count": len(g["flows"]), "first_seen": epoch_iso(g["first"]), "last_seen": epoch_iso(g["last"]),
                    "flows": [f.to_dict() for f in g["flows"][:5]]}],
                mitre=["T1041", "T1048"], iocs=self._iocs_for_pair(src, dst, dport, domains),
                observables=self._obs_for_ip(src, ip_domains) + self._obs_for_ip(dst, ip_domains),
                dedupe_key=f"net-exfil:{src}:{dst}:{dport}:{proto}",
            )

    # ------------------------------------------------------------------ #
    # 11. optional threat intelligence
    # ------------------------------------------------------------------ #
    async def _apply_threat_intel(self, ctx: AgentContext, ds: NetworkDataset, state: Dict[str, Any],
                                  ip_domains: Dict[str, Set[str]], ti: Dict[Tuple[str, str], Dict[str, Any]]) -> None:
        if not ti:
            return
        # IPs
        seen_ips: Dict[str, Dict[str, Any]] = {}
        for flow in ds.flows.values():
            for ip, role in ((flow.dst_ip, "destination"), (flow.src_ip, "source")):
                if is_public_ip(ip) and ("ip", ip.lower()) in ti:
                    entry = seen_ips.setdefault(ip, {"roles": set(), "flows": 0, "evidence": flow.source, "domains": set()})
                    entry["roles"].add(role)
                    entry["flows"] += 1
                    entry["domains"].update(ip_domains.get(ip, set()))
        for ip, info in sorted(seen_ips.items())[:MAX_FINDINGS_PER_RULE]:
            t = ti[("ip", ip.lower())]
            label = str(t.get("label") or t.get("threat") or t.get("category") or "listed")[:120]
            source = str(t.get("source") or ctx.settings.threat_intel_file or "analyst threat-intel file")[:160]
            conf = str(t.get("confidence") or "medium").lower()
            if conf not in ("low", "medium", "high"):
                conf = "medium"
            await self._emit(
                ctx, state, title=f"Threat-intel match: {ip} ({label})"[:280],
                description=(
                    f"Public IP {ip} appears as {', '.join(sorted(info['roles']))} in {info['flows']} flow record(s) and is listed in the "
                    f"analyst-supplied threat-intelligence file as '{label}' (source: {source}; intel confidence: {conf}). "
                    + (f"Associated domains seen in telemetry: {', '.join(sorted(info['domains'])[:5])}. " if info["domains"] else "")
                    + "This match comes from the supplied intel dataset; SENTINEL performed no external lookups and cannot independently "
                      "verify the intel's accuracy."
                ),
                artifact_type="threat_intel_match", severity=str(t.get("severity") or "high").lower() if str(t.get("severity") or "high").lower() in ("low", "medium", "high", "critical") else "high",
                confidence=conf, classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="offline threat-intel file lookup", evidence_id=info["evidence"], supporting_evidence=[{
                    "type": "threat_intel", "indicator_type": "ip", "indicator": ip, "label": label, "intel_source": source,
                    "flow_count": info["flows"], "roles": sorted(info["roles"])}],
                mitre=["T1071"], iocs=[{"type": "ip", "value": ip}],
                observables=self._obs_for_ip(ip, ip_domains),
                dedupe_key=f"net-ti:ip:{ip}",
            )
        # Domains
        domain_records: Dict[str, Dict[str, Any]] = {}
        for rec in ds.dns_records:
            q = rec.get("query") or ""
            if ("domain", q.lower()) in ti:
                e = domain_records.setdefault(q.lower(), {"evidence": rec.get("source"), "timestamp": rec.get("timestamp"), "answers": set(), "kind": set()})
                e["answers"].update(a for a in rec.get("answers", []) if not str(a).startswith("CNAME"))
                e["kind"].add("dns")
        for rec in ds.tls_records:
            q = (rec.get("sni") or "").lower()
            if q and ("domain", q) in ti:
                e = domain_records.setdefault(q, {"evidence": rec.get("source"), "timestamp": rec.get("timestamp"), "answers": set(), "kind": set()})
                e["kind"].add("tls_sni")
                e["answers"].add(rec.get("dst_ip"))
        for rec in ds.http_records:
            q = (rec.get("host") or "").lower()
            if q and ("domain", q) in ti:
                e = domain_records.setdefault(q, {"evidence": rec.get("source"), "timestamp": rec.get("timestamp"), "answers": set(), "kind": set()})
                e["kind"].add("http_host")
                e["answers"].add(rec.get("dst_ip"))
        for dom, info in sorted(domain_records.items())[:MAX_FINDINGS_PER_RULE]:
            t = ti[("domain", dom)]
            label = str(t.get("label") or t.get("threat") or t.get("category") or "listed")[:120]
            source = str(t.get("source") or ctx.settings.threat_intel_file or "analyst threat-intel file")[:160]
            conf = str(t.get("confidence") or "medium").lower()
            if conf not in ("low", "medium", "high"):
                conf = "medium"
            ips = sorted(a for a in info["answers"] if normalize_ip(a))
            await self._emit(
                ctx, state, title=f"Threat-intel match: domain {dom} ({label})"[:280],
                description=(
                    f"Domain {dom} was observed in {'/'.join(sorted(info['kind']))} telemetry and is listed in the analyst-supplied "
                    f"threat-intelligence file as '{label}' (source: {source}; intel confidence: {conf}). "
                    + (f"Resolved/contacted IPs in telemetry: {', '.join(ips[:6])}. " if ips else "")
                    + "This match comes from the supplied intel dataset; SENTINEL performed no external lookups."
                ),
                artifact_type="threat_intel_match", severity=str(t.get("severity") or "high").lower() if str(t.get("severity") or "high").lower() in ("low", "medium", "high", "critical") else "high",
                confidence=conf, classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="offline threat-intel file lookup", evidence_id=info.get("evidence"), timestamp=info.get("timestamp"),
                supporting_evidence=[{"type": "threat_intel", "indicator_type": "domain", "indicator": dom, "label": label,
                                      "intel_source": source, "seen_in": sorted(info["kind"]), "resolved_ips": ips[:10]}],
                mitre=["T1071"], iocs=[{"type": "domain", "value": dom}] + [{"type": "ip", "value": ip} for ip in ips[:5]],
                observables=[self._domain_obs(dom)] + [self._ip_obs(ip) for ip in ips[:5]],
                dedupe_key=f"net-ti:domain:{dom}",
            )
        # SHA-256 hashes from IDS telemetry
        seen_hashes: Dict[str, Dict[str, Any]] = {}
        for rec in ds.file_hashes:
            sha = (rec.get("sha256") or "").lower()
            if sha and ("sha256", sha) in ti:
                e = seen_hashes.setdefault(sha, {"rec": rec, "evidence": rec.get("source")})
        for sha, info in sorted(seen_hashes.items())[:MAX_FINDINGS_PER_RULE]:
            t = ti[("sha256", sha)]
            label = str(t.get("label") or t.get("threat") or t.get("category") or "listed")[:120]
            source = str(t.get("source") or ctx.settings.threat_intel_file or "analyst threat-intel file")[:160]
            conf = str(t.get("confidence") or "medium").lower()
            if conf not in ("low", "medium", "high"):
                conf = "medium"
            rec = info["rec"]
            await self._emit(
                ctx, state, title=f"Threat-intel match: file hash {sha[:16]}... ({label})"[:280],
                description=(
                    f"File SHA-256 {sha} (filename '{rec.get('filename') or 'n/a'}', MIME '{rec.get('mime_type') or 'n/a'}') was recorded by "
                    f"IDS file telemetry and matches the analyst-supplied threat-intel file as '{label}' (source: {source}; "
                    f"intel confidence: {conf})."
                ),
                artifact_type="threat_intel_match", severity=str(t.get("severity") or "high").lower() if str(t.get("severity") or "high").lower() in ("low", "medium", "high", "critical") else "high",
                confidence=conf, classification=Classification.SUSPICIOUS_INDICATOR.value,
                tool="offline threat-intel file lookup", evidence_id=info["evidence"], sha256=sha,
                supporting_evidence=[{"type": "threat_intel", "indicator_type": "sha256", "indicator": sha,
                                      "label": label, "intel_source": source, "filename": rec.get("filename")}],
                iocs=[{"type": "sha256", "value": sha}], observables=[{"kind": "sha256", "value": sha}],
                dedupe_key=f"net-ti:sha256:{sha}",
            )
