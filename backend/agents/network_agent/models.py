"""Shared in-memory dataset model for network evidence parsing."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.forensic_tools.strings import is_public_ip

MAX_FLOWS = 60000
MAX_CONNECTIONS = 60000
MAX_DNS = 12000
MAX_HTTP = 6000
MAX_TLS = 4000
MAX_FILE_HASHES = 4000
MAX_ALERTS = 3000
MAX_NOTICES = 3000
MAX_EXTRACTED = 60
MAX_EXTRACTED_BYTES = 256 * 1024 * 1024
MAX_PACKET_TIMES_PER_KEY = 600


def parse_epoch(value: Any) -> Optional[float]:
    """Parse epoch seconds or common timestamp strings into UTC epoch seconds."""
    if value is None or value == "" or value == "-":
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        return v if v > 0 else None
    text = str(value).strip()
    if not text or text == "-":
        return None
    try:
        return float(text) if text.replace(".", "", 1).isdigit() else None
    except ValueError:
        pass
    # nfdump style "2024-01-01 12:00:00.000" / ISO strings
    norm = text.replace(" ", "T", 1) if (" " in text and "T" not in text and not text.startswith("[")) else text
    if norm.endswith("Z"):
        norm = norm[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(norm)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.timestamp()
    except ValueError:
        pass
    # Apache/CLF: 10/Oct/2000:13:55:36 -0700
    for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%d/%b/%Y:%H:%M:%S", "%b %d %Y %H:%M:%S", "%Y/%m/%d %H:%M:%S"):
        try:
            dt = datetime.strptime(text.strip("[]"), fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except ValueError:
            continue
    return None


def epoch_iso(epoch: Optional[float]) -> Optional[str]:
    if epoch is None:
        return None
    try:
        return datetime.fromtimestamp(float(epoch), tz=timezone.utc).isoformat(timespec="milliseconds")
    except (OverflowError, OSError, ValueError):
        return None


def _ipk(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(str(ip).strip().strip("[]"))
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return str(ip or "").strip()


def _int(value: Any, default: int = 0) -> int:
    try:
        if value is None or value == "" or value == "-":
            return default
        return int(float(value))
    except (TypeError, ValueError):
        return default


@dataclass
class Flow:
    proto: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    packets_fwd: int = 0
    packets_rev: int = 0
    bytes_fwd: int = 0
    bytes_rev: int = 0
    first_epoch: Optional[float] = None
    last_epoch: Optional[float] = None
    service: str = ""
    source: str = ""
    conn_state: str = ""
    syn_only_packets: int = 0

    @property
    def duration(self) -> float:
        if self.first_epoch is None or self.last_epoch is None:
            return 0.0
        return max(0.0, self.last_epoch - self.first_epoch)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "proto": self.proto, "src_ip": self.src_ip, "src_port": self.src_port,
            "dst_ip": self.dst_ip, "dst_port": self.dst_port,
            "packets_fwd": self.packets_fwd, "packets_rev": self.packets_rev,
            "bytes_fwd": self.bytes_fwd, "bytes_rev": self.bytes_rev,
            "first_epoch": self.first_epoch, "last_epoch": self.last_epoch,
            "first_utc": epoch_iso(self.first_epoch), "last_utc": epoch_iso(self.last_epoch),
            "duration": round(self.duration, 3), "service": self.service,
            "source": self.source, "conn_state": self.conn_state,
        }


@dataclass
class NetworkDataset:
    flows: Dict[Tuple[str, str, int, str, int], Flow] = field(default_factory=dict)
    # connection start times per (src_ip, dst_ip, dst_port, proto) for beaconing
    # connection start times per (src_ip, dst_ip, dst_port, proto, source) for
    # beaconing. Kept per evidence source so timestamps from different telemetry
    # sources (e.g. PCAP + Zeek + NetFlow) are never mixed into one interval series.
    conn_times: Dict[Tuple[str, str, int, str, str], List[float]] = field(default_factory=dict)
    # SYN-only destination ports per (src_ip, dst_ip) for port-scan detection
    scan_ports: Dict[Tuple[str, str], Set[int]] = field(default_factory=dict)
    dns_records: List[Dict[str, Any]] = field(default_factory=list)
    http_records: List[Dict[str, Any]] = field(default_factory=list)
    tls_records: List[Dict[str, Any]] = field(default_factory=list)
    file_hashes: List[Dict[str, Any]] = field(default_factory=list)
    alerts: List[Dict[str, Any]] = field(default_factory=list)
    notices: List[Dict[str, Any]] = field(default_factory=list)
    extracted: List[Dict[str, Any]] = field(default_factory=list)
    extracted_bytes: int = 0
    sources: List[Dict[str, Any]] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    counters: Dict[str, int] = field(default_factory=lambda: {
        "records": 0, "packets": 0, "dns": 0, "http": 0, "tls": 0, "alerts": 0,
        "extracted": 0, "file_hashes": 0, "flows": 0,
    })

    # ------------------------------------------------------------------ #
    def _limit(self, message: str) -> None:
        if message not in self.limitations:
            self.limitations.append(message)

    def add_source(self, name: str, fmt: str, records: int, warnings: Optional[List[str]] = None) -> None:
        self.sources.append({"name": name, "format": fmt, "records": int(records),
                             "warnings": (warnings or [])[:10]})

    def add_flow(self, proto: str, src_ip: str, src_port: Any, dst_ip: str, dst_port: Any,
                 ts: Optional[float] = None, end_ts: Optional[float] = None,
                 bytes_fwd: int = 0, bytes_rev: int = 0, packets_fwd: int = 0, packets_rev: int = 0,
                 service: str = "", source: str = "", conn_state: str = "",
                 new_connection: bool = True, syn_only: bool = False) -> Optional[Flow]:
        src_ip, dst_ip = _ipk(src_ip), _ipk(dst_ip)
        if not src_ip or not dst_ip:
            return None
        try:
            sp, dp = int(src_port or 0), int(dst_port or 0)
        except (TypeError, ValueError):
            sp, dp = 0, 0
        proto_l = (proto or "unknown").lower()
        if proto_l in ("6", "tcp"):
            proto_l = "tcp"
        elif proto_l in ("17", "udp"):
            proto_l = "udp"
        elif proto_l in ("1", "icmp"):
            proto_l = "icmp"
        key = (proto_l, src_ip, sp, dst_ip, dp)
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= MAX_FLOWS:
                self._limit(f"Flow table capped at {MAX_FLOWS} flows; additional flows aggregated/ignored")
                pool = [k for k in self.flows if k[0] == proto_l and k[3] == dst_ip and k[4] == dp and k[1] == src_ip][:1]
                if not pool:
                    return None
                flow = self.flows[pool[0]]
            else:
                flow = Flow(proto=proto_l, src_ip=src_ip, src_port=sp, dst_ip=dst_ip, dst_port=dp, source=source)
                self.flows[key] = flow
                self.counters["flows"] = len(self.flows)
        flow.packets_fwd += int(packets_fwd or 0)
        flow.packets_rev += int(packets_rev or 0)
        flow.bytes_fwd += int(bytes_fwd or 0)
        flow.bytes_rev += int(bytes_rev or 0)
        if service and not flow.service:
            flow.service = service
        if conn_state and not flow.conn_state:
            flow.conn_state = conn_state
        if syn_only:
            flow.syn_only_packets += 1
        if ts is not None:
            if flow.first_epoch is None or ts < flow.first_epoch:
                flow.first_epoch = ts
            if flow.last_epoch is None or ts > flow.last_epoch:
                flow.last_epoch = ts
        if end_ts is not None:
            if flow.last_epoch is None or end_ts > flow.last_epoch:
                flow.last_epoch = end_ts
            if flow.first_epoch is None:
                flow.first_epoch = ts if ts is not None else end_ts
        if new_connection and ts is not None:
            ckey = (src_ip, dst_ip, dp, proto_l, str(source or ""))
            times = self.conn_times.setdefault(ckey, [])
            if len(times) < MAX_PACKET_TIMES_PER_KEY:
                times.append(float(ts))
        return flow

    def add_scan_syn(self, src_ip: str, dst_ip: str, dst_port: int) -> None:
        src_ip, dst_ip = _ipk(src_ip), _ipk(dst_ip)
        key = (src_ip, dst_ip)
        ports = self.scan_ports.setdefault(key, set())
        if len(ports) < 20000:
            ports.add(int(dst_port))

    def add_dns(self, ts: Optional[float], src_ip: str, dst_ip: str, query: str, qtype: str = "",
                answers: Optional[List[str]] = None, source: str = "") -> Optional[Dict[str, Any]]:
        query = (query or "").strip().lower().rstrip(".")
        if not query:
            return None
        if len(self.dns_records) >= MAX_DNS:
            self._limit(f"DNS record cap ({MAX_DNS}) reached; additional DNS records were not stored")
            return None
        rec = {"epoch": ts, "timestamp": epoch_iso(ts), "src_ip": _ipk(src_ip), "dst_ip": _ipk(dst_ip),
               "query": query, "qtype": str(qtype or ""), "answers": [str(a) for a in (answers or [])][:20],
               "source": source}
        self.dns_records.append(rec)
        self.counters["dns"] += 1
        return rec

    def add_http(self, ts: Optional[float], src_ip: str, dst_ip: str, sport: Any, dport: Any,
                 method: str = "", host: str = "", uri: str = "", user_agent: str = "",
                 status: Any = None, content_type: str = "", req_bytes: int = 0,
                 resp_bytes: int = 0, source: str = "", extra: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
        if len(self.http_records) >= MAX_HTTP:
            self._limit(f"HTTP record cap ({MAX_HTTP}) reached; additional HTTP records were not stored")
            return None
        host = (host or "").strip().lower().rstrip(".")
        if uri and uri.startswith(("http://", "https://")):
            url = uri
        elif host:
            url = f"http://{host}{uri if uri.startswith('/') or not uri else '/' + uri}"
        else:
            url = uri or ""
        rec = {"epoch": ts, "timestamp": epoch_iso(ts), "src_ip": _ipk(src_ip), "dst_ip": _ipk(dst_ip),
               "src_port": _int(sport), "dst_port": _int(dport), "method": (method or "").upper(),
               "host": host, "uri": uri or "", "url": url, "user_agent": (user_agent or "")[:300],
               "status": _int(status) if status not in (None, "", "-") else None,
               "content_type": content_type or "", "request_bytes": int(req_bytes or 0),
               "response_bytes": int(resp_bytes or 0), "source": source}
        if extra:
            rec.update(extra)
        self.http_records.append(rec)
        self.counters["http"] += 1
        return rec

    def add_tls(self, ts: Optional[float], src_ip: str, dst_ip: str, sport: Any, dport: Any,
                sni: str = "", version: str = "", source: str = "") -> Optional[Dict[str, Any]]:
        sni = (sni or "").strip().lower().rstrip(".")
        if not sni:
            return None
        if len(self.tls_records) >= MAX_TLS:
            self._limit(f"TLS record cap ({MAX_TLS}) reached; additional SNI records were not stored")
            return None
        rec = {"epoch": ts, "timestamp": epoch_iso(ts), "src_ip": _ipk(src_ip), "dst_ip": _ipk(dst_ip),
               "src_port": _int(sport), "dst_port": _int(dport), "sni": sni, "version": version,
               "source": source}
        self.tls_records.append(rec)
        self.counters["tls"] += 1
        return rec

    def add_file_hash(self, rec: Dict[str, Any]) -> None:
        if len(self.file_hashes) >= MAX_FILE_HASHES:
            self._limit(f"File-hash record cap ({MAX_FILE_HASHES}) reached")
            return
        self.file_hashes.append(rec)
        self.counters["file_hashes"] += 1

    def add_alert(self, rec: Dict[str, Any]) -> None:
        if len(self.alerts) >= MAX_ALERTS:
            self._limit(f"IDS alert cap ({MAX_ALERTS}) reached")
            return
        self.alerts.append(rec)
        self.counters["alerts"] += 1

    def add_notice(self, rec: Dict[str, Any]) -> None:
        if len(self.notices) >= MAX_NOTICES:
            return
        self.notices.append(rec)

    def add_extracted(self, item: Dict[str, Any], max_extract_bytes: int) -> bool:
        if len(self.extracted) >= MAX_EXTRACTED:
            self._limit(f"Extracted-payload cap ({MAX_EXTRACTED}) reached; further payloads not stored")
            return False
        size = len(item.get("data") or b"")
        if size <= 0 or size > max_extract_bytes:
            self._limit(f"Payload exceeded per-file extraction limit or was empty: {item.get('filename', '?')[:120]}")
            return False
        if self.extracted_bytes + size > MAX_EXTRACTED_BYTES:
            self._limit("Total extracted-payload byte cap reached")
            return False
        self.extracted.append(item)
        self.extracted_bytes += size
        self.counters["extracted"] += 1
        return True

    # ------------------------------------------------------------------ #
    def public_flows(self) -> List[Flow]:
        return [f for f in self.flows.values() if is_public_ip(f.src_ip) or is_public_ip(f.dst_ip)]
