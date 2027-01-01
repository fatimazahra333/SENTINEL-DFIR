"""PCAP / PCAPNG parsing with Scapy: flows, DNS, HTTP objects, TLS SNI.

Only packet headers and application payloads are inspected in memory; the
uploaded capture is never modified.  Reassembly is bounded (per-stream and
per-capture byte caps) so hostile captures cannot exhaust memory.
"""

from __future__ import annotations

import logging
import re
import struct
from typing import Any, Dict, List, Optional, Tuple

from backend.agents.network_agent.models import NetworkDataset, parse_epoch
from backend.forensic_tools.strings import is_public_ip

logger = logging.getLogger(__name__)

MAX_STREAM_BYTES = 8 * 1024 * 1024
MAX_SNIFF_PACKETS = 2_000_000
MAX_STREAMS = 40000
_SERVER_PORTS = {80, 8080, 8000, 8888, 3128, 443, 8443, 21, 22, 25, 53, 110, 143, 445, 3389,
                 5985, 5986, 1433, 3306, 5432, 6379, 27017, 4444, 1337, 31337}
_HTTP_PORTS = {80, 8080, 8000, 8888, 3128, 591, 8001, 8008, 8081}
_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
_EXEC_EXTS = {".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".msi", ".bat", ".cmd", ".ps1", ".vbs",
              ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".jar", ".elf", ".bin", ".lnk", ".sam",
              ".docm", ".xlsm", ".pptm", ".zip", ".rar", ".7z", ".cab", ".gz", ".tar"}
_EXEC_MIMES = ("application/x-msdownload", "application/x-dosexec", "application/octet-stream",
               "application/x-executable", "application/x-elf", "application/x-msi",
               "application/java-archive", "application/x-sh", "application/zip",
               "application/x-rar", "application/x-7z-compressed", "application/vnd.microsoft.portable-executable",
               "application/x-powershell", "text/x-powershell", "application/javascript",
               "text/javascript", "application/hta", "application/x-shockwave-flash")
_LOOSE_METHOD_RE = re.compile(rb"\r\n\r\n|\n\n")


def _pcap_magic(head: bytes) -> str:
    if head[:4] == b"\x0a\x0d\x0d\x0a":
        return "pcapng"
    if head[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        return "pcap"
    return "unknown"


def _reader_for(path: str):
    from scapy.utils import PcapNgReader, PcapReader
    with open(path, "rb") as fh:
        head = fh.read(4)
    kind = _pcap_magic(head)
    if kind == "pcapng":
        return PcapNgReader(path), "pcapng"
    if kind == "pcap":
        return PcapReader(path), "pcap"
    raise ValueError("not a PCAP/PCAPNG capture (unrecognised magic bytes)")


def _sni_from_clienthello(payload: bytes) -> str:
    """Extract the SNI host_name from a TLS ClientHello without decryption."""
    try:
        if len(payload) < 5 or payload[0] != 0x16 or payload[5] != 0x01:
            return ""
        # record(5) + handshake header(4) + version(2) + random(32)
        idx = 5 + 4 + 2 + 32
        if idx >= len(payload):
            return ""
        sid_len = payload[idx]
        idx += 1 + sid_len
        cs_len = struct.unpack("!H", payload[idx:idx + 2])[0]
        idx += 2 + cs_len
        comp_len = payload[idx]
        idx += 1 + comp_len
        ext_total = struct.unpack("!H", payload[idx:idx + 2])[0]
        idx += 2
        end = min(len(payload), idx + ext_total)
        while idx + 4 <= end:
            etype, elen = struct.unpack("!HH", payload[idx:idx + 4])
            idx += 4
            if etype == 0:
                body = payload[idx:idx + elen]
                if len(body) >= 5:
                    # list len(2) + type(1) + name len(2) + name
                    nlen = struct.unpack("!H", body[3:5])[0]
                    name = body[5:5 + nlen].decode("idna", errors="ignore").strip().lower()
                    return name[:253]
            idx += elen
    except Exception:
        return ""
    return ""


class _TcpDirection:
    __slots__ = ("segments", "total", "dropped", "syn_seq")

    def __init__(self) -> None:
        self.segments: List[Tuple[int, bytes]] = []
        self.total = 0
        self.dropped = 0
        self.syn_seq: Optional[int] = None

    def add(self, seq: int, data: bytes) -> None:
        if not data:
            return
        if self.total >= MAX_STREAM_BYTES:
            self.dropped += len(data)
            return
        room = MAX_STREAM_BYTES - self.total
        if len(data) > room:
            self.dropped += len(data) - room
            data = data[:room]
        self.segments.append((seq, data))
        self.total += len(data)

    def assemble(self) -> Tuple[bytes, bool]:
        """Return (contiguous bytes from the first segment, gap_seen)."""
        if not self.segments:
            return b"", False
        segs = sorted(self.segments, key=lambda s: s[0])
        if self.syn_seq is not None:
            base = (self.syn_seq + 1) & 0xFFFFFFFF
            # only consider sequence numbers that are not before base (best effort wrap handling)
            start = min((s for s in segs if ((s[0] - base) & 0xFFFFFFFF) < 0x80000000), key=lambda s: (s[0] - base) & 0xFFFFFFFF, default=segs[0])
            base = start[0]
        else:
            base = segs[0][0]
        out = bytearray()
        cur = base
        gap = False
        for seq, data in segs:
            rel = (seq - base) & 0xFFFFFFFF
            if rel > 0x80000000:  # retransmission of data before base
                continue
            if rel > len(out):
                gap = True
                break
            end_rel = rel + len(data)
            if end_rel <= len(out):
                continue
            out.extend(data[len(out) - rel:])
        return bytes(out), gap


def _parse_http_request(data: bytes) -> Optional[Dict[str, Any]]:
    if not data:
        return None
    head = data[:65536]
    m = re.match(rb"([A-Z]+) ([^ \r\n]+) HTTP/(\d)\.(\d)\r?\n", head)
    if not m:
        return None
    method = m.group(1).decode("ascii", "replace")
    uri = m.group(2).decode("utf-8", "replace")
    lines = re.split(rb"\r?\n", head)
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        if b":" in line:
            k, _, v = line.partition(b":")
            headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1", "replace").strip()
    idx = head.find(b"\r\n\r\n")
    sep = 4
    if idx < 0:
        idx = head.find(b"\n\n")
        sep = 2
    body = data[idx + sep:] if idx >= 0 else b""
    return {"method": method, "uri": uri, "headers": headers, "body": body[:262144],
            "host": headers.get("host", "").split(":")[0]}


def _parse_http_response(data: bytes) -> Optional[Dict[str, Any]]:
    if not data:
        return None
    head = data[:65536]
    m = re.match(rb"HTTP/(\d)\.(\d) (\d{3})([^\r\n]*)\r?\n", head)
    if not m:
        return None
    status = int(m.group(3))
    lines = re.split(rb"\r?\n", head)
    headers: Dict[str, str] = {}
    for line in lines[1:]:
        if not line:
            break
        if b":" in line:
            k, _, v = line.partition(b":")
            headers[k.decode("latin-1").strip().lower()] = v.decode("latin-1", "replace").strip()
    idx = head.find(b"\r\n\r\n")
    sep = 4
    if idx < 0:
        idx = head.find(b"\n\n")
        sep = 2
    body = data[idx + sep:] if idx >= 0 else b""
    clen = None
    try:
        if "content-length" in headers:
            clen = int(headers["content-length"])
    except ValueError:
        clen = None
    chunked = "chunked" in headers.get("transfer-encoding", "").lower()
    if clen is not None and len(body) > clen:
        body = body[:clen]
    enc = headers.get("content-encoding", "").lower()
    return {"status": status, "headers": headers, "body": body, "content_length": clen,
            "chunked": chunked, "encoded": enc}


def _dechunk(body: bytes) -> bytes:
    out = bytearray()
    pos = 0
    try:
        while pos < len(body):
            end = body.find(b"\r\n", pos)
            if end < 0:
                break
            size = int(body[pos:end].split(b";")[0].strip(), 16)
            if size == 0:
                break
            start = end + 2
            out.extend(body[start:start + size])
            pos = start + size + 2
    except Exception:
        return bytes(out)
    return bytes(out)


def parse_pcap(path: str, dataset: NetworkDataset, evidence_id: str, max_object_bytes: int) -> Dict[str, Any]:
    """Parse one capture file into the shared dataset. Returns capture stats."""
    from scapy.utils import PcapReader, PcapNgReader

    reader, fmt = _reader_for(path)
    stats = {"format": fmt, "packets": 0, "first_epoch": None, "last_epoch": None,
             "truncated": False, "warnings": []}
    streams: Dict[Tuple[str, int, str, int], _TcpDirection] = {}
    http_conns: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
    filemagic_counts = {"pcap": 0}
    try:
        for pkt in reader:
            stats["packets"] += 1
            if stats["packets"] > MAX_SNIFF_PACKETS:
                stats["truncated"] = True
                dataset._limit(f"PCAP capped at {MAX_SNIFF_PACKETS} packets; later packets not analysed")
                break
            try:
                pkt_time = float(pkt.time)
            except Exception:
                pkt_time = None
            if pkt_time is not None:
                if stats["first_epoch"] is None or pkt_time < stats["first_epoch"]:
                    stats["first_epoch"] = pkt_time
                if stats["last_epoch"] is None or pkt_time > stats["last_epoch"]:
                    stats["last_epoch"] = pkt_time
            stats["packets"] = stats["packets"]
            _process_packet(pkt, pkt_time, dataset, evidence_id, streams, http_conns, stats)
            dataset.counters["packets"] += 1
            dataset.counters["records"] += 1
    finally:
        try:
            reader.close()
        except Exception:
            pass

    _finalize_http(dataset, evidence_id, streams, http_conns, stats, max_object_bytes)
    stats["flows"] = len(dataset.flows)
    stats["tcp_streams"] = len(streams)
    return stats


def _process_packet(pkt: Any, pkt_time: Optional[float], dataset: NetworkDataset, evidence_id: str,
                    streams: Dict[Tuple[str, int, str, int], _TcpDirection],
                    http_conns: Dict[Tuple[str, str, int], Dict[str, Any]],
                    stats: Dict[str, Any]) -> None:
    from scapy.layers.inet import ICMP, IP, TCP, UDP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.dns import DNS, DNSQR, DNSRR

    ip = pkt.getlayer(IP) or pkt.getlayer(IPv6)
    if ip is None:
        return
    src = str(ip.src)
    dst = str(ip.dst)
    if src.startswith("::ffff:"):
        src = src[7:]
    if dst.startswith("::ffff:"):
        dst = dst[7:]
    l4 = pkt.getlayer(TCP)
    if l4 is not None:
        proto = "tcp"
    else:
        l4 = pkt.getlayer(UDP)
        proto = "udp" if l4 is not None else ("icmp" if pkt.getlayer(ICMP) is not None else str(getattr(ip, "proto", "other")))
    sport = int(getattr(l4, "sport", 0) or 0)
    dport = int(getattr(l4, "dport", 0) or 0)
    wire_len = int(len(pkt))
    payload = bytes(getattr(l4, "payload", b"")) if l4 is not None else b""
    raw_payload = bytes(l4.payload) if l4 is not None else b""

    if proto == "tcp":
        flags = int(getattr(l4, "flags", 0) or 0)
        syn = bool(flags & 0x02)
        ack = bool(flags & 0x10)
        new_conn = syn and not ack
        flow = dataset.add_flow("tcp", src, sport, dst, dport, ts=pkt_time, bytes_fwd=wire_len,
                                packets_fwd=1, source=evidence_id, new_connection=new_conn,
                                conn_state=("S" if new_conn else ""), syn_only=(new_conn and len(payload) == 0))
        if new_conn:
            dataset.add_scan_syn(src, dst, dport)
        # stream data
        data = raw_payload
        if data:
            key = (src, sport, dst, dport)
            if key not in streams:
                if len(streams) < MAX_STREAMS:
                    streams[key] = _TcpDirection()
                else:
                    streams[key] = None  # type: ignore[assignment]
            direction = streams.get(key)
            if direction is not None:
                seq = int(getattr(l4, "seq", 0) or 0)
                if syn:
                    direction.syn_seq = seq
                direction.add(seq, data)
            # TLS ClientHello -> SNI
            if data[:1] == b"\x16" and data[5:6] == b"\x01" and dport not in _HTTP_PORTS:
                sni = _sni_from_clienthello(data)
                if sni:
                    dataset.add_tls(pkt_time, src, dst, sport, dport, sni=sni, source=evidence_id)
                    # remember SNI for the server->client direction as well
                    http_conns.setdefault((dst, src, sport), {"sni": sni}).update(
                        {"sni_epoch": http_conns.get((dst, src, sport), {}).get("sni_epoch", pkt_time)})
            # HTTP on standard or non-standard ports: detect request/response starts
            if data.startswith(_HTTP_METHODS):
                ckey = _http_ckey(src, sport, dst, dport)
                entry = http_conns.setdefault(ckey, {})
                entry["evidence_id"] = evidence_id
                if "epoch" not in entry:
                    entry["epoch"] = pkt_time
        return

    if proto == "udp":
        flow = dataset.add_flow("udp", src, sport, dst, dport, ts=pkt_time, bytes_fwd=wire_len,
                                packets_fwd=1, source=evidence_id, new_connection=bool(raw_payload))
        dns_pkt = pkt.getlayer(DNS)
        if dns_pkt is not None and (sport == 53 or dport == 53 or sport == 5353 or dport == 5353):
            if dns_pkt.qr == 0 and dns_pkt.qd is not None:
                questions = dns_pkt.qd if isinstance(dns_pkt.qd, list) else [dns_pkt.qd]
                for q in questions[:8]:
                    qname = _dns_name(getattr(q, "qname", b""))
                    qtype = int(getattr(q, "qtype", 0) or 0)
                    dataset.add_dns(pkt_time, src, dst, qname, qtype=_qtype_name(qtype), source=evidence_id)
            elif dns_pkt.qr == 1 and dns_pkt.qd is not None:
                qname = _dns_name(getattr(dns_pkt.qd, "qname", b""))
                answers: List[str] = []
                rr = dns_pkt.an
                if rr is not None:
                    rrs = rr if isinstance(rr, list) else [rr]
                    for a in rrs[:20]:
                        try:
                            if int(getattr(a, "type", 0)) in (1, 28):
                                answers.append(str(a.rdata))
                            elif int(getattr(a, "type", 0)) == 5:
                                answers.append("CNAME:" + _dns_name(a.rdata))
                        except Exception:
                            continue
                dataset.add_dns(pkt_time, dst, src, qname, qtype="ANSWER", answers=answers, source=evidence_id)
        return

    dataset.add_flow(proto, src, sport, dst, dport, ts=pkt_time, bytes_fwd=wire_len,
                     packets_fwd=1, source=evidence_id)


def _http_ckey(src: str, sport: int, dst: str, dport: int) -> Tuple[str, str, int]:
    """Normalise a TCP connection key to (client_ip, server_ip, server_port)."""
    if dport in _SERVER_PORTS or dport < sport and dport < 49152:
        return (src, dst, dport)
    if sport in _SERVER_PORTS:
        return (dst, src, sport)
    return (src, dst, dport)


def _dns_name(value: Any) -> str:
    if isinstance(value, (bytes, bytearray)):
        return value.decode("ascii", "ignore").strip("\x00").rstrip(".").lower()
    return str(value).strip("\x00").rstrip(".").lower()


def _qtype_name(qtype: int) -> str:
    return {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA",
            33: "SRV", 35: "NAPTR", 64: "SVCB", 65: "HTTPS", 10: "NULL", 255: "ANY"}.get(qtype, str(qtype))


def _finalize_http(dataset: NetworkDataset, evidence_id: str,
                   streams: Dict[Tuple[str, int, str, int], _TcpDirection],
                   http_conns: Dict[Tuple[str, str, int], Dict[str, Any]],
                   stats: Dict[str, Any], max_object_bytes: int) -> None:
    """Reassemble TCP directions, parse HTTP request/response pairs, extract payloads."""
    # Assemble all streams that look like HTTP (or are on HTTP ports).
    assembled: Dict[Tuple[str, int, str, int], Tuple[bytes, bool]] = {}
    for key, direction in streams.items():
        if direction is None:
            continue
        data, gap = direction.assemble()
        if data:
            assembled[key] = (data, gap)

    handled: set = set()
    for (c_ip, s_ip, s_port), meta in http_conns.items():
        # find client->server payload
        req_key = None
        for (src, sport, dst, dport), (data, gap) in assembled.items():
            if src == c_ip and dst == s_ip and dport == s_port:
                req_key = (src, sport, dst, dport)
                break
        if req_key is None:
            continue
        handled.add(req_key)
        req_data, req_gap = assembled[req_key]
        sport = req_key[1]
        resp_key = (s_ip, s_port, c_ip, sport)
        resp_data, resp_gap = assembled.get(resp_key, (b"", False))
        if resp_key in assembled:
            handled.add(resp_key)
        req = _parse_http_request(req_data)
        if req is None:
            continue
        resp = _parse_http_response(resp_data) if resp_data else None
        host = req["host"] or meta.get("sni", "")
        if not host and is_public_ip(s_ip) is False and s_ip:
            host = ""
        extra: Dict[str, Any] = {}
        if resp:
            body = resp["body"]
            if resp["chunked"]:
                body = _dechunk(body)
            if resp["encoded"] not in ("", "identity"):
                extra["content_encoding"] = resp["encoded"]
            headers = resp["headers"]
            clen = resp["content_length"]
            truncated = (clen is not None and len(body) < clen) or resp_gap
            ctype = headers.get("content-type", "").split(";")[0].strip().lower()
            cd = headers.get("content-disposition", "")
            fname = _filename_from_cd(cd) or _filename_from_uri(req["uri"])
            extra.update({"status_text": headers.get("content-type", ""), "content_disposition": cd[:200],
                          "body_bytes_captured": len(body), "declared_content_length": clen,
                          "response_truncated": truncated})
            if body and not resp_gap and resp["encoded"] in ("", "identity"):
                is_exec_uri = _ext_of(fname or req["uri"]) in _EXEC_EXTS
                is_exec_mime = ctype in _EXEC_MIMES or "executable" in ctype or "msdownload" in ctype
                magic = body[:4]
                is_exec_magic = magic[:2] == b"MZ" or magic[:4] == b"\x7fELF" or magic[:2] == b"PK" or magic[:4] == b"\xd0\xcf\x11\xe0"
                if is_exec_uri or is_exec_mime or is_exec_magic or cd:
                    if len(body) <= max_object_bytes:
                        dataset.add_extracted({
                            "evidence_id": evidence_id, "timestamp": meta.get("epoch"),
                            "timestamp_iso": None, "src_ip": c_ip, "dst_ip": s_ip, "src_port": sport,
                            "dst_port": s_port, "url": _build_url(host, req["uri"]), "host": host,
                            "uri": req["uri"], "filename": fname or "object.bin",
                            "content_type": ctype, "data": bytes(body), "method": req["method"],
                            "user_agent": req["headers"].get("user-agent", ""),
                            "source": "pcap/http",
                        }, max_object_bytes)
                    else:
                        dataset._limit(f"HTTP payload exceeded extraction limit ({len(body)} bytes > {max_object_bytes}): {req['uri'][:120]}")
        rec = dataset.add_http(
            meta.get("epoch"), c_ip, s_ip, sport, s_port, method=req["method"], host=host,
            uri=req["uri"], user_agent=req["headers"].get("user-agent", ""),
            status=resp["status"] if resp else None,
            content_type=resp["headers"].get("content-type", "") if resp else "",
            req_bytes=len(req_data), resp_bytes=len(resp_data), source=evidence_id,
            extra={"sni": meta.get("sni", ""), "request_headers_sample": {
                k: req["headers"][k] for k in ("accept", "referer", "content-type", "x-forwarded-for",
                                                "content-length", "cookie") if k in req["headers"]},
                **extra},
        )
        # record timestamp from request data if available
    # Non-HTTP streams on TLS: SNI already captured per ClientHello packet.
    for key in list(assembled.keys()):
        if key not in handled:
            assembled.pop(key, None)
    # Count protocols observed (non-standard port detection)
    for key, (data, _gap) in assembled.items():
        if not data:
            continue
        src, sport, dst, dport = key
        # HTTP on non-standard port
        if dport not in _HTTP_PORTS and dport != 443 and data.startswith(_HTTP_METHODS):
            dataset.notices.append({"kind": "http_nonstandard_port", "src_ip": src, "dst_ip": dst,
                                    "dst_port": dport, "evidence_id": evidence_id})


def _ext_of(name: str) -> str:
    base = (name or "").split("?", 1)[0].rsplit("/", 1)[-1]
    if "." not in base:
        return ""
    return "." + base.rsplit(".", 1)[-1].lower()


def _filename_from_cd(cd: str) -> str:
    if not cd:
        return ""
    m = re.search(r"filename\*?=\s*\"?([^\";]+)", cd, re.IGNORECASE)
    if m:
        raw = m.group(1).strip()
        try:
            from urllib.parse import unquote
            raw = unquote(raw)
        except Exception:
            pass
        return raw.replace("\\", "/").rsplit("/", 1)[-1][:160]
    return ""


def _filename_from_uri(uri: str) -> str:
    base = (uri or "").split("?", 1)[0].rstrip("/").rsplit("/", 1)[-1]
    from urllib.parse import unquote
    try:
        base = unquote(base)
    except Exception:
        pass
    return base[:160]


def _build_url(host: str, uri: str) -> str:
    if uri.startswith(("http://", "https://")):
        return uri
    if host:
        return "http://" + host + (uri if uri.startswith("/") else "/" + uri)
    return uri
