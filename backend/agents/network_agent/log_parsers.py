"""Parsers for network log formats: Zeek, Suricata EVE, NetFlow/IPFIX,
DNS logs, firewall logs, proxy logs and HTTP access logs.

Every parser is defensive: malformed rows are counted and skipped, never
invented. Formats are auto-detected from filename and content.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple

from backend.agents.network_agent.models import NetworkDataset, epoch_iso, parse_epoch
from backend.forensic_tools.strings import is_public_ip

logger = logging.getLogger(__name__)

MAX_LOG_RECORDS = 400000

_CLF_RE = re.compile(
    r'^(?P<host>\S+) (?P<ident>\S+) (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<uri>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<bytes>\d+|-)(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?')
_SQUID_RE = re.compile(
    r'^(?P<ts>\d+(?:\.\d+)?)\s+(?P<dur>\d+)\s+(?P<client>\S+)\s+(?P<code>(?:[A-Z_]+/)?\d{3}|[A-Z_]+)\s+(?P<bytes>\d+|-)\s+'
    r'(?P<method>[A-Z]+)\s+(?P<url>\S+)\s+(?P<user>\S+)\s+(?P<hier>\S+)\s+(?P<mime>\S+)')
_KV_RE = re.compile(r'([A-Za-z_][\w.\-]*)=("([^"]*)"|([^\s,;]+))')
_SYSLOG_PREFIX_RE = re.compile(r'^(?:<\d+>)?(?:[A-Z][a-z]{2}\s+\d+\s+\d\d:\d\d:\d\d|\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d\S*)?\s*')

_ZEEK_FILES = {"conn", "dns", "http", "ssl", "files", "weird", "notice", "x509", "software", "pe",
               "smb_files", "smb_mapping", "ftp", "ssh", "dpd", "weird.log", "packet_filter", "tunnel"}
_NETFLOW_COLUMNS = {
    "src_ip": ("srcaddr", "src_ip", "sourceipv4address", "sourceipv6address", "sa", "src", "sourceaddress", "source",
               "srcipaddr", "srcipaddress", "srcip", "sourceip", "sourceipaddress", "ipv4srcaddr", "ipv4sourceaddress"),
    "dst_ip": ("dstaddr", "dst_ip", "destinationipv4address", "destinationipv6address", "da", "dst", "destinationaddress", "destination",
               "destipaddr", "dstipaddr", "destip", "dstip", "destinationip", "destinationipaddress",
               "destipaddress", "dstipaddress", "ipv4dstaddr", "ipv4destinationaddress"),
    "src_port": ("srcport", "src_port", "sourceTransportPort", "sp", "sport", "sourceport"),
    "dst_port": ("dstport", "dst_port", "destinationTransportPort", "dp", "dport", "destport", "destinationport"),
    "proto": ("prot", "proto", "protocolIdentifier", "protocol", "pr", "protocolname"),
    "packets": ("packets", "packetDeltaCount", "pkts", "dpkts", "inpackets", "outpackets", "packetcount", "pkts_total"),
    "bytes": ("bytes", "octetDeltaCount", "by", "dbytes", "inbytes", "outbytes", "bytecount", "bytes_total"),
    "start": ("start", "startTime", "flowStartMilliseconds", "first", "FirstSwitched", "start_time", "first_seen",
              "flow_start", "starttime", "startstamp", "flowstart"),
    "end": ("end", "endTime", "flowEndMilliseconds", "last", "LastSwitched", "end_time", "last_seen", "flow_end",
            "endtime", "endstamp", "flowend"),
    "flags": ("flags", "tcp_flags", "tcpFlags", "flag", "tcpflags", "flags_string"),
}


def _norm_col(name: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (name or "").lower())


def sniff_log_format(path: Path, filename: str = "") -> str:
    low = (filename or path.name).lower()
    try:
        with open(path, "rb") as fh:
            head = fh.read(65536)
    except OSError:
        return "unknown"
    text = head.decode("utf-8", errors="replace")
    first = text.lstrip().splitlines()[0] if text.strip() else ""
    if first.startswith("{") and ('"event_type"' in head.decode("latin-1", "ignore")[:65536]):
        return "suricata_eve"
    if "#separator" in text[:4096] or first.startswith("#fields"):
        return "zeek"
    if first.startswith("{") or first.startswith("["):
        # IPFIX JSON or generic JSON records
        if any(k in text[:8000] for k in ("sourceIPv4Address", "flowStartMilliseconds", "octetDeltaCount")):
            return "ipfix_json"
        return "json_lines"
    base = low.rsplit("/", 1)[-1]
    for suffix in ("conn.log", "dns.log", "http.log", "ssl.log", "files.log", "weird.log",
                   "notice.log", "x509.log", "pe.log", "smb_files.log", "ssh.log", "software.log"):
        if low.endswith(suffix) or base == suffix:
            return "zeek"
    if _SQUID_RE.match(first):
        return "squid"
    if _CLF_RE.match(first):
        return "clf"
    # JSON-lines without event_type (e.g. Zeek JSON logs, DNS JSON, Elastic-style)
    if first.startswith("{"):
        return "json_lines"
    header_line = first.split(",") if "," in first else []
    if header_line:
        cols = {_norm_col(c) for c in header_line}
        flat = _FLAT_NETFLOW_COLS
        if len(cols & flat) >= 3:
            return "netflow_csv"
    # syslog-ish / firewall key=value
    if _KV_RE.search(first) and any(k in first.lower() for k in ("src", "dst", "proto", "dpt", "spt", "action")):
        return "firewall_kv"
    return "unknown"


_FLAT_NETFLOW_COLS = set()
for _cols in _NETFLOW_COLUMNS.values():
    for _c in _cols:
        _FLAT_NETFLOW_COLS.add(_norm_col(_c))


def _iter_json_lines(path: Path) -> Iterator[Dict[str, Any]]:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line[0] not in "{[":
                continue
            try:
                obj = json.loads(line)
            except ValueError:
                continue
            if isinstance(obj, list):
                for item in obj:
                    if isinstance(item, dict):
                        yield item
            elif isinstance(obj, dict):
                yield obj


# --------------------------------------------------------------------------- #
# Zeek
# --------------------------------------------------------------------------- #
def parse_zeek_tsv(path: Path, dataset: NetworkDataset, evidence_id: str) -> Dict[str, Any]:
    fields: List[str] = []
    path_name = ""
    rows = 0
    skipped = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("#separator"):
                parts = line.split("\\x09") if "\\x09" in line else line.split("\t")
                fields = [p.strip().lstrip("#separator").strip() for p in parts]
                if fields and fields[0].startswith("#"):
                    fields[0] = fields[0].lstrip("#")
                if "fields" in fields:
                    fields = fields[fields.index("fields") + 1:]
                continue
            if line.startswith("#fields"):
                fields = line[len("#fields"):].strip("\t ").split("\t")
                continue
            if line.startswith("#path"):
                path_name = line.split("\t", 1)[-1].strip()
                continue
            if not line or line.startswith("#"):
                continue
            if not fields:
                continue
            values = line.split("\t")
            if len(values) < len(fields):
                values += ["-"] * (len(fields) - len(values))
            row = dict(zip(fields, values))
            rows += 1
            if rows > MAX_LOG_RECORDS:
                break
            try:
                _zeek_row(row, path_name, dataset, evidence_id)
            except Exception:
                skipped += 1
    return {"rows": rows, "skipped": skipped, "zeek_path": path_name, "columns": fields}


def _z(row: Dict[str, Any], key: str, default: str = "-") -> str:
    v = row.get(key, default)
    return default if v in (None, "", "-") else str(v)


def _zint(row: Dict[str, Any], key: str, default: int = 0) -> int:
    v = row.get(key)
    try:
        return int(float(v)) if v not in (None, "", "-") else default
    except (TypeError, ValueError):
        return default


def _zeek_answers(value: Any) -> List[str]:
    if isinstance(value, list):
        return [str(v) for v in value]
    text = str(value or "").strip()
    if not text or text == "-":
        return []
    if text.startswith("["):
        try:
            return [str(v) for v in json.loads(text)]
        except ValueError:
            pass
    return [v.strip() for v in text.split(",") if v.strip()]


def _zeek_row(row: Dict[str, Any], path_name: str, dataset: NetworkDataset, evidence_id: str) -> None:
    if not path_name:
        if "query" in row and "qtype_name" in row:
            path_name = "dns"
        elif "method" in row and "host" in row and "uri" in row:
            path_name = "http"
        elif "conn_state" in row or "uid" in row and "id.orig_h" in row:
            path_name = "conn"
        elif "server_name" in row:
            path_name = "ssl"
        elif "mime_type" in row and ("seen_bytes" in row or "sha256" in row):
            path_name = "files"
        elif "name" in row and ("note" in row or "msg" in row):
            path_name = "notice"
    if path_name == "conn":
        ts = parse_epoch(row.get("ts"))
        duration = 0.0
        try:
            duration = float(row.get("duration")) if row.get("duration") not in (None, "", "-") else 0.0
        except (TypeError, ValueError):
            duration = 0.0
        dataset.add_flow(
            row.get("proto", "tcp"), _z(row, "id.orig_h"), _zint(row, "id.orig_p"),
            _z(row, "id.resp_h"), _zint(row, "id.resp_p"), ts=ts, end_ts=(ts + duration) if ts else None,
            bytes_fwd=_zint(row, "orig_bytes"), bytes_rev=_zint(row, "resp_bytes"),
            packets_fwd=_zint(row, "orig_pkts"), packets_rev=_zint(row, "resp_pkts"),
            service=_z(row, "service", ""), source=evidence_id, conn_state=_z(row, "conn_state", ""),
            new_connection=True,
        )
    elif path_name == "dns":
        dataset.add_dns(parse_epoch(row.get("ts")), _z(row, "id.orig_h"), _z(row, "id.resp_h"),
                        _z(row, "query", ""), qtype=_z(row, "qtype_name", ""),
                        answers=_zeek_answers(row.get("answers")), source=evidence_id)
    elif path_name == "http":
        ts = parse_epoch(row.get("ts"))
        ua = _z(row, "user_agent", "")
        extra = {"zeek_uid": _z(row, "uid", ""), "referer": _z(row, "referer", ""),
                 "orig_mime_types": _z(row, "orig_mime_types", ""), "resp_mime_types": _z(row, "resp_mime_types", ""),
                 "trans_depth": _zint(row, "trans_depth"), "username": _z(row, "username", "")}
        rec = dataset.add_http(ts, _z(row, "id.orig_h"), _z(row, "id.resp_h"), _z(row, "id.orig_p"),
                               _z(row, "id.resp_p"), method=_z(row, "method", ""), host=_z(row, "host", ""),
                               uri=_z(row, "uri", ""), user_agent=ua,
                               status=row.get("status_code") if row.get("status_code") not in (None, "", "-") else None,
                               content_type=_z(row, "resp_mime_types", "") or _z(row, "mime_type", ""),
                               req_bytes=_zint(row, "request_body_len"), resp_bytes=_zint(row, "response_body_len"),
                               source=evidence_id, extra=extra)
        if rec and _z(row, "post_body", "") and len(str(row.get("post_body"))) > 0:
            pass  # request bodies are not stored to avoid capturing credentials
    elif path_name == "ssl":
        dataset.add_tls(parse_epoch(row.get("ts")), _z(row, "id.orig_h"), _z(row, "id.resp_h"),
                        _z(row, "id.orig_p"), _z(row, "id.resp_p"), sni=_z(row, "server_name", ""),
                        version=_z(row, "version", ""), source=evidence_id)
    elif path_name == "files":
        sha = _z(row, "sha256", "").lower()
        md5 = _z(row, "md5", "").lower()
        if sha or md5:
            dataset.add_file_hash({
                "sha256": sha if len(sha) == 64 else "", "md5": md5 if len(md5) == 32 else "",
                "sha1": _z(row, "sha1", "").lower(), "mime_type": _z(row, "mime_type", ""),
                "filename": _z(row, "filename", ""), "seen_bytes": _zint(row, "seen_bytes"),
                "total_bytes": _zint(row, "total_bytes"), "source": evidence_id,
                "tx_hosts": str(row.get("tx_hosts", "")), "rx_hosts": str(row.get("rx_hosts", "")),
                "ts": _z(row, "ts", ""), "analyzers": _z(row, "analyzers", ""),
                "missing_bytes": _zint(row, "missing_bytes"), "source_engine": "zeek files.log",
            })
    elif path_name in ("notice", "weird"):
        dataset.add_notice({
            "kind": path_name, "ts": _z(row, "ts", ""), "name": _z(row, "note", "") or _z(row, "name", ""),
            "msg": _z(row, "msg", ""), "id_orig_h": _z(row, "id.orig_h", ""), "id_resp_h": _z(row, "id.resp_h", ""),
            "id_resp_p": _zint(row, "id.resp_p"), "source": evidence_id, "uid": _z(row, "uid", ""),
            "actions": _z(row, "actions", "") or _z(row, "action", ""),
        })


def parse_zeek_json(path: Path, dataset: NetworkDataset, evidence_id: str) -> Dict[str, Any]:
    rows = skipped = 0
    for obj in _iter_json_lines(path):
        rows += 1
        if rows > MAX_LOG_RECORDS:
            break
        pn = str(obj.get("_path") or obj.get("path") or "").lower()
        if not pn:
            if "query" in obj and "qtype_name" in obj:
                pn = "dns"
            elif "method" in obj and "host" in obj and "uri" in obj:
                pn = "http"
            elif "server_name" in obj:
                pn = "ssl"
            elif "conn_state" in obj and "id" in obj:
                pn = "conn"
            elif "seen_bytes" in obj or ("mime_type" in obj and "sha256" in obj):
                pn = "files"
            elif "note" in obj or "name" in obj and "msg" in obj:
                pn = "notice"
        row = dict(obj)
        if "id" in obj and isinstance(obj["id"], dict):
            for kk, vv in obj["id"].items():
                row.setdefault(f"id.{kk}", vv)
        try:
            _zeek_row(row, pn, dataset, evidence_id)
        except Exception:
            skipped += 1
    return {"rows": rows, "skipped": skipped, "zeek_path": "json"}


# --------------------------------------------------------------------------- #
# Suricata EVE
# --------------------------------------------------------------------------- #
def parse_suricata_eve(path: Path, dataset: NetworkDataset, evidence_id: str) -> Dict[str, Any]:
    rows = skipped = 0
    types: Dict[str, int] = {}
    for obj in _iter_json_lines(path):
        rows += 1
        if rows > MAX_LOG_RECORDS:
            dataset._limit("EVE JSON record cap reached; remaining records skipped")
            break
        et = str(obj.get("event_type") or "unknown")
        types[et] = types.get(et, 0) + 1
        try:
            ts = parse_epoch(obj.get("timestamp"))
            if et == "flow":
                fl = obj.get("flow") or {}
                dataset.add_flow(obj.get("proto", "tcp"), obj.get("src_ip", ""), obj.get("src_port", 0),
                                 obj.get("dest_ip", ""), obj.get("dest_port", 0),
                                 ts=parse_epoch(fl.get("start")) or ts, end_ts=parse_epoch(fl.get("end")),
                                 bytes_fwd=int(fl.get("bytes_toserver", 0) or 0),
                                 bytes_rev=int(fl.get("bytes_to_client", 0) or 0),
                                 packets_fwd=int(fl.get("pkts_toserver", 0) or 0),
                                 packets_rev=int(fl.get("pkts_to_client", 0) or 0),
                                 service=str(obj.get("app_proto") or ""), source=evidence_id,
                                 conn_state=str(fl.get("state") or ""), new_connection=True)
            elif et == "dns":
                dns = obj.get("dns") or {}
                answers: List[str] = []
                for key in ("answers", "grouped"):
                    for a in dns.get(key) or []:
                        if isinstance(a, dict) and a.get("rdata"):
                            answers.append(str(a["rdata"]))
                        elif isinstance(a, str):
                            answers.append(a)
                dataset.add_dns(ts, obj.get("src_ip", ""), obj.get("dest_ip", ""), dns.get("rrname", ""),
                                qtype=str(dns.get("rrtype", "")), answers=answers, source=evidence_id)
            elif et == "http":
                h = obj.get("http") or {}
                extra = {"eve_event_type": "http", "http_status": h.get("status"), "protocol": h.get("protocol"),
                         "tx_id": obj.get("tx_id"), "hostname": h.get("hostname")}
                if h.get("http_user_agent"):
                    extra["user_agent"] = h.get("http_user_agent")
                if h.get("http_refer"):
                    extra["referer"] = h.get("http_refer")
                if h.get("http_content_type"):
                    extra["content_type"] = h.get("http_content_type")
                dataset.add_http(ts, obj.get("src_ip", ""), obj.get("dest_ip", ""), obj.get("src_port", 0),
                                 obj.get("dest_port", 0), method=h.get("http_method", ""), host=h.get("hostname", ""),
                                 uri=h.get("url", "") or h.get("uri", ""), user_agent=h.get("http_user_agent", ""),
                                 status=(h.get("status") if isinstance(h.get("status"), int) or (isinstance(h.get("status"), str) and h.get("status").isdigit()) else None),
                                 content_type=h.get("http_content_type", ""),
                                 req_bytes=int(h.get("request_body_len") or 0) if str(h.get("request_body_len", "")).isdigit() else 0,
                                 resp_bytes=int(h.get("length") or 0) if str(h.get("length", "")).isdigit() else 0,
                                 source=evidence_id, extra=extra)
            elif et == "tls":
                tls = obj.get("tls") or {}
                dataset.add_tls(ts, obj.get("src_ip", ""), obj.get("dest_ip", ""), obj.get("src_port", 0),
                                obj.get("dest_port", 0), sni=tls.get("sni", ""), version=tls.get("version", ""),
                                source=evidence_id)
            elif et == "fileinfo":
                fi = obj.get("fileinfo") or {}
                if fi.get("sha256") or fi.get("md5"):
                    dataset.add_file_hash({
                        "sha256": str(fi.get("sha256") or "").lower(), "md5": str(fi.get("md5") or "").lower(),
                        "sha1": str(fi.get("sha1") or "").lower(), "filename": fi.get("filename", ""),
                        "mime_type": fi.get("magic", ""), "size": int(fi.get("size") or 0),
                        "source": evidence_id, "ts": ts, "source_engine": "suricata fileinfo",
                        "state": fi.get("state", ""), "stored": fi.get("stored", False),
                    })
            elif et == "alert":
                a = obj.get("alert") or {}
                dataset.add_alert({
                    "ts": ts, "timestamp": epoch_iso(ts), "signature": a.get("signature", ""),
                    "signature_id": a.get("signature_id"), "category": a.get("category", ""),
                    "severity": a.get("severity"), "action": a.get("action", ""),
                    "gid": a.get("gid"), "rev": a.get("rev"),
                    "src_ip": obj.get("src_ip", ""), "src_port": obj.get("src_port", 0),
                    "dst_ip": obj.get("dest_ip", ""), "dst_port": obj.get("dest_port", 0),
                    "proto": obj.get("proto", ""), "app_proto": obj.get("app_proto", ""),
                    "in_iface": obj.get("in_iface", ""), "source": evidence_id,
                    "payload_printable": (obj.get("payload_printable") or "")[:300],
                })
            elif et in ("stats", "netflow", "anomaly", "metadata", "pcap", "drop"):
                if et == "anomaly":
                    an = obj.get("anomaly") or {}
                    dataset.add_notice({"kind": "eve_anomaly", "ts": ts, "name": an.get("event", ""),
                                        "msg": str(an.get("type") or an.get("layer") or ""),
                                        "id_orig_h": obj.get("src_ip", ""), "id_resp_h": obj.get("dest_ip", ""),
                                        "source": evidence_id})
                elif et == "netflow":
                    nf = obj.get("netflow") or {}
                    dataset.add_flow(obj.get("proto", "tcp"), obj.get("src_ip", ""), nf.get("src_port", 0),
                                     obj.get("dest_ip", ""), nf.get("dest_port", 0), ts=parse_epoch(nf.get("start")) or ts,
                                     end_ts=parse_epoch(nf.get("end")), bytes_fwd=int(nf.get("bytes", 0) or 0),
                                     packets_fwd=int(nf.get("pkts", 0) or 0), source=evidence_id,
                                     new_connection=True, conn_state=str(nf.get("state") or ""))
        except Exception:
            skipped += 1
    return {"rows": rows, "skipped": skipped, "event_types": types}


# --------------------------------------------------------------------------- #
# NetFlow / IPFIX
# --------------------------------------------------------------------------- #
def _match_columns(header: Iterable[str]) -> Dict[str, str]:
    """Map semantic role -> actual header column name."""
    norm = {_norm_col(h): h for h in header}
    out: Dict[str, str] = {}
    for role, aliases in _NETFLOW_COLUMNS.items():
        for alias in aliases:
            key = _norm_col(alias)
            if key in norm and role not in out:
                out[role] = norm[key]
    return out


def _proto_name(value: Any) -> str:
    text = str(value or "").strip().lower()
    return {"6": "tcp", "17": "udp", "1": "icmp", "tcp": "tcp", "udp": "udp", "icmp": "icmp",
            "icmp6": "icmp", "icmpv6": "icmp"}.get(text, text or "unknown")


def _flow_from_mapping(row: Dict[str, Any], cols: Dict[str, str], dataset: NetworkDataset, evidence_id: str,
                       flow_key: str = "") -> bool:
    def get(role: str) -> Any:
        col = cols.get(role)
        return row.get(col) if col else None
    src, dst = get("src_ip"), get("dst_ip")
    if not src or not dst:
        return False
    start = parse_epoch(get("start"))
    end = parse_epoch(get("end"))
    proto = _proto_name(get("proto"))
    try:
        sp = int(float(get("src_port") or 0))
    except (TypeError, ValueError):
        sp = 0
    try:
        dp = int(float(get("dst_port") or 0))
    except (TypeError, ValueError):
        dp = 0
    try:
        b = int(float(get("bytes") or 0))
    except (TypeError, ValueError):
        b = 0
    try:
        p = int(float(get("packets") or 0))
    except (TypeError, ValueError):
        p = 0
    # Exporters may emit one record per direction; merge by 5-tuple, attributing
    # the reverse direction to bytes_rev when it matches an existing flow.
    flags = str(get("flags") or "")
    existing = dataset.flows.get((proto, str(src), sp, str(dst), dp))
    rev_key = (proto, str(dst), dp, str(src), sp)
    if existing is not None:
        dataset.add_flow(proto, src, sp, dst, dp, ts=start, end_ts=end, bytes_fwd=b, packets_fwd=p,
                         source=evidence_id, new_connection=False)
    elif rev_key in dataset.flows:
        dataset.add_flow(proto, dst, dp, src, sp, ts=start, end_ts=end, bytes_rev=b, packets_rev=p,
                         source=evidence_id, new_connection=False)
    else:
        dataset.add_flow(proto, src, sp, dst, dp, ts=start, end_ts=end, bytes_fwd=b, packets_fwd=p,
                         source=evidence_id, new_connection=True, conn_state=flags[:8])
    fl = dataset.flows.get((proto, str(src), sp, str(dst), dp))
    if fl is not None and flow_key:
        fl.source = flow_key or fl.source
    return True


def parse_netflow_csv(path: Path, dataset: NetworkDataset, evidence_id: str) -> Dict[str, Any]:
    rows = skipped = 0
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        sample = fh.read(65536)
        fh.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
        except csv.Error:
            dialect = csv.excel
        reader = csv.DictReader(fh, dialect=dialect)
        cols = _match_columns(reader.fieldnames or [])
        if not {"src_ip", "dst_ip"} <= set(cols):
            return {"rows": 0, "skipped": 0, "error": "no src/dst IP columns recognised", "columns": reader.fieldnames or []}
        for row in reader:
            rows += 1
            if rows > MAX_LOG_RECORDS:
                dataset._limit("NetFlow record cap reached")
                break
            try:
                if not _flow_from_mapping(row, cols, dataset, evidence_id):
                    skipped += 1
            except Exception:
                skipped += 1
    return {"rows": rows, "skipped": skipped, "columns": list(cols.values())}


def parse_ipfix_json(path: Path, dataset: NetworkDataset, evidence_id: str) -> Dict[str, Any]:
    rows = skipped = 0
    for obj in _iter_json_lines(path):
        items = obj if isinstance(obj, list) else [obj]
        for item in items:
            if not isinstance(item, dict):
                continue
            rows += 1
            if rows > MAX_LOG_RECORDS:
                break
            cols = _match_columns(item.keys())
            try:
                if not _flow_from_mapping(item, cols, dataset, evidence_id):
                    skipped += 1
            except Exception:
                skipped += 1
    return {"rows": rows, "skipped": skipped}


# --------------------------------------------------------------------------- #
# Proxy / HTTP access logs / firewall logs
# --------------------------------------------------------------------------- #
def parse_squid(path: Path, dataset: NetworkDataset, evidence_id: str, filename_hint: str = "") -> Dict[str, Any]:
    rows = skipped = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rows += 1
            if rows > MAX_LOG_RECORDS:
                break
            m = _SQUID_RE.match(line)
            if not m:
                skipped += 1
                continue
            try:
                g = m.groupdict()
                from urllib.parse import urlsplit
                parts = urlsplit(g["url"])
                host = (parts.hostname or "").lower()
                uri = parts.path + (("?" + parts.query) if parts.query else "")
                ts = parse_epoch(g["ts"])
                raw_code = g["code"]
                status_code = raw_code.rsplit("/", 1)[-1]
                dataset.add_http(ts, g["client"], host, 0, 3128, method=g["method"], host=host, uri=uri,
                                 status=int(status_code) if status_code.isdigit() else None,
                                 resp_bytes=int(g["bytes"]) if g["bytes"].isdigit() else 0,
                                 content_type=g["mime"], source=evidence_id,
                                 extra={"proxy": "squid", "duration_ms": g["dur"], "hierarchy": g["hier"],
                                        "username": "" if g["user"] == "-" else g["user"],
                                        "scheme": parts.scheme, "url": g["url"]})
            except Exception:
                skipped += 1
    return {"rows": rows, "skipped": skipped}


def parse_clf(path: Path, dataset: NetworkDataset, evidence_id: str, filename_hint: str = "") -> Dict[str, Any]:
    rows = skipped = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rows += 1
            if rows > MAX_LOG_RECORDS:
                break
            m = _CLF_RE.match(line)
            if not m:
                skipped += 1
                continue
            try:
                g = m.groupdict()
                ts = parse_epoch(g["ts"])
                dataset.add_http(ts, g["host"], "", 0, 80, method=g["method"], host="", uri=g["uri"],
                                 user_agent=g.get("ua") or "", status=int(g["status"]),
                                 resp_bytes=int(g["bytes"]) if g["bytes"] != "-" else 0,
                                 source=evidence_id,
                                 extra={"referer": g.get("referer") or "", "log_format": "common/combined",
                                        "log_filename": filename_hint,
                                        "username": "" if g.get("user") in ("-", None) else g.get("user")})
            except Exception:
                skipped += 1
    return {"rows": rows, "skipped": skipped}


def _extract_host_from_url(url: str) -> Tuple[str, str]:
    from urllib.parse import urlsplit
    try:
        p = urlsplit(url if "://" in url else "http://" + url)
        return (p.hostname or "").lower(), p.path or "/"
    except ValueError:
        return "", url


def parse_json_lines_generic(path: Path, dataset: NetworkDataset, evidence_id: str) -> Dict[str, Any]:
    """Generic JSON/JSONL logs: DNS, HTTP, firewall, Zeek JSON."""
    rows = skipped = 0
    zeek_like = 0
    for obj in _iter_json_lines(path):
        rows += 1
        if rows > MAX_LOG_RECORDS:
            dataset._limit("JSON log record cap reached")
            break
        try:
            if any(k in obj for k in ("query", "qname", "domain")) and not any(k in obj for k in ("http_method", "method", "uri")):
                qname = obj.get("query") or obj.get("qname") or obj.get("domain") or ""
                answers = obj.get("answers") or obj.get("answer") or obj.get("data") or []
                if isinstance(answers, str):
                    answers = [answers]
                ts = parse_epoch(obj.get("ts") or obj.get("timestamp") or obj.get("time") or obj.get("time_unix_nano"))
                if dataset.add_dns(ts, obj.get("src_ip") or obj.get("client_ip") or obj.get("src") or "",
                                   obj.get("dst_ip") or obj.get("server") or "",
                                   str(qname), qtype=str(obj.get("qtype") or obj.get("type") or ""),
                                   answers=[str(a) for a in answers][:20] if isinstance(answers, list) else [],
                                   source=evidence_id):
                    continue
            if any(k in obj for k in ("method", "http_method")) and any(k in obj for k in ("uri", "url", "path")):
                h = obj.get("http") if isinstance(obj.get("http"), dict) else {}
                host = obj.get("host") or obj.get("hostname") or h.get("hostname") or ""
                uri = obj.get("uri") or obj.get("url") or obj.get("path") or ""
                if uri.startswith(("http://", "https://")) and not host:
                    host, uri = _extract_host_from_url(uri)
                ts = parse_epoch(obj.get("ts") or obj.get("timestamp") or obj.get("time"))
                dataset.add_http(ts, obj.get("src_ip") or obj.get("client_ip") or obj.get("remote_addr") or "",
                                 obj.get("dst_ip") or obj.get("server_ip") or "", obj.get("src_port") or 0,
                                 obj.get("dst_port") or obj.get("dest_port") or 0,
                                 method=obj.get("method") or obj.get("http_method") or "",
                                 host=str(host), uri=str(uri),
                                 user_agent=obj.get("user_agent") or obj.get("http_user_agent") or "",
                                 status=obj.get("status") or obj.get("status_code"),
                                 content_type=obj.get("content_type") or "",
                                 source=evidence_id,
                                 extra={"json_log": True, "username": obj.get("user") or obj.get("username") or ""})
                continue
            # firewall / Zeek-like JSON
            id_obj = obj.get("id") if isinstance(obj.get("id"), dict) else {}
            src = obj.get("src_ip") or obj.get("src") or obj.get("id.orig_h") or id_obj.get("orig_h")
            dst = obj.get("dst_ip") or obj.get("dst") or obj.get("id.resp_h") or id_obj.get("resp_h")
            if src and dst:
                action = str(obj.get("action") or obj.get("verdict") or obj.get("decision") or "").lower()
                proto = _proto_name(obj.get("proto") or obj.get("protocol"))
                try:
                    sp = int(obj.get("src_port") or obj.get("sport") or id_obj.get("orig_p") or 0)
                    dp = int(obj.get("dst_port") or obj.get("dport") or id_obj.get("resp_p") or 0)
                except (TypeError, ValueError):
                    sp = dp = 0
                ts = parse_epoch(obj.get("ts") or obj.get("timestamp") or obj.get("time") or obj.get("start"))
                b = obj.get("bytes") or obj.get("orig_bytes") or 0
                try:
                    b = int(b)
                except (TypeError, ValueError):
                    b = 0
                if action in ("block", "drop", "deny", "denied", "reject", "reset", "blocked", "drop ", "fail"):
                    # blocked attempts are not added as flows with payload; keep for firewall heuristics
                    dataset.add_notice({"kind": "firewall_block", "ts": obj.get("ts") or obj.get("timestamp"),
                                        "src_ip": str(src), "dst_ip": str(dst), "src_port": sp, "dst_port": dp,
                                        "proto": proto, "action": action, "source": evidence_id,
                                        "rule": obj.get("rule") or obj.get("signature") or obj.get("rule_id") or ""})
                else:
                    dataset.add_flow(proto, str(src), sp, str(dst), dp, ts=ts, bytes_fwd=b, source=evidence_id,
                                     new_connection=True, service=str(obj.get("service") or obj.get("app") or ""),
                                     conn_state=action[:16])
                    if action in ("block", "deny", "drop", "reject"):
                        pass
                zeek_like += 1
                continue
        except Exception:
            skipped += 1
    return {"rows": rows, "skipped": skipped, "flow_like": zeek_like}


def parse_firewall_kv(path: Path, dataset: NetworkDataset, evidence_id: str, filename_hint: str = "") -> Dict[str, Any]:
    """Parse key=value firewall logs (iptables/ufw/pf/fortigate/zeek-ish)."""
    rows = skipped = blocked = 0
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            rows += 1
            if rows > MAX_LOG_RECORDS:
                dataset._limit("Firewall log record cap reached")
                break
            kv: Dict[str, str] = {}
            for m in _KV_RE.finditer(line):
                kv[m.group(1).lower()] = m.group(3) if m.group(3) is not None else m.group(4)
            src = kv.get("src") or kv.get("src_ip") or kv.get("source") or kv.get("saddr") or kv.get("srcip")
            dst = kv.get("dst") or kv.get("dst_ip") or kv.get("destination") or kv.get("daddr") or kv.get("dstip")
            if not src or not dst:
                skipped += 1
                continue
            def _pick_int(*keys: str) -> int:
                for k in keys:
                    if k in kv:
                        try:
                            return int(kv[k])
                        except ValueError:
                            return 0
                return 0
            sp = _pick_int("spt", "src_port", "sport", "srcport", "sport")
            dp = _pick_int("dpt", "dst_port", "dport", "dstport", "dport")
            proto = _proto_name(kv.get("proto") or kv.get("protocol") or kv.get("protoname"))
            action = (kv.get("action") or kv.get("act") or kv.get("verdict") or kv.get("decision") or "").lower()
            ts = parse_epoch(kv.get("ts") or kv.get("time") or kv.get("timestamp") or kv.get("date") or kv.get("start"))
            b = _pick_int("bytes", "len", "length", "size")
            rule = kv.get("rule") or kv.get("rulename") or kv.get("policy") or kv.get("chain") or ""
            if action in ("block", "drop", "deny", "denied", "reject", "reset", "blocked", "fail"):
                blocked += 1
                dataset.add_notice({"kind": "firewall_block", "ts": kv.get("ts") or kv.get("time"),
                                    "src_ip": src, "dst_ip": dst, "src_port": sp, "dst_port": dp,
                                    "proto": proto, "action": action, "source": evidence_id, "rule": rule})
            else:
                dataset.add_flow(proto, src, sp, dst, dp, ts=ts, bytes_fwd=b, source=evidence_id,
                                 new_connection=True, conn_state=action[:16])
                if action in ("allow", "accept", "pass", "permit", "allowed"):
                    dataset.add_notice({"kind": "firewall_allow", "ts": kv.get("ts") or kv.get("time"),
                                        "src_ip": src, "dst_ip": dst, "src_port": sp, "dst_port": dp,
                                        "proto": proto, "action": action, "source": evidence_id, "rule": rule})
    return {"rows": rows, "skipped": skipped, "blocked": blocked}


def parse_generic_lines(path: Path, dataset: NetworkDataset, evidence_id: str, filename_hint: str = "") -> Dict[str, Any]:
    """Best-effort syslog/line parser for firewall, DNS and proxy text logs."""
    # Delegate to specialised parsers by sampling the first non-empty lines.
    try:
        lines = []
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if s and not s.startswith("#"):
                    lines.append(s)
                if len(lines) >= 20:
                    break
    except OSError as exc:
        return {"rows": 0, "skipped": 0, "error": str(exc)}
    if not lines:
        return {"rows": 0, "skipped": 0, "error": "empty log"}
    sample = "\n".join(lines)
    if sum(1 for ln in lines if _CLF_RE.match(ln)) >= max(1, len(lines) // 2):
        return parse_clf(path, dataset, evidence_id, filename_hint)
    if sum(1 for ln in lines if _SQUID_RE.match(ln)) >= max(1, len(lines) // 2):
        return parse_squid(path, dataset, evidence_id, filename_hint)
    if sum(1 for ln in lines if _KV_RE.search(ln) and re.search(r"\b(src|dst|spt|dpt|proto)=", ln)) >= max(1, len(lines) // 2):
        return parse_firewall_kv(path, dataset, evidence_id, filename_hint)
    return {"rows": 0, "skipped": len(lines), "error": "format not recognised as a supported network log; file was not analysed"}


FIRST_PARTY_FORMATS = {"zeek", "zeek_json", "suricata_eve", "netflow_csv", "ipfix_json", "json_lines",
                       "squid", "clf", "firewall_kv", "generic_lines"}


def parse_log_file(path: Path, dataset: NetworkDataset, evidence_id: str, filename: str = "") -> Dict[str, Any]:
    fmt = sniff_log_format(path, filename)
    low_name = (filename or path.name).lower()
    if fmt in ("zeek", "zeek_plain"):
        stats = parse_zeek_tsv(path, dataset, evidence_id)
    elif fmt == "suricata_eve":
        stats = parse_suricata_eve(path, dataset, evidence_id)
    elif fmt == "netflow_csv":
        stats = parse_netflow_csv(path, dataset, evidence_id)
    elif fmt == "ipfix_json":
        stats = parse_ipfix_json(path, dataset, evidence_id)
    elif fmt == "squid":
        stats = parse_squid(path, dataset, evidence_id, low_name)
    elif fmt == "clf":
        stats = parse_clf(path, dataset, evidence_id, low_name)
    elif fmt == "firewall_kv":
        stats = parse_firewall_kv(path, dataset, evidence_id, low_name)
    elif fmt == "json_lines":
        # Zeek JSON logs are recognised by _path/path or Zeek-style keys
        with open(path, "rb") as fh:
            head = fh.read(8192).decode("utf-8", "replace")
        if any(k in head for k in ('"_path"', '"id.orig_h"', '"id.resp_h"', '"qtype_name"', '"conn_state"')):
            stats = parse_zeek_json(path, dataset, evidence_id)
            fmt = "zeek_json"
        else:
            stats = parse_json_lines_generic(path, dataset, evidence_id)
    elif fmt == "generic_lines":
        stats = parse_generic_lines(path, dataset, evidence_id, low_name)
    else:
        stats = parse_generic_lines(path, dataset, evidence_id, low_name)
        if stats.get("error"):
            fmt = "unknown"
    stats["format"] = fmt
    return stats
