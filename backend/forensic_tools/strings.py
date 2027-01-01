"""String extraction and indicator (IOC) regex helpers."""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, Iterable, List, Optional, Set
from urllib.parse import urlsplit

ASCII_STR_RE = re.compile(rb"[\x20-\x7e]{4,}")
UTF16LE_STR_RE = re.compile(rb"(?:[\x20-\x7e]\x00){4,}")

URL_RE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\\`^{}\[\]]{4,300}", re.IGNORECASE)
IPV4_RE = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+"
    r"(?:com|net|org|info|biz|io|co|ru|cn|su|ua|de|fr|uk|nl|pl|br|in|ir|kp|kr|jp|au|ca|us|gov|mil|edu|"
    r"top|xyz|online|site|club|pw|tk|ml|ga|cf|gq|cc|ws|me|tv|biz|pro|link|click|download|stream|live|icu|cyou|rest|"
    r"onion|local|internal|lan|test|example)\b",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]{1,64}@(?:[a-zA-Z0-9\-]{1,63}\.)+[A-Za-z]{2,24}\b")
MUTEX_RE = re.compile(r"\b(?:Global|Local)\\[A-Za-z0-9_\-{}]{4,80}\b")
REGISTRY_RE = re.compile(
    r"\b(?:HKLM|HKCU|HKCR|HKU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS)"
    r"(?:\\[A-Za-z0-9 _.\-{}()@#$%&+,=~'\[\]]+)+",
    re.IGNORECASE,
)
FILEPATH_WIN_RE = re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]{1,80}\\){1,8}[^\\/:*?\"<>|\r\n]{1,80}")
USERAGENT_RE = re.compile(r"Mozilla/\d\.\d[^\r\n\"']{0,160}")


def extract_strings(data: bytes, min_len: int = 5, max_strings: int = 6000) -> List[str]:
    """Extract printable ASCII and UTF-16LE strings deterministically."""
    out: List[str] = []
    seen: Set[str] = set()
    if not data:
        return out
    for raw in ASCII_STR_RE.findall(data):
        if len(raw) < min_len:
            continue
        s = raw.decode("ascii", errors="ignore").strip()
        if len(s) >= min_len and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_strings:
                return out
    for raw in UTF16LE_STR_RE.findall(data):
        if len(raw) // 2 < min_len:
            continue
        s = raw.decode("utf-16le", errors="ignore").strip()
        if len(s) >= min_len and s not in seen:
            seen.add(s)
            out.append(s)
            if len(out) >= max_strings:
                return out
    return out


def is_public_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(str(value).strip().strip("[]"))
    except ValueError:
        return False
    # is_global excludes RFC1918, loopback, link-local, CGNAT (100.64/10),
    # documentation ranges and other non-routable space.
    return bool(ip.is_global)


def is_private_ip(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def normalize_ip(value: str) -> Optional[str]:
    try:
        ip = ipaddress.ip_address(str(value).strip().strip("[]"))
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ip)
    except ValueError:
        return None


def normalize_domain(value: str) -> str:
    v = str(value).strip().lower().rstrip(".")
    if v.startswith("*."):
        v = v[2:]
    return v


def normalize_url(value: str) -> str:
    v = str(value).strip().strip("\"'")
    try:
        parts = urlsplit(v)
        if parts.scheme and parts.hostname:
            host = parts.hostname.lower()
            netloc = host + (f":{parts.port}" if parts.port else "")
            return parts._replace(scheme=parts.scheme.lower(), netloc=netloc).geturl()
    except ValueError:
        pass
    return v


def normalize_file_path(value: str) -> str:
    v = str(value).strip().strip("\"'").replace("\\", "/")
    # Strip Windows device prefixes and drive letters so memory/file-scan paths
    # (e.g. "\??\C:\Users\x\a.exe") correlate with disk paths ("/Users/x/a.exe").
    for prefix in ("//?/", "/??/", "//./", "/./"):
        if v.startswith(prefix):
            v = v[len(prefix):]
    if re.match(r"^[A-Za-z]:/", v):
        v = v[2:]
    if v and not v.startswith("/"):
        v = "/" + v
    while "//" in v:
        v = v.replace("//", "/")
    v = v.lower().rstrip("/")
    return v or "/"


def normalize_registry_key(value: str) -> str:
    v = str(value).strip().lower().replace("/", "\\")
    repl = {
        "hkey_local_machine": "hklm", "hkey_current_user": "hkcu",
        "hkey_classes_root": "hkcr", "hkey_users": "hku",
    }
    for long_name, short in repl.items():
        if v.startswith(long_name):
            v = short + v[len(long_name):]
    return v.rstrip("\\")


# Code/API identifiers (e.g. ``System.Net``, ``ADODB.Stream``, ``MSXML2.XMLHTTP``)
# can look like dotted domain names; these are programming namespaces, not
# network indicators, and must not be reported as domains/IOCs.
_CODE_IDENTIFIER_ROOTS = {
    "system", "microsoft", "adodb", "wscript", "msxml", "msxml2", "scripting",
    "internetexplorer", "shell", "excel", "word", "outlook", "powerpoint", "net",
    "activexobject", "windows", "winhttp", "vbscript", "jscript", "new-object",
    "new", "get", "set", "add", "remove", "import", "using", "namespace",
    "console", "threading", "task", "linq", "collections", "generic", "reflection",
    "security", "cryptography", "diagnostics", "globalization", "resources",
    "runtime", "interopservices", "componentmodel", "configuration", "data",
    "drawing", "text", "xml", "io", "web", "forms", "controls", "serviceprocess",
    "management", "timers", "transactions", "uri", "activator", "convert", "math",
    "string", "object", "array", "environment", "process", "processstartinfo",
    "file", "directory", "path", "encoding", "streamreader", "streamwriter",
    "memorystream", "binaryreader", "binarywriter", "filestream", "regex",
    "assembly", "type", "appdomain", "guid", "datetime", "timespan", "intptr",
}
_NON_DOMAIN_IDENTIFIERS = {
    "service.bin", "request.bin", "trace.db", "report.txt", "readme.txt",
}


def _looks_like_code_identifier(token: str, lowered: str) -> bool:
    """True for dotted code identifiers such as ``System.Net`` or ``WScript.Shell``."""
    if lowered in _NON_DOMAIN_IDENTIFIERS:
        return True
    has_upper = any(ch.isupper() for ch in token)
    if not has_upper:
        return False
    parts = lowered.split(".")
    if not parts:
        return False
    root = parts[0]
    if root.startswith("new-"):
        return True
    if root in _CODE_IDENTIFIER_ROOTS:
        # CamelCase/PascalCase dotted identifier: namespace or COM ProgID
        return True
    # Any PascalCase multi-part identifier whose non-final labels are Capitalized
    if len(parts) >= 2 and all(p[:1].isupper() for p in token.split(".")[:-1] if p):
        return True
    return False


def extract_iocs(text_or_bytes, max_each: int = 80) -> Dict[str, List[str]]:
    """Extract URL/IP/domain/email/mutex/registry/path indicators."""
    if isinstance(text_or_bytes, bytes):
        text = "\n".join(extract_strings(text_or_bytes, min_len=5, max_strings=12000))
    else:
        text = str(text_or_bytes or "")
    urls = _uniq_cap(URL_RE.findall(text), max_each, transform=lambda u: u.rstrip(".,;)"))
    ips = _uniq_cap(IPV4_RE.findall(text), max_each)
    url_hosts = set()
    for u in urls:
        try:
            h = urlsplit(u).hostname
            if h:
                url_hosts.add(h.lower())
        except ValueError:
            pass
    domains = []
    for d in DOMAIN_RE.findall(text):
        dl = d.lower().rstrip(".")
        if dl in url_hosts:
            continue
        # skip Windows executable/library file names misread as domains if TLD-like
        if dl.endswith((".exe", ".dll", ".sys", ".py", ".ps1", ".js", ".vbs", ".tmp", ".log", ".bat", ".cmd")):
            continue
        if _looks_like_code_identifier(d, dl):
            continue
        domains.append(dl)
    domains = _uniq_cap(domains, max_each)
    emails = _uniq_cap(EMAIL_RE.findall(text), max_each)
    mutexes = _uniq_cap(MUTEX_RE.findall(text), max_each)
    registry = _uniq_cap(REGISTRY_RE.findall(text), max_each)
    paths = _uniq_cap(FILEPATH_WIN_RE.findall(text), max_each)
    return {
        "urls": urls, "ips": ips, "domains": domains, "emails": emails,
        "mutexes": mutexes, "registry_keys": registry, "file_paths": paths,
    }


def _uniq_cap(values: Iterable[str], cap: int, transform=None) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for v in values:
        if transform:
            v = transform(v)
        v = (v or "").strip()
        if not v or len(v) > 300:
            continue
        key = v.lower()
        if key in seen:
            continue
        seen.add(key)
        out.append(v)
        if len(out) >= cap:
            break
    return out


def looks_like_url(value: str) -> bool:
    return bool(re.match(r"^[a-z][a-z0-9+.\-]*://", value or "", re.IGNORECASE))
