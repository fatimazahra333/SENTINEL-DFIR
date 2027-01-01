"""Deterministic heuristics for disk triage (no external calls)."""

from __future__ import annotations

import re
from pathlib import PurePosixPath
from typing import Dict, List, Optional, Tuple

EXEC_EXTS = {"exe", "dll", "sys", "scr", "com", "pif", "cpl", "msi", "msp", "elf", "so",
             "bin", "drv", "ocx", "jar", "vxd", "lnk", "iso", "img"}
SCRIPT_EXTS = {"ps1", "psm1", "psd1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh",
               "hta", "sh", "bash", "zsh", "py", "pl", "rb", "php", "jsp", "asp", "aspx", "cgi",
               "vba", "ksh", "fish", "lua"}
MACRO_DOC_EXTS = {"docm", "xlsm", "pptm", "dotm", "xltm", "potm", "xlsb", "doc", "xls", "ppt"}
ARCHIVE_EXTS = {"zip", "rar", "7z", "cab", "tar", "gz", "tgz", "bz2", "xz", "iso", "vhd", "vhdx"}
CANDIDATE_EXTS = {"exe", "dll", "scr", "com", "pif", "cpl", "msi", "elf", "so", "jar", "lnk",
                  "ps1", "bat", "cmd", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta",
                  "sh", "py", "pl", "php", "jsp", "asp", "aspx", "cgi"}
DOC_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif",
            "txt", "mp4", "mp3", "zip", "rar", "csv", "rtf"}

SUSPICIOUS_DIR_TOKENS = (
    "/temp/", "/tmp/", "/appdata/local/temp/", "/users/public/", "/programdata/",
    "/$recycle.bin/", "/recycler/", "/windows/tasks/", "/windows/system32/tasks/",
    "/start menu/programs/startup/", "/var/tmp/", "/dev/shm/", "/etc/cron", "/var/spool/cron/",
    "/etc/systemd/system/", "/etc/init.d/", "/etc/rc.local", "/etc/profile.d/", "/run/shm/",
    "/users/", "/home/", "/root/", "/windows/temp/", "/intel/", "/perflogs/",
)
USER_WRITABLE_TOKENS = ("/temp/", "/tmp/", "/appdata/", "/users/", "/programdata/", "/public/",
                        "/dev/shm/", "/var/tmp/", "/$recycle.bin/", "/recycler/", "/perflogs/")
PERSISTENCE_PATH_TOKENS = (
    "/start menu/programs/startup/", "/windows/system32/tasks/", "/windows/tasks/",
    "/etc/cron", "/var/spool/cron/", "/etc/systemd/system/", "/etc/init.d/",
    "/etc/rc.local", "/etc/profile.d/", "/.config/autostart/",
)

SYSTEM_BINARY_LOCATIONS = {
    "svchost.exe": ("/windows/system32/", "/windows/syswow64/"),
    "lsass.exe": ("/windows/system32/", "/windows/syswow64/"),
    "services.exe": ("/windows/system32/",),
    "csrss.exe": ("/windows/system32/",),
    "smss.exe": ("/windows/system32/",),
    "wininit.exe": ("/windows/system32/",),
    "winlogon.exe": ("/windows/system32/",),
    "spoolsv.exe": ("/windows/system32/",),
    "taskhostw.exe": ("/windows/system32/",),
    "lsaiso.exe": ("/windows/system32/",),
    "explorer.exe": ("/windows/",),
    "notepad.exe": ("/windows/system32/", "/windows/", "/windows/syswow64/"),
    "cmd.exe": ("/windows/system32/", "/windows/syswow64/", "/windows/"),
    "powershell.exe": ("/windows/system32/windowspowershell/", "/windows/syswow64/windowspowershell/"),
}

_DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|zip|rar|csv|rtf|html?)"
    r"\.(?:exe|scr|pif|com|bat|cmd|ps1|vbs|vbe|js|jse|jar|lnk|hta|wsf)$", re.IGNORECASE)
_RANDOMISH_RE = re.compile(r"^(?=[a-z0-9_\-]{8,40}\.[a-z0-9]{2,4}$)(?=.*[a-z])(?=.*\d)[a-z0-9]{6,}\.[a-z0-9]{2,4}$")


def extension(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    if "." not in base:
        return ""
    return base.rsplit(".", 1)[-1].lower()


def category_for(name: str) -> Optional[str]:
    ext = extension(name)
    if ext in EXEC_EXTS:
        return "executable"
    if ext in SCRIPT_EXTS:
        return "script"
    if ext in MACRO_DOC_EXTS:
        return "macro_document"
    if ext in ARCHIVE_EXTS:
        return "archive"
    return None


def _norm_path(path: str) -> str:
    return (path or "").replace("\\", "/").lower()


def name_anomaly_reasons(name: str) -> List[str]:
    reasons: List[str] = []
    low = name.lower()
    ext = extension(name)
    if _DOUBLE_EXT_RE.search(name):
        reasons.append(f"double file extension disguising an executable ({name})")
    if any(ord(ch) > 0x24F for ch in name) and (ext in EXEC_EXTS or ext in SCRIPT_EXTS):
        reasons.append("non-ASCII/Unicode characters in executable or script filename")
    if "\u202e" in name or "\u202d" in name:
        reasons.append("right-to-left override character in filename")
    if name != name.rstrip(" .") and (ext in EXEC_EXTS or ext in SCRIPT_EXTS):
        reasons.append("trailing space/dot in filename (extension spoofing)")
    if ext in EXEC_EXTS and _RANDOMISH_RE.match(low) and category_for(name) == "executable":
        reasons.append("random-looking executable filename")
    return reasons


def masquerade_reasons(path: str, name: str) -> List[str]:
    low_name = name.lower()
    p = _norm_path(path)
    if low_name in SYSTEM_BINARY_LOCATIONS:
        expected = SYSTEM_BINARY_LOCATIONS[low_name]
        if not any(p.startswith(prefix) or (prefix in p and p.find(prefix) <= 2) for prefix in expected):
            return [f"system binary name '{name}' outside its expected system directory"]
        # name placed in a temp/user directory even if a /windows/ fragment is present elsewhere
        if "/temp/" in p or "/tmp/" in p or "/users/public/" in p and "/windows/" not in p:
            return [f"system binary name '{name}' in a user-writable directory"]
    return []


def suspicious_path_reasons(path: str, name: str, deleted: bool = False) -> List[str]:
    """Return deterministic heuristic reasons to examine a file more closely."""
    p = _norm_path(path)
    cat = category_for(name)
    ext = extension(name)
    reasons: List[str] = []
    if not name or name in (".", ".."):
        return reasons
    if "/$extend/" in p or "/system volume information/" in p and cat is None:
        return reasons
    persistence_hit = any(tok in p for tok in PERSISTENCE_PATH_TOKENS)
    if persistence_hit and cat in ("executable", "script"):
        reasons.append("executable/script in a persistence (autostart) location")
    if name.lower() == "authorized_keys" or p.endswith("/.ssh/authorized_keys"):
        reasons.append("SSH authorized_keys persistence file")
    if cat == "executable":
        if any(tok in p for tok in ("/temp/", "/tmp/", "/users/public/", "/programdata/", "/dev/shm/",
                                    "/var/tmp/", "/$recycle.bin/", "/recycler/", "/perflogs/")):
            reasons.append("executable stored in a suspicious user-writable directory")
        elif any(tok in p for tok in ("/downloads/", "/desktop/")):
            reasons.append("executable in a user download/desktop directory warrants inspection")
        reasons.extend(masquerade_reasons(path, name))
        reasons.extend(name_anomaly_reasons(name))
        if deleted:
            reasons.append("deleted executable entry recovered by filesystem metadata")
        if ext in ("scr", "pif", "hta", "cpl", "msi", "vbe", "jse", "wsf"):
            reasons.append(f"high-risk file type '.{ext}'")
    elif cat == "script":
        if any(tok in p for tok in ("/temp/", "/tmp/", "/users/public/", "/programdata/", "/dev/shm/",
                                    "/var/tmp/", "/$recycle.bin/", "/recycler/")):
            reasons.append("script stored in a suspicious user-writable directory")
        reasons.extend(name_anomaly_reasons(name))
        if deleted:
            reasons.append("deleted script entry recovered by filesystem metadata")
        if ext in ("hta", "vbe", "jse", "wsf", "wsh"):
            reasons.append(f"high-risk script type '.{ext}'")
        if not reasons and ext in ("ps1", "vbs", "js", "bat", "cmd", "hta", "sh", "py", "php"):
            # scripts outside temp still deserve content inspection (download cradles etc.)
            reasons.append("script file content warrants inspection for execution/download/persistence behavior")
    elif cat in ("macro_document",) and not deleted:
        if any(tok in p for tok in ("/temp/", "/downloads/", "/users/public/", "/appdata/", "/tmp/")):
            reasons.append("macro-capable document in a user-writable/download directory")
    elif ext == "lnk":
        if any(tok in p for tok in ("/temp/", "/tmp/", "/users/public/", "/programdata/", "/startup/",
                                    "/desktop/", "/downloads/", "/$recycle.bin/", "/recycler/")):
            reasons.append("Windows shortcut (.lnk) in a user-writable or startup directory")
        if deleted:
            reasons.append("deleted shortcut (.lnk) recovered by filesystem metadata")
    return reasons


def is_candidate_candidate(name: str, reasons: List[str]) -> bool:
    """Should the file itself be published as a MALWARE_CANDIDATE analysis artifact?"""
    ext = extension(name)
    if ext not in CANDIDATE_EXTS:
        return False
    cat = category_for(name)
    if cat in ("executable", "script"):
        return bool(reasons)
    return ext == "lnk" and bool(reasons)


# --------------------------------------------------------------------------- #
# Content pattern rules
# --------------------------------------------------------------------------- #
PATTERN_RULES: List[Dict[str, object]] = [
    {"id": "powershell_encoded", "description": "PowerShell encoded command / decoded execution",
     "severity": "high", "mitre": ["T1059.001", "T1027"],
     "regex": r"(?:powershell(?:\.exe)?[^\r\n]{0,120}?-(?:enc|encodedcommand|e)\b|FromBase64String|\[Convert\]::FromBase64String)"},
    {"id": "powershell_download", "description": "PowerShell download cradle",
     "severity": "high", "mitre": ["T1105", "T1059.001"],
     "regex": r"(?:DownloadString|DownloadFile|Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod|Start-BitsTransfer)"},
    {"id": "powershell_invoke_expression", "description": "Dynamic PowerShell expression invocation",
     "severity": "high", "mitre": ["T1059.001", "T1027"],
     "regex": r"(?:Invoke-Expression|\bIEX\s*\(|Invoke-Command\s+-ScriptBlock)"},
    {"id": "hidden_execution", "description": "Hidden window / execution-policy bypass flags",
     "severity": "medium", "mitre": ["T1564.003", "T1059"],
     "regex": r"(?:-WindowStyle\s+Hidden|-w(?:indowstyle)?\s+hidden|-ExecutionPolicy\s+(?:Bypass|Unrestricted)|-NoProfile|-NonInteractive)"},
    {"id": "process_injection_apis", "description": "Process-injection related APIs",
     "severity": "high", "mitre": ["T1055"],
     "regex": r"(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC|NtCreateThreadEx|SetThreadContext)"},
    {"id": "credential_theft_markers", "description": "Credential dumping / LSASS access markers",
     "severity": "critical", "mitre": ["T1003", "T1555"],
     "regex": r"(?i)(?:mimikatz|sekurlsa::|lsadump::|procdump[^\r\n]{0,50}lsass|comsvcs\.dll[^\r\n]{0,30}minidump|MiniDumpWriteDump|reg\s+save\s+hklm\\sam|reg\s+save\s+hklm\\security|ntdsutil[^\r\n]{0,40}ntds\.dit)"},
    {"id": "browser_credential_access", "description": "References browser credential stores",
     "severity": "medium", "mitre": ["T1555.003"],
     "regex": r"(?i)(?:Login Data|logins\.json|key4\.db|Network\\Cookies|Cookies\.sqlite|Local State)"},
    {"id": "defense_evasion_disable", "description": "Attempts to disable security controls or clear logs",
     "severity": "high", "mitre": ["T1562.001", "T1070.001"],
     "regex": r"(?i)(?:Set-MpPreference[^\r\n]{0,80}Disable|DisableRealtimeMonitoring|netsh\s+advfirewall\s+set\s+opmode\s+mode=disable|wevtutil(?:\.exe)?\s+(?:cl|clear-log)|Clear-EventLog|-Stop-Service\s+WinDefend|\bsc\s+stop\s+WinDefend|history\s+-c\b|rm\s+-rf\s+/var/log)"},
    {"id": "persistence_commands", "description": "Persistence-related command or registry path",
     "severity": "medium", "mitre": ["T1053", "T1543", "T1547"],
     "regex": r"(?i)(?:schtasks(?:\.exe)?\s+/create|Register-ScheduledTask|New-ScheduledTask|sc(?:\.exe)?\s+create\s|New-Service\b|CurrentVersion\\Run(?:Once)?\b|AppInit_DLLs|Winlogon\\Shell|/etc/cron|crontab\s+-e|systemctl\s+enable)"},
    {"id": "reverse_shell", "description": "Reverse shell / interactive socket behavior",
     "severity": "high", "mitre": ["T1059", "T1071"],
     "regex": r"(?:/dev/tcp/|nc\s+-e\b|ncat\s+-e\b|bash\s+-i\s+>&|pty\.spawn|socket\.socket\(\s*socket\.AF_INET[^\r\n]{0,120}?connect|socat\s+exec|SHELL=/bin/(?:ba)?sh\s+.*\b(?:nc|ncat)\b)"},
    {"id": "download_and_execute_linux", "description": "Downloads and executes remote content (Unix)",
     "severity": "high", "mitre": ["T1105", "T1059.004"],
     "regex": r"(?i)(?:(?:curl|wget)\s+[^\r\n|]{0,160}\|\s*(?:ba|z|da)?sh\b|chmod\s+\+x\s+/(?:tmp|dev/shm)/|base64\s+(?:-d|--decode)[^\r\n|]{0,80}\|\s*(?:ba)?sh\b)"},
    {"id": "encoded_payload", "description": "Base64-encoded payload decoding or transfer",
     "severity": "medium", "mitre": ["T1140", "T1105"],
     "regex": r"(?i)(?:base64\s+(?:-d|--decode)|FromBase64String|b64decode\(|certutil(?:\.exe)?\s+-decode|bitsadmin\s+/transfer)"},
    {"id": "webshell", "description": "Webshell execution primitive on request parameters",
     "severity": "high", "mitre": ["T1505.003"],
     "regex": r"(?i)(?:(?:eval|assert|shell_exec|passthru|system|exec|popen)\s*\(\s*\$_(?:POST|REQUEST|GET|COOKIE)|Request\.(?:Form|QueryString|Cookies)\[[^\]]+\][^\r\n]{0,40}(?:eval|CreateObject|ProcessStartInfo)|ProcessStartInfo[^\r\n]{0,80}cmd\.exe)"},
    {"id": "archiving_exfil", "description": "Archive creation or upload command (possible collection/exfiltration)",
     "severity": "medium", "mitre": ["T1560", "T1048"],
     "regex": r"(?i)(?:rar(?:\.exe)?\s+a\s+|7z(?:\.exe)?\s+a\s+|Compress-Archive|tar\s+[^\r\n]{0,50}czf|curl\s+[^\r\n]{0,100}-F\s+[^\r\n]{0,100}@)"},
    {"id": "wscript_download_exec", "description": "Windows Script Host COM download/execution objects",
     "severity": "medium", "mitre": ["T1059.005", "T1105"],
     "regex": r"(?i)(?:WScript\.Shell|ActiveXObject|MSXML2\.XMLHTTP|WinHttp\.WinHttpRequest|ADODB\.Stream|Shell\.Application)"},
    {"id": "ransomware_markers", "description": "Ransomware note / shadow-copy deletion markers",
     "severity": "critical", "mitre": ["T1486", "T1490"],
     "regex": r"(?i)(?:your files have been encrypted|encrypted your files|send bitcoin|decrypt your files|vssadmin[^\r\n]{0,40}delete\s+shadows|wbadmin[^\r\n]{0,40}delete|bcdedit[^\r\n]{0,40}recoveryenabled\s+no)"},
    {"id": "amsi_bypass", "description": "AMSI bypass technique indicators",
     "severity": "high", "mitre": ["T1562.001"],
     "regex": r"(?i)(?:amsiInitFailed|AmsiScanBuffer|amsi\.dll[^\r\n]{0,60}(?:patch|bypass|corrupt)|\[Ref\]\.Assembly[^\r\n]{0,60}GetTypes)"},
    {"id": "lateral_movement_tools", "description": "Remote execution / lateral movement commands",
     "severity": "medium", "mitre": ["T1021", "T1047"],
     "regex": r"(?i)(?:\bpsexec(?:64)?\b|winrs\s+-r|wmic\s+/node:|Enter-PSSession|Copy-Item[^\r\n]{0,80}\\\\\\|sshpass\s+-p)"},
    {"id": "account_creation", "description": "Local account creation or privilege modification",
     "severity": "medium", "mitre": ["T1136", "T1098"],
     "regex": r"(?i)(?:net\s+user\s+\S+\s+\S+\s+/add|net\s+localgroup\s+administrators[^\r\n]{0,60}/add|useradd\s+-[a-zA-Z]*m|usermod\s+-aG\s+(?:sudo|wheel)|echo\s+[^\r\n]+\|\\s*sudo\s+tee\s+-a\s+/etc/sudoers)"},
    {"id": "windows_scriptlet_exec", "description": "mshta/regsvr32/rundll32 scriptlet execution",
     "severity": "high", "mitre": ["T1218.005", "T1218.010", "T1218.011"],
     "regex": r"(?i)(?:mshta(?:\.exe)?\s+(?:https?://|javascript:|vbscript:)|regsvr32(?:\.exe)?\s+/s\s+/n\s+/u\s+/i:https?://|rundll32(?:\.exe)?\s+(?:javascript:|url\.dll[^\r\n]{0,60}https?://))"},
]

_COMPILED_RULES: List[Tuple[Dict[str, object], re.Pattern]] = [
    (rule, re.compile(str(rule["regex"]))) for rule in PATTERN_RULES
]


def detect_text_patterns(text: str, limit: int = 12) -> List[Dict[str, object]]:
    """Return matched content pattern rules with a short matched excerpt."""
    if not text:
        return []
    hits: List[Dict[str, object]] = []
    for rule, regex in _COMPILED_RULES:
        m = regex.search(text)
        if m:
            start = max(0, m.start() - 30)
            excerpt = text[start: m.end() + 30].replace("\r", " ").replace("\n", " ")
            hits.append({
                "id": rule["id"], "description": rule["description"],
                "severity": rule["severity"], "mitre": list(rule["mitre"]),
                "excerpt": excerpt[:200],
            })
            if len(hits) >= limit:
                break
    return hits


# --------------------------------------------------------------------------- #
# Registry / task heuristics
# --------------------------------------------------------------------------- #
AUTORUN_KEY_SUFFIXES = (
    "\\currentversion\\run", "\\currentversion\\runonce", "\\currentversion\\policies\\explorer\\run",
    "\\currentversion\\runservices", "\\currentversion\\runservicesonce",
)
SUSPICIOUS_AUTORUN_VALUE_RE = re.compile(
    r"(?i)(?:\\temp\\|\\tmp\\|\\appdata\\|\\users\\public\\|\\programdata\\|powershell|pwsh|wscript|cscript|"
    r"mshta|rundll32|regsvr32|cmd(?:\.exe)?\s*/c|\\.vbs\b|\\.js\b|\\.ps1\b|\\.bat\b|\\.cmd\b|\\.hta\b|"
    r"base64|https?://|\\$recycle\.bin|\\startup\\)")
SUSPICIOUS_IMAGE_PATH_RE = SUSPICIOUS_AUTORUN_VALUE_RE
TASK_SUSPICIOUS_RE = re.compile(
    r"(?i)(?:powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32|cmd(?:\.exe)?\s*/c|"
    r"\\temp\\|\\appdata\\|\\users\\public\\|\\programdata\\|base64|https?://|\.vbs\b|\.js\b|\.ps1\b|\.bat\b|\.hta\b)")

EXECUTABLE_PATH_RE = re.compile(r'(?i)([A-Za-z]:\\[^"\r\n<>|]*?\.(?:exe|dll|ps1|vbs|js|bat|cmd|hta|scr|com|py|sh))')


def extract_command_path(text: str) -> Optional[str]:
    """Extract a filesystem path/executable from a command line."""
    if not text:
        return None
    m = EXECUTABLE_PATH_RE.search(text)
    if m:
        return m.group(1).strip()
    m = re.search(r"(?i)^\s*(\"(?:[A-Za-z]:\\|\\\\)[^\"]+\"|\S+\.(?:exe|dll|ps1|vbs|js|bat|cmd|hta|scr|com))", text)
    if m:
        return m.group(1).strip('"')
    return None
