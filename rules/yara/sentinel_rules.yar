/*
    SENTINEL DFIR - built-in YARA rules
    These rules are conservative indicators used to flag artifacts for
    static malware analysis. A match is a suspicious indicator, not proof
    of maliciousness. Metadata is read by SENTINEL's YARA adapter.
*/

rule SENTINEL_EICAR_Test_String : test anti_malware
{
    meta:
        description = "Standard EICAR antivirus test string"
        severity = "high"
        mitre = ""
        author = "SENTINEL DFIR"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii wide
    condition:
        $eicar
}

rule SENTINEL_Suspicious_PowerShell_Encoded : powershell execution
{
    meta:
        description = "PowerShell command using encoded/expression invocation"
        severity = "high"
        mitre = "T1059.001"
    strings:
        $ps = "powershell" ascii wide nocase
        $enc1 = "-EncodedCommand" ascii wide nocase
        $enc2 = "-enc " ascii wide nocase
        $enc3 = "FromBase64String" ascii wide nocase
        $iex = "Invoke-Expression" ascii wide nocase
        $iex2 = "IEX(" ascii wide nocase
    condition:
        filesize < 20MB and $ps and any of ($enc*) or filesize < 20MB and $ps and any of ($iex*)
}

rule SENTINEL_PowerShell_Download_Cradle : powershell download
{
    meta:
        description = "Script or document downloads and executes remote content"
        severity = "high"
        mitre = "T1105,T1059.001"
    strings:
        $a1 = "DownloadString" ascii wide nocase
        $a2 = "DownloadFile" ascii wide nocase
        $a3 = "Net.WebClient" ascii wide nocase
        $a4 = "Invoke-WebRequest" ascii wide nocase
        $a5 = "Start-BitsTransfer" ascii wide nocase
        $a6 = "Invoke-RestMethod" ascii wide nocase
        $b1 = "Invoke-Expression" ascii wide nocase
        $b2 = "IEX(" ascii wide nocase
        $b3 = "Start-Process" ascii wide nocase
        $c1 = "-WindowStyle Hidden" ascii wide nocase
        $c2 = "ExecutionPolicy Bypass" ascii wide nocase
        $c3 = "-NoProfile" ascii wide nocase
    condition:
        filesize < 10MB and any of ($a*) and any of ($b*) or filesize < 10MB and any of ($a*) and 2 of ($c*)
}

rule SENTINEL_Process_Injection_API_Sequence : pe injection
{
    meta:
        description = "PE references process-injection API names"
        severity = "high"
        mitre = "T1055"
    strings:
        $i1 = "VirtualAllocEx" ascii
        $i2 = "WriteProcessMemory" ascii
        $i3 = "CreateRemoteThread" ascii
        $i4 = "NtUnmapViewOfSection" ascii
        $i5 = "NtWriteVirtualMemory" ascii
        $i6 = "NtMapViewOfSection" ascii
        $i7 = "QueueUserAPC" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 64MB and 3 of them
}

rule SENTINEL_Credential_Theft_Tool_Markers : credential_access
{
    meta:
        description = "Credential dumping tool or LSASS credential-access markers"
        severity = "critical"
        mitre = "T1003,T1555"
    strings:
        $m1 = "sekurlsa::logonpasswords" ascii wide nocase
        $m2 = "lsadump::sam" ascii wide nocase
        $m3 = "mimikatz" ascii wide nocase
        $m4 = "sekurlsa::wdigest" ascii wide nocase
        $m5 = "kerberos::golden" ascii wide nocase
        $p1 = "lsass.exe" ascii wide nocase
        $p2 = "CryptUnprotectData" ascii wide nocase
        $p3 = "Login Data" ascii wide nocase
        $p4 = "logins.json" ascii wide nocase
        $p5 = "minidumpwritedump" ascii wide nocase
        $p6 = "MiniDumpWriteDump" ascii wide nocase
    condition:
        filesize < 64MB and (any of ($m*) or any of ($p1,$p2,$p3,$p4) and any of ($p5,$p6))
}

rule SENTINEL_Multi_Indicator_Dropper : dropper behavior
{
    meta:
        description = "PE contains multiple dropper/execution/network indicators"
        severity = "high"
        mitre = "T1055,T1059,T1105"
    strings:
        $s1 = "gate.php" ascii wide nocase
        $s2 = "cmd.exe /c" ascii wide nocase
        $s3 = "VirtualAllocEx" ascii
        $s4 = "WriteProcessMemory" ascii
        $s5 = "CreateRemoteThread" ascii
        $s6 = "schtasks /create" ascii wide nocase
        $s7 = "CurrentVersion\\Run" ascii wide nocase
        $s8 = "powershell -enc" ascii wide nocase
        $s9 = "/submit.php" ascii wide nocase
        $s10 = "WinExec" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 64MB and 3 of them
}

rule SENTINEL_Ransomware_Note_Markers : ransomware
{
    meta:
        description = "Ransom-note language and payment indicators"
        severity = "critical"
        mitre = "T1486"
    strings:
        $r1 = "your files have been encrypted" ascii wide nocase
        $r2 = "your personal files are encrypted" ascii wide nocase
        $r3 = "all your files have been encrypted" ascii wide nocase
        $r4 = "to decrypt your files" ascii wide nocase
        $r5 = "send bitcoin" ascii wide nocase
        $r6 = "decryption key" ascii wide nocase
        $r7 = "your files are now encrypted" ascii wide nocase
        $r8 = "wall street market" ascii wide nocase
    condition:
        filesize < 2MB and 3 of them
}

rule SENTINEL_Registry_Persistence_Script : persistence
{
    meta:
        description = "Script or document installs/autoruns persistence"
        severity = "medium"
        mitre = "T1547.001,T1053"
    strings:
        $p1 = "CurrentVersion\\Run" ascii wide nocase
        $p2 = "CurrentVersion\\RunOnce" ascii wide nocase
        $p3 = "schtasks /create" ascii wide nocase
        $p4 = "Register-ScheduledTask" ascii wide nocase
        $p5 = "sc create" ascii wide nocase
        $p6 = "New-Service" ascii wide nocase
        $p7 = "AppInit_DLLs" ascii wide nocase
        $p8 = "Winlogon\\Shell" ascii wide nocase
        $p9 = "Startup\\" ascii wide nocase
    condition:
        filesize < 10MB and 2 of them
}

rule SENTINEL_Windows_Script_Host_Download_Exec : script download
{
    meta:
        description = "JScript/VBScript uses Windows Script Host COM objects for download or execution"
        severity = "high"
        mitre = "T1059.005,T1105"
    strings:
        $w1 = "WScript.Shell" ascii wide nocase
        $w2 = "ActiveXObject" ascii wide nocase
        $w3 = "MSXML2.XMLHTTP" ascii wide nocase
        $w4 = "WinHttp.WinHttpRequest" ascii wide nocase
        $w5 = "ADODB.Stream" ascii wide nocase
        $w6 = "SaveToFile" ascii wide nocase
        $w7 = "Shell.Application" ascii wide nocase
        $w8 = "Run(" ascii wide nocase
    condition:
        filesize < 5MB and 3 of them and any of ($w1,$w2)
}

rule SENTINEL_Unix_Reverse_Shell_Markers : reverse_shell
{
    meta:
        description = "Unix shell script contains reverse-shell or interactive socket patterns"
        severity = "high"
        mitre = "T1059.004,T1071"
    strings:
        $u1 = "/dev/tcp/" ascii
        $u2 = "/bin/sh -i" ascii
        $u3 = "/bin/bash -i" ascii
        $u4 = "nc -e" ascii
        $u5 = "ncat -e" ascii
        $u6 = "mkfifo" ascii
        $u7 = "socket.socket(socket.AF_INET" ascii
        $u8 = "pty.spawn(" ascii
        $u9 = "bash -i >&" ascii
    condition:
        filesize < 5MB and any of ($u1,$u2,$u3,$u4,$u5,$u6,$u7,$u8,$u9)
}

rule SENTINEL_Webshell_Markers : webshell
{
    meta:
        description = "Script contains multiple webshell execution primitives"
        severity = "high"
        mitre = "T1505.003"
    strings:
        $x1 = "eval(" ascii nocase
        $x2 = "base64_decode(" ascii nocase
        $x3 = "shell_exec(" ascii nocase
        $x4 = "passthru(" ascii nocase
        $x5 = "system($_" ascii nocase
        $x6 = "Request.Form" ascii nocase
        $x7 = "Request.QueryString" ascii nocase
        $x8 = "cmd.exe /c" ascii wide nocase
        $x9 = "/bin/sh" ascii
    condition:
        filesize < 2MB and 3 of them and any of ($x1,$x3,$x4,$x5)
}

rule SENTINEL_Embedded_C2_HTTP_Config : c2_config
{
    meta:
        description = "Artifact embeds HTTP URL with command/gate path and user-agent or command execution string"
        severity = "medium"
        mitre = "T1071.001"
    strings:
        $h1 = "http://" ascii wide nocase
        $h2 = "https://" ascii wide nocase
        $p1 = "gate.php" ascii wide nocase
        $p2 = "/submit.php" ascii wide nocase
        $p3 = "/panel/" ascii wide nocase
        $p4 = "/gate" ascii wide nocase
        $c1 = "User-Agent" ascii wide nocase
        $c2 = "cmd.exe" ascii wide nocase
        $c3 = "powershell" ascii wide nocase
    condition:
        filesize < 8MB and any of ($h*) and any of ($p*) and any of ($c*)
}
