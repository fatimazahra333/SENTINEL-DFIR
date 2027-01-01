#!/usr/bin/env pwsh
# ==============================================================================
# SENTINEL DFIR - Optional forensic tools installer (PowerShell)
# ==============================================================================
# Downloads standalone Windows binaries for tools that are not available as
# pip wheels on Python 3.14:
#   - YARA 4.6.0 (yara64.exe, yarac64.exe)
#   - flare-capa 10.0.0 (capa.exe)
#   - flare-floss v3.2.0 (floss.exe)
#
# These are placed under <sentinel-dfir>/tools/bin/ and auto-detected by
# backend/forensic_tools/registry.py. Deterministic forensics works without
# them; they are only needed for YARA/capa/FLOSS malware analysis.
#
# Requires: internet access, PowerShell 7+ or Windows PowerShell 5.1
# ==============================================================================

$ErrorActionPreference = "Stop"
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Definition
$rootDir = Split-Path -Parent $scriptDir
$binDir = Join-Path $rootDir "tools\bin"

if (-not (Test-Path $binDir)) {
    New-Item -ItemType Directory -Path $binDir -Force | Out-Null
}

Write-Host "SENTINEL DFIR tools installer" -ForegroundColor Cyan
Write-Host "Root: $rootDir" -ForegroundColor Gray
Write-Host "Bin dir: $binDir" -ForegroundColor Gray
Write-Host ""

# ---------------------------------------------------------------------------
# Helper: download a file
# ---------------------------------------------------------------------------
function Download-File($url, $dest) {
    Write-Host "Downloading $url ..." -ForegroundColor Gray
    try {
        Invoke-WebRequest -Uri $url -OutFile $dest -TimeoutSec 120
        Write-Host "  -> $dest" -ForegroundColor Green
    }
    catch {
        Write-Warning "Failed to download $url : $_"
    }
}

# ---------------------------------------------------------------------------
# YARA 4.6.0 (official Windows binaries from GitHub releases)
# ---------------------------------------------------------------------------
$yaraUrl = "https://github.com/VirusTotal/yara/releases/download/v4.6.0/yara-4.6.0-win64.zip"
$yaraZip = Join-Path $env:TEMP "yara-4.6.0-win64.zip"
if (-not (Test-Path (Join-Path $binDir "yara64.exe"))) {
    Download-File $yaraUrl $yaraZip
    if (Test-Path $yaraZip) {
        Expand-Archive -Path $yaraZip -DestinationPath $env:TEMP -Force
        $found = Get-ChildItem -Path $env:TEMP -Filter "yara64.exe" -Recurse | Select-Object -First 1
        if ($found) {
            Copy-Item -Path $found.FullName -Destination (Join-Path $binDir "yara64.exe") -Force
            Write-Host "  Installed yara64.exe" -ForegroundColor Green
        }
        $found = Get-ChildItem -Path $env:TEMP -Filter "yarac64.exe" -Recurse | Select-Object -First 1
        if ($found) {
            Copy-Item -Path $found.FullName -Destination (Join-Path $binDir "yarac64.exe") -Force
            Write-Host "  Installed yarac64.exe" -ForegroundColor Green
        }
    }
} else {
    Write-Host "yara64.exe already present, skipping." -ForegroundColor Gray
}

# ---------------------------------------------------------------------------
# flare-capa 10.0.0
# ---------------------------------------------------------------------------
$capaUrl = "https://github.com/mandiant/capa/releases/download/v10.0.0/capa-10.0.0-win64.zip"
$capaZip = Join-Path $env:TEMP "capa-10.0.0-win64.zip"
$capaDestDir = Join-Path $binDir "capa"
if (-not (Test-Path (Join-Path $binDir "capa\capa.exe"))) {
    Download-File $capaUrl $capaZip
    if (Test-Path $capaZip) {
        Expand-Archive -Path $capaZip -DestinationPath $env:TEMP -Force
        $found = Get-ChildItem -Path $env:TEMP -Filter "capa.exe" -Recurse | Select-Object -First 1
        if ($found) {
            if (-not (Test-Path $capaDestDir)) { New-Item -ItemType Directory -Path $capaDestDir -Force | Out-Null }
            Copy-Item -Path $found.FullName -Destination (Join-Path $capaDestDir "capa.exe") -Force
            Write-Host "  Installed capa\capa.exe" -ForegroundColor Green
        }
    }
} else {
    Write-Host "capa\capa.exe already present, skipping." -ForegroundColor Gray
}

# ---------------------------------------------------------------------------
# flare-floss v3.2.0
# ---------------------------------------------------------------------------
$flossUrl = "https://github.com/fireeye/floss/releases/download/v3.2.0/floss-3.2.0.windows-amd64.exe"
$flossDestDir = Join-Path $binDir "floss"
if (-not (Test-Path (Join-Path $binDir "floss\floss.exe"))) {
    Download-File $flossUrl $flossUrl | Out-Null
    # floss is a single .exe; download directly
    $flossZip = Join-Path $env:TEMP "floss.exe"
    try {
        Invoke-WebRequest -Uri $flossUrl -OutFile $flossZip -TimeoutSec 120
        if (-not (Test-Path $flossDestDir)) { New-Item -ItemType Directory -Path $flossDestDir -Force | Out-Null }
        Copy-Item -Path $flossZip -Destination (Join-Path $flossDestDir "floss.exe") -Force
        Write-Host "  Installed floss\floss.exe" -ForegroundColor Green
    }
    catch {
        Write-Warning "Failed to download floss: $_"
    }
} else {
    Write-Host "floss\floss.exe already present, skipping." -ForegroundColor Gray
}

# ---------------------------------------------------------------------------
# Verify
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "Verification:" -ForegroundColor Cyan
foreach ($tool in @("yara64.exe", "yarac64.exe")) {
    $p = Join-Path $binDir $tool
    if (Test-Path $p) {
        Write-Host "  OK: $p" -ForegroundColor Green
    } else {
        Write-Host "  MISSING: $p (YARA analysis will be unavailable)" -ForegroundColor Yellow
    }
}
foreach ($tool in @("capa\capa.exe", "floss\floss.exe")) {
    $p = Join-Path $binDir $tool
    if (Test-Path $p) {
        Write-Host "  OK: $p" -ForegroundColor Green
    } else {
        Write-Host "  MISSING: $p (capa/FLOSS analysis will be unavailable)" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "Installation complete. You can now run SENTINEL DFIR:" -ForegroundColor Cyan
Write-Host "  cd $rootDir" -ForegroundColor Gray
Write-Host "  copy .env.example .env   # then add GROQ_API_KEY if desired" -ForegroundColor Gray
Write-Host "  python -m backend.main" -ForegroundColor Gray
