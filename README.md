# SENTINEL DFIR — Autonomous Multi-Agent DFIR Platform

SENTINEL DFIR is a real autonomous multi-agent digital forensics
and incident response platform. It runs four forensic agents concurrently on
disk, memory, and network evidence, correlates findings deterministically, interprets results with Groq, and produces JSON/HTML/PDF reports.

**Preserved project:** The existing TraceMind AI project in the parent folder
is untouched. All SENTINEL work lives under `sentinel-dfir/`.

---

## Architecture

```
sentinel-dfir/
├── backend/
│   ├── api/              # FastAPI backend + SSE event stream + minimal UI
│   ├── agents/
│   │   ├── disk_agent/        # Agent 1: disk forensics (ZIP, TSK/pytsk3, YARA, heuristics)
│   │   ├── memory_agent/      # Agent 2: Volatility 3 memory forensics
│   │   ├── network_agent/     # Agent 3: PCAP/Zeek/Suricata/NetFlow/firewall/proxy logs
│   │   └── malware_agent/     # Agent 4: event-driven static malware analysis (YARA/capa/FLOSS/pefile)
│   │   └── base.py            # Shared agent context, findings, candidates
│   ├── correlation/           # Deterministic cross-agent correlation + unified timeline
│   ├── database/              # SQLite WAL persistence (investigations, evidence, findings, candidates, events)
│   ├── event_bus/             # Durable SQLite event log (Redis-Streams-equivalent semantics)
│   ├── evidence/              # Immutable evidence store, SHA-256 integrity, ZIP safety
│   ├── forensic_tools/        # Tool adapters (YARA, capa, FLOSS, Volatility, registry, strings)
│   ├── groq/                  # Optional Groq reasoning layer (structured JSON + Pydantic + citations)
│   ├── orchestrator/          # Asyncio orchestrator: concurrent agents, retries, recovery
│   ├── reporting/             # 15-section report builder + JSON/HTML/PDF exporters
│   ├── schemas/               # Pydantic models + normalization
│   ├── tests/                 # pytest suite (evidence, agents, orchestrator, correlation, Groq, reporting, API)
│   ├── config.py              # Runtime configuration (env vars)
│   └── main.py                # Uvicorn entry point
├── frontend/
│   └── index.html             # Minimal vanilla HTML/JS frontend (no build step)
├── rules/yara/
│   └── sentinel_rules.yar     # Built-in conservative YARA rules
├── tools/bin/                 # Optional standalone binaries (yara64, capa, floss)
├── docker-compose.yml
├── Dockerfile
├── scripts/install_tools.ps1  # PowerShell script to download Windows binaries
├── .env.example               # Environment configuration template
├── requirements.txt           # Python dependencies
└── README.md
```

---

## Core Design Decisions

| Area | Decision |
|------|----------|
| **Event bus** | SQLite WAL event log (`events` table, `seq` autoincrement, dedupe keys, per-subscriber offsets) — Redis-Streams-equivalent, no Redis dependency |
| **Agents** | `asyncio` coroutines; blocking forensic work in `asyncio.to_thread`; malware concurrency bounded by `asyncio.Semaphore` |
| **Agent 4 (Malware)** | Event-driven subscriber to `MALWARE_CANDIDATE`; starts immediately, does not wait for Agents 1–3 |
| **Failure isolation** | One agent failing never stops the others; retries with backoff |
| **Static-only malware** | Samples never executed; analysis on hash-verified read-only copies |
| **Evidence** | Originals preserved read-only; SHA-256 verified; ZIP path-traversal protection |
| **Groq** | Optional, never the detection engine; structured JSON + Pydantic + citation validation; graceful degradation |
| **Reporting** | 15 sections; JSON/HTML/PDF; clearly separates confirmed vs suspicious vs AI hypotheses |

---

## Installation

### 1. Prerequisites

- Windows 10/11 or Linux
- Python 3.11+ (tested on Python 3.14.5)
- 8+ GB RAM recommended (Volatility memory analysis needs ~4 GB per process)


### 2. Python dependencies

```powershell
cd sentinel-dfir
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

`requirements.txt` includes: `fastapi`, `uvicorn`, `scapy`, `pefile`, `pytsk3`, `dissect.evidence`, `volatility3`, `regipy`, `fpdf2`, `pytest`, `pytest-asyncio`, `httpx`, `python-multipart`, `jinja2`, `python-dotenv`, `requests`, `psutil`, `cryptography`.

Optional pip wheels that are NOT installed (SENTINEL detects their absence honestly):
- `yara-python` (replaced by standalone `yara64` binary)
- `capa` / `floss` pip packages (replaced by standalone Windows binaries)

### 3. Optional forensic binaries (Windows)

For full YARA / capa / FLOSS malware analysis, download the standalone binaries:

```powershell
cd sentinel-dfir
.\scripts\install_tools.ps1
```

This places binaries under `tools/bin/`:
- `tools/bin/yara64.exe` / `yarac64.exe` (YARA 4.6.0)
- `tools/bin/capa/capa.exe` (capa 10.0.0)
- `tools/bin/floss/floss.exe` (FLOSS v3.2.0)

The platform already detected these binaries during development. Without them, YARA/capa/FLOSS
analysis is reported as unavailable and the pipeline continues.

### 4. Environment configuration

```powershell
copy .env.example .env
```

Edit `.env` and set `GROQ_API_KEY` if you have a Groq key for optional AI reasoning.
Deterministic forensics works fully without Groq.

Key `.env` settings:
| Variable | Default | Description |
|----------|---------|-------------|
| `GROQ_API_KEY` | (empty) | Groq API key for optional AI reasoning |
| `GROQ_MODEL` | `llama-3.3-70b-versatile` | Groq model |
| `SENTINEL_DATA_DIR` | `./data` | Data directory (DB, evidence, reports) |
| `SENTINEL_MAX_UPLOAD_MB` | `4096` | Max upload size |
| `SENTINEL_AGENT_TIMEOUT_SECONDS` | `900` | Per-agent timeout |
| `SENTINEL_TOOL_TIMEOUT_SECONDS` | `300` | Per-tool timeout |
| `SENTINEL_MALWARE_CONCURRENCY` | `2` | Max concurrent malware analyses |
| `SENTINEL_ALLOW_SYMBOL_FETCH` | `0` | Allow Volatility online symbol fetch (0 = offline only) |
| `SENTINEL_DYNAMIC_ANALYSIS` | `0` | Must remain 0 (dynamic analysis disabled) |

---

## Running

### Backend (API + agents)

```powershell
cd sentinel-dfir
python -m backend.main
```

The API listens on `http://127.0.0.1:8000` (configurable via `SENTINEL_HOST`/`SENTINEL_PORT`).

Endpoints:
- `GET /api/health` — health, Groq status, tool availability
- `GET /api/tools` — detected forensic tools
- `POST /api/investigations` — create investigation
- `POST /api/investigations/{id}/evidence` — upload evidence file
- `POST /api/investigations/{id}/evidence/path` — ingest local path
- `POST /api/investigations/{id}/start` — start concurrent agents
- `POST /api/investigations/{id}/cancel` — cancel investigation
- `GET /api/investigations/{id}/status` — investigation + agent status
- `GET /api/investigations/{id}/findings` — list findings
- `GET /api/investigations/{id}/candidates` — malware candidates
- `GET /api/investigations/{id}/analyses` — malware static analyses
- `GET /api/investigations/{id}/correlations` — cross-agent correlations
- `GET /api/investigations/{id}/timeline` — unified incident timeline
- `GET /api/investigations/{id}/events` — durable event log
- `GET /api/investigations/{id}/stream` — SSE live event stream
- `POST /api/investigations/{id}/report/generate` — build JSON/HTML/PDF report
- `GET /api/investigations/{id}/report/download/{fmt}` — download report
- `GET /` / `/ui` — minimal frontend

### Frontend

Open `http://127.0.0.1:8000/` in a browser. The frontend (vanilla HTML/JS, no build step)
lets you create investigations, upload evidence, start/cancel, monitor all four agents
independently, view live findings/candidates/correlations/timeline, and download reports.

### Docker

```powershell
docker-compose up --build
```

---

## Testing

Run the full pytest suite from `sentinel-dfir/`:

```powershell
cd sentinel-dfir
python -m pytest backend/tests -x -q
```

Test modules:
- `test_evidence.py` — ingestion, integrity, ZIP traversal protection, dedupe
- `test_disk_agent.py` — ZIP scanning, suspicious file detection, limitations
- `test_network_agent.py` — PCAP, Zeek, Suricata EVE, NetFlow, firewall, Squid, beaconing
- `test_memory_agent.py` — Volatility cache path, unavailable-tool honesty
- `test_malware_agent.py` — EICAR detection, PowerShell/PESH analysis, hash dedupe, no-execution
- `test_orchestrator.py` — concurrent agents, failure isolation, cancel, restart recovery
- `test_correlation.py` — cross-agent matching, generic filename exclusion, timeline
- `test_groq.py` — mocked client (401/429/413/5xx/invalid JSON), citation validation
- `test_reporting.py` — 15 sections, JSON/HTML/PDF export
- `test_api.py` — FastAPI TestClient smoke tests

### Measured benchmarks (from development)

| Scenario | Duration |
|----------|----------|
| Disk scan (10 ZIP members) | ~2–10 s |
| Network parse (4,000 packets + 5 logs) | ~3–4 s |
| Memory (cached Volatility rows) | ~4–6 s |
| Malware analysis (6 candidates, concurrency 2) | ~4–10 s |
| Full investigation (disk+memory+network+malware) | ~17 s |
| Report generation (JSON/HTML/PDF) | ~1–2 s |

---

## Supported / Unsupported Evidence Formats

| Format | Status | Notes |
|--------|--------|-------|
| ZIP archives | ✅ Supported | Path-traversal protection, size limits |
| RAW/DD/IMG disk images | ✅ Supported | Via pytsk3 / The Sleuth Kit |
| E01 / EWF | ✅ Supported | Via libewf or `dissect.evidence` fallback |
| Fixed VHD | ✅ Supported | Converted to raw working copy |
| VHDX / dynamic VHD | ❌ Unsupported | Guidance provided; convert to raw first |
| Mounted forensic directories | ✅ Supported | Snapshotted to deterministic ZIP |
| Windows RAM dumps (RAW) | ✅ Supported | Via Volatility 3 |
| VMware `.vmem` / `.vmss` | ⚠️ Convert first | Not a raw RAM dump — use VMware's `vmss2raw` to convert to RAW, then ingest as `kind=memory`. See Known Limitations. |
| PCAP / PCAPNG | ✅ Supported | Via Scapy |
| Zeek logs (TSV) | ✅ Supported | conn, dns, http, ssl, files, etc. |
| Suricata EVE JSON | ✅ Supported | alerts, http, dns, fileinfo, flow |
| NetFlow / IPFIX CSV | ✅ Supported | Flexible column aliases |
| Firewall / proxy logs | ✅ Supported | KV and Squid formats |

### Unsupported / Missing Tools (reported honestly)

The following are NOT installed on the development host. SENTINEL detects and reports
their absence; the pipeline continues without them:

- `tshark`, `tcpdump`, `zeek`, `suricata` (network parsing is done via Scapy + built-in log parsers)
- `yara-python` pip package (standalone `yara64.exe` binary used instead)
- `flare-capa` / `flare-floss` pip packages (standalone Windows binaries used instead)
- `lief` (PE parsing done via `pefile`)
- `weasyprint` (PDF via `fpdf2`)
- `maxminddb` (no GeoIP enrichment)
- `redis` (SQLite event log used instead)
- `docker`, `qemu-img`, `7z` (not required)
- Plaso / `log2timeline.py` (not required)
- TSK CLI tools (pytsk3 Python bindings used instead)

### Security Model

- Original evidence is immutable and read-only; SHA-256 verified on access
- Malware samples are **never executed** — static analysis only
- Analysis copies are hash-verified, read-only, stored under `data/extracted/`
- Browser credential stores (`Login Data`, `logins.json`, `key4.db`, `cookies.sqlite`) are
  reported by presence only — never read or parsed
- `SAM`, `SECURITY` hives and `/etc/shadow` are never read
- No auto-execution; no unrestricted external network from workers (Volatility offline by default)
- ZIP path-traversal protection; size limits on uploads and archives

---

## Known Limitations

- PDF export uses `fpdf2` with TTF fallback; complex Unicode may render with core fonts
- Groq reasoning is optional and token-bounded; large investigations use compact context
- Volatility symbol fetching is offline by default (`SENTINEL_ALLOW_SYMBOL_FETCH=0`)
- Dynamic malware analysis is permanently disabled
- VHDX/dynamic VHD disk images are explicitly unsupported
- VMware `.vmem` / `.vmss` memory files are **not** raw RAM dumps; Volatility 3 cannot parse them directly. Convert with VMware's `vmss2raw` utility to a RAW file, then ingest as `kind=memory`. Without conversion, Volatility plugins fail honestly and no memory findings or malware candidates are produced from that file.
- To reduce console noise, set `SENTINEL_LOG_LEVEL=WARNING` (or `DEBUG` for full uvicorn/fontTools output). Default is `INFO` for SENTINEL's own logs; third-party access/fontTools logs are suppressed unless `DEBUG`.
