"""Report exporters: JSON, self-contained HTML and PDF.

All three formats render the same deterministic report built by
:class:`backend.reporting.builder.ReportBuilder`. HTML/PDF are deliberately
plain and printable; AI content is placed in dedicated, clearly labelled
blocks and is never merged into evidence lists.
"""

from __future__ import annotations

import html
import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

from backend.config import Settings
from backend.reporting.builder import AGENT_LABELS, ReportBuilder
from backend.schemas.models import utc_now

logger = logging.getLogger(__name__)

SECTION_KEYS = [
    "1_executive_summary", "2_investigation_scope", "3_evidence_inventory", "4_disk_findings",
    "5_memory_findings", "6_network_findings", "7_malware_findings", "8_cross_agent_correlations",
    "9_unified_incident_timeline", "10_iocs", "11_mitre_attack", "12_severity_confidence",
    "13_recommended_ir_actions", "14_investigation_limitations", "15_technical_evidence_appendix",
]

SEVERITY_COLORS = {
    "critical": "#7f1d1d", "high": "#b91c1c", "medium": "#b45309", "low": "#1d4ed8", "info": "#475569",
}


def _esc(value: Any) -> str:
    return html.escape("" if value is None else str(value), quote=True)


def _pretty(value: Any, limit: int = 0) -> str:
    try:
        text = json.dumps(value, indent=2, ensure_ascii=False, default=str)
    except Exception:
        text = str(value)
    if limit and len(text) > limit:
        text = text[:limit] + "\n…"
    return text


# --------------------------------------------------------------------------- #
# Output paths
# --------------------------------------------------------------------------- #
def report_paths(settings: Settings, investigation_id: str) -> Dict[str, Path]:
    base = settings.reports_dir / investigation_id
    return {"json": base / "report.json", "html": base / "report.html", "pdf": base / "report.pdf"}


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #
def export_json(report: Dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2, ensure_ascii=False, default=str)
    os.replace(tmp, path)
    return path


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #
_CSS = """
:root { --ink:#0f172a; --muted:#475569; --line:#cbd5e1; --bg:#f8fafc; --accent:#0f766e; }
* { box-sizing: border-box; }
body { font-family: "Segoe UI", system-ui, Arial, sans-serif; color: var(--ink); margin: 0; background: #fff; line-height: 1.45; }
header.cover { padding: 28px 36px; background: #0f172a; color: #f1f5f9; }
header.cover h1 { margin: 0 0 6px; font-size: 24px; letter-spacing: .3px; }
header.cover .sub { color: #cbd5e1; font-size: 12px; }
nav.toc { padding: 14px 36px; background: var(--bg); border-bottom: 1px solid var(--line); font-size: 12.5px; }
nav.toc a { color: var(--accent); text-decoration: none; margin-right: 12px; display: inline-block; }
main { padding: 10px 36px 60px; }
section.report-section { margin-top: 26px; }
section.report-section > h2 { font-size: 18px; border-bottom: 2px solid var(--accent); padding-bottom: 4px; margin-bottom: 10px; }
h3 { font-size: 14.5px; margin: 16px 0 6px; }
h4 { font-size: 13px; margin: 12px 0 4px; color: var(--muted); text-transform: uppercase; letter-spacing: .4px; }
p { margin: 6px 0; font-size: 12.8px; }
.narrative { background: var(--bg); border-left: 4px solid var(--accent); padding: 10px 12px; font-size: 13px; }
.ai-block { background: #f5f3ff; border: 1px solid #c4b5fd; border-left: 4px solid #7c3aed; padding: 10px 12px; margin: 10px 0; }
.ai-block h4 { color: #5b21b6; margin-top: 0; }
.badge { display: inline-block; padding: 1px 7px; border-radius: 9px; font-size: 10.5px; font-weight: 600; color: #fff; background: #475569; vertical-align: middle; }
.badge.sev-critical { background: #7f1d1d; } .badge.sev-high { background: #b91c1c; }
.badge.sev-medium { background: #b45309; } .badge.sev-low { background: #1d4ed8; } .badge.sev-info { background: #475569; }
.badge.cls-confirmed_observation { background: #0f766e; } .badge.cls-suspicious_indicator { background: #b45309; }
.badge.cls-ai_hypothesis { background: #6d28d9; } .badge.cls-unverified_conclusion { background: #475569; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 14px; font-size: 11.6px; }
th, td { border: 1px solid var(--line); padding: 4px 6px; vertical-align: top; text-align: left; word-break: break-word; }
th { background: #e2e8f0; font-weight: 600; }
tr:nth-child(even) td { background: #f8fafc; }
code, .mono { font-family: Consolas, "Courier New", monospace; font-size: 11px; }
pre { background: #0f172a; color: #e2e8f0; padding: 8px 10px; overflow-x: auto; font-size: 10.8px; border-radius: 4px; white-space: pre-wrap; word-break: break-word; }
details { margin: 6px 0; } summary { cursor: pointer; font-size: 12.5px; color: var(--accent); }
.note { color: var(--muted); font-size: 11.5px; }
.finding-card { border: 1px solid var(--line); border-radius: 4px; padding: 7px 10px; margin: 6px 0; }
.finding-card .desc { white-space: pre-wrap; font-size: 12px; }
.two-col { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 12px; }
.kv { font-size: 12px; }
.muted { color: var(--muted); }
@media print {
  nav.toc { display: none; }
  header.cover { background: #0f172a !important; -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  section.report-section { page-break-inside: auto; }
  h2 { page-break-after: avoid; }
}
"""


def _badge(text: str, cls: str = "") -> str:
    return f'<span class="badge {cls}">{_esc(text)}</span>'


def _sev_badge(sev: Any) -> str:
    s = str(sev or "info").lower()
    return _badge(s, f"sev-{s}")


def _cls_badge(cls: Any) -> str:
    c = str(cls or "")
    label = c.replace("_", " ") if c else "unspecified"
    return _badge(label, f"cls-{c}")


def _findings_table(findings: Sequence[Dict[str, Any]], section_id: str) -> str:
    if not findings:
        return '<p class="muted">No findings in this section.</p>'
    rows = []
    for f in findings:
        rows.append(
            "<tr>"
            f"<td class='mono'>{_esc(f.get('finding_id'))}</td>"
            f"<td>{_sev_badge(f.get('severity'))}<br>{_esc(f.get('confidence'))}</td>"
            f"<td>{_cls_badge(f.get('classification'))}</td>"
            f"<td><strong>{_esc(f.get('title'))}</strong><div class='note'>{_esc(f.get('artifact_type'))}"
            + (f" · {_esc(f.get('timestamp'))}" if f.get("timestamp") else " · no timestamp")
            + (f"<br>path: <span class='mono'>{_esc(f.get('file_path'))}</span>" if f.get("file_path") else "")
            + (f"<br>sha256: <span class='mono'>{_esc(f.get('sha256'))}</span>" if f.get("sha256") else "")
            + (f"<br>MITRE: {_esc(', '.join(f.get('mitre') or []))}" if f.get("mitre") else "")
            + "</div>"
            f"<details><summary>Description &amp; evidence</summary><div class='desc'>{_esc(f.get('description'))}</div>"
            f"<div class='note'>Tool: {_esc(f.get('tool'))} · method: {_esc(f.get('method'))} · evidence: {_esc(f.get('evidence_id') or 'n/a')}"
            + (f" · candidate: {_esc(f.get('candidate_id'))}" if f.get("candidate_id") else "")
            + "</div></details></td>"
            "</tr>"
        )
    return (
        f"<table><thead><tr><th style='width:120px'>Finding</th><th style='width:80px'>Severity / confidence</th>"
        f"<th style='width:120px'>Classification</th><th>Finding</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"
    )


def _html_section_1(s: Dict[str, Any]) -> str:
    out = [f"<div class='narrative'>{_esc(s.get('narrative'))}</div>"]
    out.append("<div class='two-col'><div><h3>Counts</h3>")
    out.append("<table><tr><th>Severity</th><th>Findings</th></tr>" + "".join(
        f"<tr><td>{_sev_badge(k)}</td><td>{_esc(v)}</td></tr>" for k, v in (s.get("severity_counts") or {}).items()
    ) + "</table>")
    out.append("<table><tr><th>Classification</th><th>Findings</th></tr>" + "".join(
        f"<tr><td>{_cls_badge(k)}</td><td>{_esc(v)}</td></tr>" for k, v in (s.get("classification_counts") or {}).items()
    ) + "</table>")
    out.append("<table><tr><th>Agent</th><th>Status</th><th>Duration (s)</th><th>Error</th></tr>" + "".join(
        f"<tr><td>{_esc(AGENT_LABELS.get(a, a))}</td><td>{_esc((st or {}).get('status', 'not run'))}</td>"
        f"<td>{_esc((st or {}).get('duration_seconds', ''))}</td><td>{_esc((st or {}).get('error') or '')}</td></tr>"
        for a, st in (s.get("agents") or {}).items()
    ) + "</table></div>")
    out.append("<div><h3>Key findings</h3>" + ("".join(
        f"<div class='finding-card'><strong>{_esc(f.get('title'))}</strong> {_sev_badge(f.get('severity'))} "
        f"{_cls_badge(f.get('classification'))}<div class='note'>{_esc(f.get('agent_label'))} · "
        f"<span class='mono'>{_esc(f.get('finding_id'))}</span></div></div>"
        for f in s.get("key_findings") or []) or "<p class='muted'>No findings.</p>") + "</div></div>")
    if s.get("ai_executive_summary"):
        out.append("<div class='ai-block'><h4>AI-generated interpretation (Groq) — not a detection source</h4>"
                   f"<p>{_esc(s.get('ai_executive_summary'))}</p></div>")
    else:
        out.append(f"<p class='note'>AI interpretation status: {_esc(s.get('ai_status'))}. "
                   "Deterministic results above do not depend on AI.</p>")
    return "".join(out)


def _html_section_2(s: Dict[str, Any]) -> str:
    out = ["<table>"]
    for k in ("investigation_id", "title", "analyst", "description", "status", "created_at", "started_at", "completed_at"):
        out.append(f"<tr><th style='width:160px'>{_esc(k)}</th><td>{_esc(s.get(k))}</td></tr>")
    out.append(f"<tr><th>Agents</th><td>{_esc(', '.join(s.get('agents_requested') or []))}</td></tr>")
    out.append("</table><h3>Methods &amp; safety policy</h3><table>" + "".join(
        f"<tr><th style='width:220px'>{_esc(k)}</th><td>{_esc(v)}</td></tr>" for k, v in (s.get("methods") or {}).items()
    ) + "</table>")
    if s.get("timing"):
        out.append("<h3>Timing</h3><pre>" + _esc(_pretty(s.get("timing"), 4000)) + "</pre>")
    return "".join(out)


def _html_section_3(s: Dict[str, Any]) -> str:
    items = s.get("items") or []
    if not items:
        return "<p class='muted'>No evidence registered.</p>"
    rows = []
    for e in items:
        rows.append(
            "<tr>"
            f"<td class='mono'>{_esc(e.get('evidence_id'))}</td><td>{_esc(e.get('kind'))}</td>"
            f"<td>{_esc(e.get('original_filename'))}</td><td>{_esc(e.get('size_bytes'))}</td>"
            f"<td class='mono'>{_esc(e.get('sha256'))}</td><td>{_esc(e.get('integrity_status'))}</td>"
            f"<td>{_esc(e.get('ingested_at'))}</td><td>{_esc(e.get('finding_count'))}</td>"
            f"<td>{_esc(e.get('parent_evidence_id') or '')}</td>"
            f"<td class='note'>{_esc(_pretty(e.get('metadata') or {}, 300))}</td>"
            "</tr>")
    return ("<table><thead><tr><th>Evidence</th><th>Kind</th><th>File</th><th>Bytes</th><th>SHA-256</th>"
            "<th>Integrity</th><th>Ingested (UTC)</th><th>Findings</th><th>Parent</th><th>Metadata</th></tr></thead><tbody>"
            + "".join(rows) + "</tbody></table>")


def _html_agent_section(s: Dict[str, Any], extra_html: str = "") -> str:
    head = (
        f"<p><strong>Status:</strong> {_esc(s.get('status') or 'not run')} · <strong>Duration:</strong> "
        f"{_esc(s.get('duration_seconds') if s.get('duration_seconds') is not None else 'n/a')}s · "
        f"<strong>Findings:</strong> {_esc(s.get('finding_count'))}</p>"
    )
    arts = s.get("artifacts_by_type") or {}
    if arts:
        head += "<p class='note'>Artifacts: " + ", ".join(f"{_esc(k)} ({_esc(v)})" for k, v in arts.items()) + "</p>"
    return head + extra_html + _findings_table(s.get("findings") or [], "agent")


def _html_section_7(s: Dict[str, Any]) -> str:
    out = [_html_agent_section(s)]
    cands = s.get("candidates") or []
    out.append("<h3>Malware candidates &amp; static analysis results</h3>")
    if not cands:
        out.append("<p class='muted'>No malware candidates were published by the primary agents.</p>")
    else:
        rows = []
        for c in cands:
            srcs = "; ".join(
                f"{x.get('source_agent')}" + (f" ({(x.get('original_path') or '')[:70]})" if x.get("original_path") else "")
                + (f" [{x.get('finding_id')}]" if x.get("finding_id") else "")
                for x in (c.get("sources") or [])
            )
            rows.append(
                "<tr>"
                f"<td class='mono'>{_esc(c.get('candidate_id'))}</td><td>{_esc(c.get('filename'))}</td>"
                f"<td>{_esc(c.get('artifact_type'))}</td><td>{_esc(c.get('size_bytes'))}</td>"
                f"<td class='mono'>{_esc(c.get('sha256'))}</td><td>{_esc(c.get('status'))}</td>"
                f"<td>{_esc(c.get('verdict') or '')}</td><td>{_esc(srcs)}</td>"
                f"<td>{_esc(c.get('error') or '')}</td>"
                "</tr>")
        out.append("<table><thead><tr><th>Candidate</th><th>Filename</th><th>Type</th><th>Bytes</th><th>SHA-256</th>"
                   "<th>Status</th><th>Verdict</th><th>Published by (sources)</th><th>Error</th></tr></thead><tbody>"
                   + "".join(rows) + "</tbody></table>")
    return "".join(out)


def _html_section_8(s: Dict[str, Any]) -> str:
    out = [f"<p>{_esc(s.get('method'))}</p><p><strong>{_esc(s.get('count'))}</strong> correlation(s) · by type: "
           f"{_esc(_pretty(s.get('by_type') or {}))} · by confidence: {_esc(_pretty(s.get('by_confidence') or {}))}</p>"]
    items = s.get("items") or []
    if not items:
        out.append("<p class='muted'>No observable was independently reported by two or more agents.</p>")
    else:
        rows = ["<tr>"
                f"<td class='mono'>{_esc(c.get('correlation_id'))}</td><td>{_esc(c.get('correlation_type'))}</td>"
                f"<td class='mono'>{_esc(c.get('matched_key'))}</td><td>{_esc(c.get('confidence'))}</td>"
                f"<td>{_esc(', '.join(c.get('agents') or []))}</td>"
                f"<td class='mono'>{_esc(', '.join(c.get('finding_ids') or []))}</td>"
                f"<td>{_esc(c.get('description'))}</td></tr>" for c in items]
        out.append("<table><thead><tr><th>ID</th><th>Type</th><th>Matched key</th><th>Confidence</th><th>Agents</th>"
                   "<th>Findings</th><th>Description</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")
    return "".join(out)


def _html_section_9(s: Dict[str, Any]) -> str:
    out = [f"<p>{_esc(s.get('ordering_policy'))}</p>",
           f"<p>Entries: {_esc(s.get('count'))} · earliest: {_esc(s.get('earliest') or 'n/a')} · latest: "
           f"{_esc(s.get('latest') or 'n/a')} · timestamp status: {_esc(_pretty(s.get('timestamp_status_counts') or {}))}</p>"]
    entries = s.get("entries") or []
    if not entries:
        out.append("<p class='muted'>No timeline entries.</p>")
    else:
        rows = []
        for e in entries:
            rows.append(
                "<tr>"
                f"<td class='mono'>{_esc(e.get('timestamp') or '—')}</td>"
                f"<td>{_badge(e.get('timestamp_status') or 'missing')}</td>"
                f"<td>{_esc(e.get('source_agent'))}</td><td>{_sev_badge(e.get('severity'))}</td>"
                f"<td><strong>{_esc(e.get('title'))}</strong><div class='note'>{_esc((e.get('description') or '')[:260])}</div></td>"
                f"<td class='mono'>{_esc(e.get('finding_id') or '')}</td>"
                "</tr>")
        out.append("<table><thead><tr><th style='width:170px'>Timestamp (UTC)</th><th>Status</th><th>Agent</th>"
                   "<th>Severity</th><th>Event</th><th>Finding</th></tr></thead><tbody>" + "".join(rows) + "</tbody></table>")
    return "".join(out)


def _html_section_10(s: Dict[str, Any]) -> str:
    by_type = s.get("by_type") or {}
    if not by_type:
        return "<p class='muted'>No IOCs extracted.</p>"
    out = []
    for itype, entries in by_type.items():
        out.append(f"<h3>{_esc(itype)} ({_esc(s.get('counts', {}).get(itype, len(entries)))})</h3>")
        rows = []
        for e in entries[:400]:
            rows.append(f"<tr><td class='mono'>{_esc(e.get('value'))}</td><td>{_esc(', '.join(e.get('agents') or []))}</td>"
                        f"<td>{_esc(e.get('count'))}</td><td class='mono'>{_esc(', '.join((e.get('finding_ids') or [])[:6]))}</td></tr>")
        out.append("<table><thead><tr><th>Indicator</th><th>Agents</th><th>Observations</th><th>Finding refs</th></tr></thead><tbody>"
                   + "".join(rows) + "</tbody></table>")
    return "".join(out)


def _html_section_11(s: Dict[str, Any]) -> str:
    out = [f"<p class='note'>{_esc(s.get('note'))}</p>"]
    items = s.get("techniques") or []
    if items:
        out.append("<table><thead><tr><th>Technique</th><th>Name</th><th>Findings</th><th>Agents</th><th>Artifact types</th></tr></thead><tbody>"
                   + "".join(
                       f"<tr><td class='mono'>{_esc(t.get('technique_id'))}</td><td>{_esc(t.get('technique_name'))}</td>"
                       f"<td>{_esc(len(t.get('finding_ids') or []))}</td><td>{_esc(', '.join(t.get('agents') or []))}</td>"
                       f"<td>{_esc(', '.join(t.get('artifact_types') or []))}</td></tr>" for t in items) + "</tbody></table>")
    else:
        out.append("<p class='muted'>No evidence-based MITRE ATT&amp;CK mappings.</p>")
    ai_items = s.get("ai_suggested") or []
    if ai_items:
        out.append("<div class='ai-block'><h4>AI-suggested mappings (Groq) — interpretations, require validation</h4>"
                   + "".join(f"<div class='finding-card'><strong>{_esc(m.get('technique_id'))} {_esc(m.get('technique_name'))}</strong>"
                             f"<div class='note'>cites: {_esc(', '.join(m.get('supporting_finding_ids') or []))}</div>"
                             f"<div class='desc'>{_esc(m.get('rationale'))}</div></div>" for m in ai_items) + "</div>")
    return "".join(out)


def _html_section_12(s: Dict[str, Any]) -> str:
    out = ["<div class='two-col'><div><h3>Overall</h3>"]
    out.append("<table><tr><th>Severity</th><th>Findings</th></tr>" + "".join(
        f"<tr><td>{_sev_badge(k)}</td><td>{_esc(v)}</td></tr>" for k, v in (s.get("severity_counts") or {}).items()) + "</table>")
    out.append("<table><tr><th>Confidence</th><th>Findings</th></tr>" + "".join(
        f"<tr><td>{_esc(k)}</td><td>{_esc(v)}</td></tr>" for k, v in (s.get("confidence_counts") or {}).items()) + "</table>")
    out.append("</div><div><h3>Per agent</h3><table><tr><th>Agent</th><th>Findings</th><th>Severity</th><th>Confidence</th></tr>" + "".join(
        f"<tr><td>{_esc(v.get('label'))}</td><td>{_esc(v.get('findings'))}</td>"
        f"<td>{_esc(_pretty(v.get('severity') or {}))}</td><td>{_esc(_pretty(v.get('confidence') or {}))}</td></tr>"
        for v in (s.get("per_agent") or {}).values()) + "</table></div></div>")
    out.append("<h3>Criteria</h3><table>" + "".join(
        f"<tr><th style='width:140px'>{_esc(k)}</th><td>{_esc(v)}</td></tr>" for k, v in (s.get("criteria") or {}).items()) + "</table>")
    return "".join(out)


def _html_section_13(s: Dict[str, Any]) -> str:
    out = [f"<p class='note'>{_esc(s.get('note'))}</p><h3>Deterministic recommendations</h3><ol>"]
    out += [f"<li>{_esc(a)}</li>" for a in (s.get("deterministic") or [])]
    out.append("</ol>")
    if s.get("ai_suggested") or s.get("ai_next_steps"):
        out.append("<div class='ai-block'><h4>AI-suggested actions (Groq) — proposals for analyst consideration</h4><ul>")
        out += [f"<li>{_esc(a)}</li>" for a in (s.get("ai_suggested") or [])]
        out += [f"<li><em>Next step:</em> {_esc(a)}</li>" for a in (s.get("ai_next_steps") or [])]
        out.append("</ul></div>")
    return "".join(out)


def _html_section_14(s: Dict[str, Any]) -> str:
    out = []
    items = s.get("items") or []
    if items:
        out.append("<table><thead><tr><th>Source</th><th>Kind</th><th>Limitation</th><th>Finding</th></tr></thead><tbody>" + "".join(
            f"<tr><td>{_esc(i.get('source'))}</td><td>{_esc(i.get('kind'))}</td><td>{_esc(i.get('text'))}</td>"
            f"<td class='mono'>{_esc(i.get('finding_id') or '')}</td></tr>" for i in items) + "</tbody></table>")
    else:
        out.append("<p class='muted'>No limitations recorded.</p>")
    out.append("<div class='two-col'><div><h3>Unavailable tools (honest status)</h3>")
    un = s.get("unavailable_tools") or []
    out.append("<table><tr><th>Tool</th><th>Category</th><th>Note</th></tr>" + "".join(
        f"<tr><td>{_esc(t.get('name'))}</td><td>{_esc(t.get('category'))}</td><td>{_esc(t.get('note'))}</td></tr>" for t in un) + "</table>" if un else "<p class='muted'>All listed tools available.</p>")
    out.append("</div><div><h3>Available tools</h3><table><tr><th>Tool</th><th>Category</th><th>Note</th></tr>" + "".join(
        f"<tr><td>{_esc(t.get('name'))}</td><td>{_esc(t.get('category'))}</td><td>{_esc(t.get('note'))}</td></tr>"
        for t in (s.get("available_tools") or [])) + "</table></div></div>")
    out.append("<h3>Analysis policy</h3><ul>" + "".join(f"<li>{_esc(p)}</li>" for p in (s.get("analysis_policy") or [])) + "</ul>")
    return "".join(out)


def _html_section_15(s: Dict[str, Any]) -> str:
    out = []
    out.append("<h3>Tool inventory</h3><table><tr><th>Tool</th><th>Category</th><th>Available</th><th>Note</th></tr>" + "".join(
        f"<tr><td>{_esc(t.get('name'))}</td><td>{_esc(t.get('category'))}</td><td>{_esc(t.get('available'))}</td>"
        f"<td>{_esc(t.get('note'))}</td></tr>" for t in (s.get("tool_inventory") or [])) + "</table>")

    ai = s.get("ai_record")
    out.append("<h3>AI reasoning record</h3>")
    if not ai:
        out.append("<p class='muted'>No AI analysis record exists for this investigation.</p>")
    else:
        out.append(f"<p>Status: {_esc(ai.get('status'))} · provider: {_esc(ai.get('provider'))} · model: {_esc(ai.get('model'))} · "
                   f"cached: {_esc(ai.get('cached'))} · citations rejected: {_esc(ai.get('citations_rejected'))} · "
                   f"error: {_esc(ai.get('error') or 'none')}</p>")
        if ai.get("result"):
            r = ai["result"]
            out.append("<div class='ai-block'><h4>AI interpretation (validated JSON; citations checked against deterministic findings)</h4>")
            if r.get("executive_summary"):
                out.append(f"<p><strong>Summary:</strong> {_esc(r.get('executive_summary'))}</p>")
            for key, label in (("confirmed_observations", "AI-restated confirmed observations"),
                               ("suspicious_indicators", "AI-highlighted suspicious indicators")):
                if r.get(key):
                    out.append(f"<p><strong>{label}:</strong></p><ul>" + "".join(f"<li>{_esc(x)}</li>" for x in r[key]) + "</ul>")
            if r.get("hypotheses"):
                out.append("<p><strong>AI hypotheses (not observations):</strong></p>")
                for h in r["hypotheses"]:
                    out.append(f"<div class='finding-card'><strong>{_esc(h.get('claim'))}</strong> <span class='badge cls-ai_hypothesis'>confidence: {_esc(h.get('confidence'))}</span>"
                               f"<div class='note'>cites: {_esc(', '.join(h.get('supporting_finding_ids') or []))}</div>"
                               f"<div class='desc'>{_esc(h.get('reasoning'))}</div></div>")
            if r.get("correlation_explanations"):
                out.append("<p><strong>AI correlation explanations:</strong></p><ul>" + "".join(
                    f"<li>{_esc(c.get('explanation'))} <span class='note'>({_esc(c.get('correlation_id'))}; cites {_esc(', '.join(c.get('supporting_finding_ids') or []))})</span></li>"
                    for c in r["correlation_explanations"]) + "</ul>")
            if r.get("mitre_mappings"):
                out.append("<p><strong>AI-suggested MITRE mappings:</strong></p><ul>" + "".join(
                    f"<li>{_esc(m.get('technique_id'))} {_esc(m.get('technique_name'))}: {_esc(m.get('rationale'))} "
                    f"<span class='note'>(cites {_esc(', '.join(m.get('supporting_finding_ids') or []))})</span></li>" for m in r["mitre_mappings"]) + "</ul>")
            if r.get("recommended_actions") or r.get("next_steps"):
                out.append("<p><strong>AI recommended actions / next steps:</strong></p><ul>" + "".join(
                    f"<li>{_esc(x)}</li>" for x in (r.get("recommended_actions") or []) + (r.get("next_steps") or [])) + "</ul>")
            if r.get("uncertainties") or r.get("limitations"):
                out.append("<p><strong>AI-stated uncertainties/limitations:</strong></p><ul>" + "".join(
                    f"<li>{_esc(x)}</li>" for x in (r.get("uncertainties") or []) + (r.get("limitations") or [])) + "</ul>")
            if r.get("confidence_assessment"):
                out.append(f"<p><strong>AI confidence assessment:</strong> {_esc(r.get('confidence_assessment'))}</p>")
            out.append("</div>")

    out.append("<h3>Malware static analyses (hash-keyed)</h3>")
    mas = s.get("malware_analyses") or []
    if not mas:
        out.append("<p class='muted'>No malware analysis records.</p>")
    else:
        for m in mas:
            out.append(f"<details open><summary><strong>{_esc(m.get('analysis_id'))}</strong> SHA-256 <span class='mono'>{_esc(m.get('sha256'))}</span> — "
                       f"verdict: {_esc((m.get('verdict') or {}).get('label'))} (score {(m.get('verdict') or {}).get('score')})</summary>"
                       f"<pre>{_esc(_pretty(m, 9000))}</pre></details>")

    out.append("<h3>Tasks &amp; queue execution</h3><table><tr><th>Task</th><th>Agent</th><th>Kind</th><th>Status</th><th>Attempts</th><th>Duration (s)</th><th>Error</th></tr>" + "".join(
        f"<tr><td class='mono'>{_esc(t.get('task_id'))}</td><td>{_esc(t.get('agent_id'))}</td><td>{_esc(t.get('kind'))}</td>"
        f"<td>{_esc(t.get('status'))}</td><td>{_esc(t.get('attempts'))}</td><td>{_esc(t.get('duration_seconds'))}</td>"
        f"<td>{_esc(t.get('error') or '')}</td></tr>" for t in (s.get("tasks") or [])) + "</table>")

    ev = s.get("events") or {}
    out.append(f"<h3>Event log</h3><p>Persisted events: {_esc(ev.get('count'))} · seq range: {_esc(ev.get('first_seq'))}–{_esc(ev.get('last_seq'))}"
               f" · by type: {_esc(_pretty(ev.get('by_type') or {}))}</p>")

    out.append("<h3>Chain of custody (most recent entries)</h3><table><tr><th>Timestamp</th><th>Action</th><th>Evidence</th><th>Detail</th></tr>" + "".join(
        f"<tr><td>{_esc(c.get('timestamp'))}</td><td>{_esc(c.get('action'))}</td><td class='mono'>{_esc(c.get('evidence_id') or '')}</td>"
        f"<td>{_esc(c.get('detail'))}</td></tr>" for c in (s.get("chain_of_custody_tail") or [])) + "</table>")

    out.append("<h3>Full findings (JSON)</h3><details><summary>Show all persisted findings</summary><pre>"
               + _esc(_pretty(s.get("findings_full") or [], 200000)) + "</pre></details>")
    return "".join(out)


_HTML_SECTION_RENDERERS = {
    "1_executive_summary": _html_section_1,
    "2_investigation_scope": _html_section_2,
    "3_evidence_inventory": _html_section_3,
    "4_disk_findings": lambda s: _html_agent_section(s),
    "5_memory_findings": lambda s: _html_agent_section(s),
    "6_network_findings": lambda s: _html_agent_section(s),
    "7_malware_findings": _html_section_7,
    "8_cross_agent_correlations": _html_section_8,
    "9_unified_incident_timeline": _html_section_9,
    "10_iocs": _html_section_10,
    "11_mitre_attack": _html_section_11,
    "12_severity_confidence": _html_section_12,
    "13_recommended_ir_actions": _html_section_13,
    "14_investigation_limitations": _html_section_14,
    "15_technical_evidence_appendix": _html_section_15,
}


def render_html(report: Dict[str, Any]) -> str:
    sections = report.get("sections") or {}
    titles = report.get("section_titles") or []
    toc = "".join(f'<a href="#{k}">{i + 1}. {_esc(titles[i] if i < len(titles) else k)}</a>'
                  for i, k in enumerate(SECTION_KEYS))
    body = []
    for i, key in enumerate(SECTION_KEYS):
        title = titles[i] if i < len(titles) else key
        content = sections.get(key) or {}
        renderer = _HTML_SECTION_RENDERERS.get(key)
        inner = renderer(content) if renderer else f"<pre>{_esc(_pretty(content, 20000))}</pre>"
        body.append(f'<section class="report-section" id="{key}"><h2>{i + 1}. {_esc(title)}</h2>{inner}</section>')
    inv = (sections.get("2_investigation_scope") or {}).get("investigation_id", "")
    title = (sections.get("2_investigation_scope") or {}).get("title", "")
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        f"<title>SENTINEL DFIR Report — {_esc(inv)}</title><style>{_CSS}</style></head><body>"
        "<header class='cover'><h1>SENTINEL DFIR — Investigation Report</h1>"
        f"<div class='sub'>{_esc(inv)} · {_esc(title)} · generated {_esc(report.get('generated_at'))} · "
        f"report version {_esc(report.get('report_version'))}</div></header>"
        f"<nav class='toc'>{toc}</nav><main>{''.join(body)}</main></body></html>"
    )


def export_html(report: Dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = render_html(report)
    tmp = path.with_suffix(".html.tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)
    return path


# --------------------------------------------------------------------------- #
# PDF (fpdf2)
# --------------------------------------------------------------------------- #
_PDF_FONT_CANDIDATES = [
    r"C:\Windows\Fonts\segoeui.ttf",
    r"C:\Windows\Fonts\arial.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/Library/Fonts/Arial.ttf",
]
_PDF_MONO_CANDIDATES = [
    r"C:\Windows\Fonts\consola.ttf",
    r"C:\Windows\Fonts\cour.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
]


def _latin1(text: Any) -> str:
    s = "" if text is None else str(text)
    return s.encode("latin-1", errors="replace").decode("latin-1")


class _PdfWriter:
    def __init__(self, report: Dict[str, Any]):
        from fpdf import FPDF
        self.report = report
        self.pdf = FPDF(format="A4")
        self.pdf.set_auto_page_break(auto=True, margin=14)
        self.pdf.set_margins(13, 13, 13)
        self.unicode = False
        for cand in _PDF_FONT_CANDIDATES:
            if os.path.exists(cand):
                try:
                    self.pdf.add_font("sentinel", "", cand)
                    # fpdf2 table headings use the bold ('B') style; register a bold
                    # face when available, otherwise alias the regular face so table
                    # rendering never fails on a missing style.
                    base_dir, base_name = os.path.split(cand)
                    bold_name = base_name.replace("Regular", "Bold").replace("regular", "bold")
                    bold_aliases = {
                        "arial.ttf": "arialbd.ttf", "Arial.ttf": "Arial Bold.ttf",
                        "LiberationSans-Regular.ttf": "LiberationSans-Bold.ttf",
                    }
                    bold_name = bold_aliases.get(base_name, bold_name)
                    bold_path = os.path.join(base_dir, bold_name)
                    self.pdf.add_font("sentinel", "B", bold_path if os.path.exists(bold_path) else cand)
                    self.unicode = True
                    break
                except Exception:
                    continue
        self.mono_family = "courier" if not self.unicode else "sentinel"
        for cand in _PDF_MONO_CANDIDATES:
            if self.unicode and os.path.exists(cand):
                try:
                    self.pdf.add_font("sentinelmono", "", cand)
                    self.mono_family = "sentinelmono"
                    break
                except Exception:
                    continue
        self.family = "sentinel" if self.unicode else "helvetica"

    def clean(self, text: Any) -> str:
        s = "" if text is None else str(text)
        if self.unicode:
            # core fonts in fpdf2 are latin-1 only; unicode TTF handles most characters.
            return s
        return _latin1(s)

    def _font(self, size: float, bold: bool = False, color: Optional[tuple] = None, mono: bool = False):
        fam = self.mono_family if mono else self.family
        self.pdf.set_font(fam, "", size)
        if color:
            self.pdf.set_text_color(*color)
        else:
            self.pdf.set_text_color(15, 23, 42)

    def h1(self, text: str) -> None:
        self.pdf.ln(3)
        self._font(15, color=(15, 118, 110))
        self.pdf.multi_cell(0, 7, self.clean(text), new_x="LMARGIN", new_y="NEXT")
        y = self.pdf.get_y()
        self.pdf.set_draw_color(15, 118, 110)
        self.pdf.set_line_width(0.5)
        self.pdf.line(13, y, 197, y)
        self.pdf.ln(2)

    def h2(self, text: str) -> None:
        self.pdf.ln(1.5)
        self._font(11.5, color=(15, 23, 42))
        self.pdf.multi_cell(0, 5.5, self.clean(text), new_x="LMARGIN", new_y="NEXT")
        self.pdf.ln(0.5)

    def p(self, text: str, size: float = 8.5, color: tuple = (15, 23, 42)) -> None:
        self._font(size, color=color)
        self.pdf.multi_cell(0, size * 0.48 + 1.6, self.clean(text), new_x="LMARGIN", new_y="NEXT")
        self.pdf.ln(0.6)

    def bullet(self, text: str, size: float = 8.5, indent: float = 4) -> None:
        self._font(size)
        self.pdf.set_x(13 + indent)
        self.pdf.multi_cell(0, size * 0.48 + 1.6, self.clean("• " + str(text)), new_x="LMARGIN", new_y="NEXT")

    def code(self, text: str, size: float = 6.6, max_chars: int = 14000) -> None:
        t = str(text)
        if len(t) > max_chars:
            t = t[:max_chars] + "\n…[truncated for PDF; see JSON/HTML report for full detail]"
        self._font(size, color=(51, 65, 85), mono=True)
        self.pdf.multi_cell(0, size * 0.48 + 1.2, self.clean(t), new_x="LMARGIN", new_y="NEXT")
        self.pdf.ln(0.8)

    def table(self, headers: Sequence[str], rows: Sequence[Sequence[Any]], widths: Sequence[float], size: float = 7.0) -> None:
        if not rows:
            self.p("No rows.", size=8, color=(100, 116, 139))
            return
        self._font(size, color=(15, 23, 42))
        self.pdf.set_fill_color(226, 232, 240)
        self.pdf.set_draw_color(203, 213, 225)
        with self.pdf.table(col_widths=list(widths), line_height=size * 0.5 + 1.4, text_align="LEFT",
                            borders_layout="ALL", first_row_as_headings=True) as table:
            row = table.row()
            for h in headers:
                row.cell(self.clean(h))
            for r in rows:
                row = table.row()
                for cell in r:
                    txt = self.clean("" if cell is None else cell)
                    row.cell(txt[:600])
        self.pdf.ln(1.5)

    # ------ section renderers ------
    def section_1(self, s: Dict[str, Any]) -> None:
        self.p(s.get("narrative") or "", size=8.6)
        self.h2("Counts")
        rows = [[k, v] for k, v in (s.get("severity_counts") or {}).items()]
        rows += [[f"class: {k}", v] for k, v in (s.get("classification_counts") or {}).items()]
        self.table(["Category", "Findings"], rows, [80, 30])
        self.h2("Agent outcomes")
        self.table(["Agent", "Status", "Duration (s)", "Error"], [
            [AGENT_LABELS.get(a, a), (st or {}).get("status", "not run"), (st or {}).get("duration_seconds", ""),
             str((st or {}).get("error") or "")[:160]]
            for a, st in (s.get("agents") or {}).items()], [52, 28, 24, 86])
        self.h2("Key findings")
        for f in s.get("key_findings") or []:
            self.p(f"[{f.get('severity')}/{f.get('classification')}] {f.get('title')} ({f.get('finding_id')}, {f.get('agent_label')})", size=8)
        if s.get("ai_executive_summary"):
            self.h2("AI-generated interpretation (Groq) — not a detection source")
            self.p(s["ai_executive_summary"], size=8.4, color=(91, 33, 182))
        else:
            self.p(f"AI interpretation status: {s.get('ai_status')}. Deterministic results do not depend on AI.", size=7.6, color=(100, 116, 139))

    def section_2(self, s: Dict[str, Any]) -> None:
        rows = [[k, s.get(k)] for k in ("investigation_id", "title", "analyst", "description", "status", "created_at",
                                        "started_at", "completed_at")]
        rows.append(["agents_requested", ", ".join(s.get("agents_requested") or [])])
        rows += [[f"method: {k}", v] for k, v in (s.get("methods") or {}).items()]
        self.table(["Field", "Value"], rows, [40, 150], size=7.2)

    def section_3(self, s: Dict[str, Any]) -> None:
        rows = [[e.get("evidence_id"), e.get("kind"), e.get("original_filename"), e.get("size_bytes"),
                 e.get("sha256"), e.get("integrity_status"), e.get("ingested_at")] for e in (s.get("items") or [])]
        self.table(["Evidence", "Kind", "File", "Bytes", "SHA-256", "Integrity", "Ingested"], rows, [27, 14, 32, 15, 44, 17, 41], size=6.0)

    def agent_findings(self, s: Dict[str, Any]) -> None:
        self.p(f"Status: {s.get('status') or 'not run'} | Duration: {s.get('duration_seconds') if s.get('duration_seconds') is not None else 'n/a'}s | "
               f"Findings: {s.get('finding_count')} | Artifacts: {_pretty(s.get('artifacts_by_type') or {})}", size=8)
        self._findings_pdf(s.get("findings") or [])

    def _findings_pdf(self, findings: Sequence[Dict[str, Any]], desc_limit: int = 520) -> None:
        for f in findings:
            self._font(8.2, color=(15, 23, 42))
            self.pdf.multi_cell(0, 4.4, self.clean(f"[{f.get('severity')}/{f.get('confidence')}/{f.get('classification')}] {f.get('title')}  ({f.get('finding_id')})"), new_x="LMARGIN", new_y="NEXT")
            meta = f"type={f.get('artifact_type')}"
            if f.get("timestamp"):
                meta += f" · time={f.get('timestamp')}"
            if f.get("file_path"):
                meta += f" · path={f.get('file_path')[:110]}"
            if f.get("sha256"):
                meta += f" · sha256={f.get('sha256')}"
            if f.get("evidence_id"):
                meta += f" · evidence={f.get('evidence_id')}"
            if f.get("mitre"):
                meta += " · MITRE=" + ",".join(f.get("mitre") or [])
            self._font(6.8, color=(71, 85, 105))
            self.pdf.multi_cell(0, 3.8, self.clean(meta), new_x="LMARGIN", new_y="NEXT")
            desc = str(f.get("description") or "")
            if desc:
                self._font(7.4, color=(30, 41, 59))
                self.pdf.multi_cell(0, 3.9, self.clean(desc[:desc_limit] + ("…" if len(desc) > desc_limit else "")), new_x="LMARGIN", new_y="NEXT")
            self.pdf.ln(1.2)

    def section_7(self, s: Dict[str, Any]) -> None:
        self.agent_findings(s)
        self.h2("Malware candidates")
        rows = [[c.get("candidate_id"), c.get("filename"), c.get("artifact_type"), c.get("status"), c.get("verdict") or "",
                 c.get("sha256"), "; ".join(x.get("source_agent", "") for x in (c.get("sources") or []))]
                for c in (s.get("candidates") or [])]
        self.table(["Candidate", "Filename", "Type", "Status", "Verdict", "SHA-256", "Sources"], rows,
                   [22, 30, 18, 15, 20, 44, 41], size=6.2)

    def section_8(self, s: Dict[str, Any]) -> None:
        self.p(s.get("method") or "", size=7.8, color=(71, 85, 105))
        self.p(f"Total: {s.get('count')} | by type: {_pretty(s.get('by_type') or {})} | by confidence: {_pretty(s.get('by_confidence') or {})}", size=8)
        rows = [[c.get("correlation_id"), c.get("correlation_type"), str(c.get("matched_key"))[:70], c.get("confidence"),
                 ",".join(c.get("agents") or []), ",".join(c.get("finding_ids") or [])[:110], str(c.get("description"))[:480]]
                for c in (s.get("items") or [])]
        self.table(["ID", "Type", "Matched key", "Conf", "Agents", "Findings", "Description"], rows,
                   [22, 22, 32, 11, 20, 30, 53], size=6.0)

    def section_9(self, s: Dict[str, Any]) -> None:
        self.p(s.get("ordering_policy") or "", size=7.6, color=(71, 85, 105))
        self.p(f"Entries: {s.get('count')} | earliest: {s.get('earliest') or 'n/a'} | latest: {s.get('latest') or 'n/a'} | "
               f"status: {_pretty(s.get('timestamp_status_counts') or {})}", size=8)
        rows = [[e.get("timestamp") or "—", e.get("timestamp_status"), e.get("source_agent"), e.get("severity"),
                 str(e.get("title"))[:140], (e.get("finding_id") or "")] for e in (s.get("entries") or [])[:350]]
        self.table(["Timestamp (UTC)", "Status", "Agent", "Sev", "Event", "Finding"], rows, [34, 16, 22, 11, 76, 31], size=5.8)
        if len(s.get("entries") or []) > 350:
            self.p(f"({len(s['entries']) - 350} further timeline entries are available in the JSON/HTML report.)", size=7, color=(100, 116, 139))

    def section_10(self, s: Dict[str, Any]) -> None:
        for itype, entries in (s.get("by_type") or {}).items():
            self.h2(f"{itype} ({s.get('counts', {}).get(itype, len(entries))})")
            rows = [[str(e.get("value"))[:150], ",".join(e.get("agents") or []), e.get("count"),
                     ",".join((e.get("finding_ids") or [])[:4])] for e in entries[:120]]
            self.table(["Indicator", "Agents", "Count", "Finding refs"], rows, [82, 32, 14, 62], size=6.2)

    def section_11(self, s: Dict[str, Any]) -> None:
        self.p(s.get("note") or "", size=7.6, color=(71, 85, 105))
        rows = [[t.get("technique_id"), t.get("technique_name"), len(t.get("finding_ids") or []),
                 ",".join(t.get("agents") or [])] for t in (s.get("techniques") or [])]
        self.table(["Technique", "Name", "Findings", "Agents"], rows, [24, 78, 18, 70], size=6.8)
        ai_items = s.get("ai_suggested") or []
        if ai_items:
            self.h2("AI-suggested mappings (Groq) — require validation")
            for m in ai_items:
                self.p(f"{m.get('technique_id')} {m.get('technique_name')}: {m.get('rationale')} (cites {', '.join(m.get('supporting_finding_ids') or [])})",
                       size=7.6, color=(91, 33, 182))

    def section_12(self, s: Dict[str, Any]) -> None:
        rows = []
        for aid, v in (s.get("per_agent") or {}).items():
            rows.append([v.get("label"), v.get("findings"), _pretty(v.get("severity") or {}),
                         _pretty(v.get("confidence") or {})])
        self.table(["Agent", "Findings", "Severity", "Confidence"], rows, [46, 18, 68, 58], size=7)
        self.p("Overall severity: " + _pretty(s.get("severity_counts") or {}) + " | confidence: " + _pretty(s.get("confidence_counts") or {})
               + " | classification: " + _pretty(s.get("classification_counts") or {}), size=8)
        for k, v in (s.get("criteria") or {}).items():
            self.p(f"{k}: {v}", size=7.2, color=(71, 85, 105))

    def section_13(self, s: Dict[str, Any]) -> None:
        self.p(s.get("note") or "", size=7.6, color=(71, 85, 105))
        self.h2("Deterministic recommendations")
        for a in s.get("deterministic") or []:
            self.bullet(a, size=8.2)
        if s.get("ai_suggested") or s.get("ai_next_steps"):
            self.h2("AI-suggested actions (Groq) — proposals, not verified")
            for a in s.get("ai_suggested") or []:
                self.bullet(a, size=8, indent=6)
            for a in s.get("ai_next_steps") or []:
                self.bullet("Next step: " + a, size=8, indent=6)

    def section_14(self, s: Dict[str, Any]) -> None:
        rows = [[i.get("source"), i.get("kind"), str(i.get("text"))[:520], i.get("finding_id") or ""]
                for i in (s.get("items") or [])]
        self.table(["Source", "Kind", "Limitation", "Finding"], rows, [28, 34, 86, 28], size=6.4)
        self.h2("Unavailable tools")
        self.table(["Tool", "Category", "Status note"], [[t.get("name"), t.get("category"), t.get("note")]
                   for t in (s.get("unavailable_tools") or [])], [62, 22, 106], size=6.6)
        self.h2("Analysis policy")
        for p in s.get("analysis_policy") or []:
            self.bullet(p, size=7.8)

    def section_15(self, s: Dict[str, Any]) -> None:
        self.h2("Tool inventory")
        self.table(["Tool", "Category", "Available", "Note"], [[t.get("name"), t.get("category"), str(t.get("available")), str(t.get("note"))[:160]]
                   for t in (s.get("tool_inventory") or [])], [50, 20, 16, 104], size=6.4)
        ai = s.get("ai_record")
        self.h2("AI reasoning record")
        if not ai:
            self.p("No AI analysis record exists for this investigation.", size=8)
        else:
            self.p(f"Status: {ai.get('status')} | provider: {ai.get('provider')} | model: {ai.get('model')} | cached: {ai.get('cached')} | "
                   f"citations rejected: {ai.get('citations_rejected')} | error: {ai.get('error') or 'none'}", size=7.8)
            r = ai.get("result") or {}
            if r:
                if r.get("executive_summary"):
                    self.p("AI summary: " + r["executive_summary"], size=8)
                for h in r.get("hypotheses") or []:
                    self.p(f"AI hypothesis [{h.get('confidence')}] {h.get('claim')} (cites {', '.join(h.get('supporting_finding_ids') or [])}): {h.get('reasoning')}",
                           size=7.8, color=(91, 33, 182))
                for c in r.get("correlation_explanations") or []:
                    self.p(f"AI correlation note ({c.get('correlation_id')}): {c.get('explanation')} (cites {', '.join(c.get('supporting_finding_ids') or [])})", size=7.8, color=(91, 33, 182))
                for m in r.get("mitre_mappings") or []:
                    self.p(f"AI MITRE {m.get('technique_id')} {m.get('technique_name')}: {m.get('rationale')} (cites {', '.join(m.get('supporting_finding_ids') or [])})", size=7.8, color=(91, 33, 182))
                for a in (r.get("recommended_actions") or []) + (r.get("next_steps") or []):
                    self.bullet("AI: " + a, size=7.6, indent=6)
        self.h2("Tasks & queue execution")
        self.table(["Task", "Agent", "Kind", "Status", "Attempts", "Duration (s)", "Error"], [
            [t.get("task_id"), t.get("agent_id"), t.get("kind"), t.get("status"), t.get("attempts"),
             t.get("duration_seconds"), str(t.get("error") or "")[:120]] for t in (s.get("tasks") or [])],
            [30, 28, 30, 18, 14, 18, 58], size=6.2)
        ev = s.get("events") or {}
        self.p(f"Event log: {ev.get('count')} persisted events (seq {ev.get('first_seq')}–{ev.get('last_seq')}); by type: {_pretty(ev.get('by_type') or {})}", size=7.8)
        self.h2("Chain of custody (recent)")
        self.table(["Timestamp", "Action", "Evidence", "Detail"], [
            [c.get("timestamp"), c.get("action"), c.get("evidence_id") or "", str(c.get("detail"))[:140]]
            for c in (s.get("chain_of_custody_tail") or [])[:40]], [40, 30, 24, 96], size=6.0)
        self.h2("Malware analyses (summary)")
        for m in s.get("malware_analyses") or []:
            self.p(f"{m.get('analysis_id')} sha256={m.get('sha256')} verdict={(m.get('verdict') or {}).get('label')} "
                   f"score={(m.get('verdict') or {}).get('score')} family={(m.get('family') or {}).get('name') if m.get('family') else None} "
                   f"tools={_pretty(m.get('tool_status') or {})}", size=7.2)
            self.code(_pretty(m, 2600), size=6.0)

    def render(self) -> bytes:
        pdf = self.pdf
        inv = (self.report.get("sections", {}).get("2_investigation_scope") or {})
        pdf.add_page()
        pdf.set_fill_color(15, 23, 42)
        pdf.rect(0, 0, 210, 34, style="F")
        pdf.set_xy(13, 10)
        self._font(19, color=(241, 245, 249))
        pdf.cell(0, 10, self.clean("SENTINEL DFIR — Investigation Report"))
        pdf.set_xy(13, 21)
        self._font(8.5, color=(203, 213, 225))
        pdf.cell(0, 5, self.clean(f"{inv.get('investigation_id', '')}  |  {inv.get('title', '')}  |  generated {self.report.get('generated_at')}"))
        pdf.set_xy(13, 26)
        pdf.cell(0, 5, self.clean(f"Status: {inv.get('status')}  |  report version {self.report.get('report_version')}  |  "
                                  "Deterministic forensic output; AI content is labelled separately"))
        pdf.set_y(40)
        sections = self.report.get("sections") or {}
        titles = self.report.get("section_titles") or SECTION_KEYS
        for i, key in enumerate(SECTION_KEYS):
            pdf.add_page()
            self.h1(f"{i + 1}. {titles[i] if i < len(titles) else key}")
            s = sections.get(key) or {}
            try:
                if key == "1_executive_summary":
                    self.section_1(s)
                elif key == "2_investigation_scope":
                    self.section_2(s)
                elif key == "3_evidence_inventory":
                    self.section_3(s)
                elif key in ("4_disk_findings", "5_memory_findings", "6_network_findings"):
                    self.agent_findings(s)
                elif key == "7_malware_findings":
                    self.section_7(s)
                elif key == "8_cross_agent_correlations":
                    self.section_8(s)
                elif key == "9_unified_incident_timeline":
                    self.section_9(s)
                elif key == "10_iocs":
                    self.section_10(s)
                elif key == "11_mitre_attack":
                    self.section_11(s)
                elif key == "12_severity_confidence":
                    self.section_12(s)
                elif key == "13_recommended_ir_actions":
                    self.section_13(s)
                elif key == "14_investigation_limitations":
                    self.section_14(s)
                elif key == "15_technical_evidence_appendix":
                    self.section_15(s)
                else:
                    self.code(_pretty(s, 8000))
            except Exception as exc:  # keep the PDF export alive even if one section renderer fails
                logger.exception("PDF section renderer failed for %s", key)
                self.p(f"[Section rendering error: {type(exc).__name__}: {str(exc)[:200]}]", size=8, color=(185, 28, 28))
        try:
            pdf.set_title(self.clean(f"SENTINEL DFIR Report {inv.get('investigation_id', '')}"))
            pdf.set_author("SENTINEL DFIR")
        except Exception:
            pass
        out = pdf.output()
        return bytes(out) if not isinstance(out, (bytes, bytearray)) else bytes(out)


def export_pdf(report: Dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    data = _PdfWriter(report).render()
    tmp = path.with_suffix(".pdf.tmp")
    with open(tmp, "wb") as fh:
        fh.write(data)
    os.replace(tmp, path)
    return path


# --------------------------------------------------------------------------- #
# full export
# --------------------------------------------------------------------------- #
def export_all(report: Dict[str, Any], settings: Settings) -> Dict[str, Any]:
    inv_id = report["investigation_id"]
    paths = report_paths(settings, inv_id)
    out: Dict[str, Any] = {"investigation_id": inv_id, "generated_at": report.get("generated_at"),
                           "paths": {}, "errors": {}}
    for fmt, func in (("json", export_json), ("html", export_html), ("pdf", export_pdf)):
        try:
            p = func(report, paths[fmt])
            out["paths"][fmt] = str(p)
            out.setdefault("sizes", {})[fmt] = p.stat().st_size
        except Exception as exc:
            logger.exception("report export failed: %s", fmt)
            out["errors"][fmt] = f"{type(exc).__name__}: {str(exc)[:300]}"
    return out
