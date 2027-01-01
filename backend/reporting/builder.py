"""Investigation report builder (15 sections, deterministic).

The report is assembled ONLY from persisted deterministic outputs: evidence
records, findings, observables, correlations, the unified timeline, malware
analyses, tool availability and (when present) the validated Groq reasoning
record. AI content is always placed in clearly labelled AI fields and never
merged into deterministic evidence lists.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from backend.config import Settings
from backend.correlation.engine import CorrelationEngine
from backend.database.db import Database
from backend.schemas.models import Classification, SEVERITY_ORDER, utc_now

REPORT_VERSION = "1.0"

AGENT_LABELS = {
    "disk_agent": "Disk Forensics Agent",
    "memory_agent": "Memory Forensics Agent",
    "network_agent": "Network Forensics Agent",
    "malware_agent": "Malware Analysis Agent",
    "correlation_engine": "Correlation Engine",
    "ai_reasoning": "AI Reasoning (Groq)",
}

# Common ATT&CK technique names used when an agent only recorded the ID.
TECHNIQUE_NAMES = {
    "T1003": "OS Credential Dumping", "T1003.001": "LSASS Memory", "T1003.002": "Security Account Manager",
    "T1014": "Rootkit", "T1021": "Remote Services", "T1027": "Obfuscated Files or Information",
    "T1027.002": "Software Packing", "T1036": "Masquerading", "T1036.005": "Match Legitimate Name or Location",
    "T1041": "Exfiltration Over C2 Channel", "T1047": "Windows Management Instrumentation", "T1048": "Exfiltration Over Alternative Protocol",
    "T1053": "Scheduled Task/Job", "T1053.003": "Cron", "T1053.005": "Scheduled Task", "T1055": "Process Injection",
    "T1055.001": "Dynamic-link Library Injection", "T1055.002": "Portable Executable Injection", "T1055.012": "Process Hollowing",
    "T1056.001": "Keylogging", "T1057": "Process Discovery", "T1059": "Command and Scripting Interpreter",
    "T1059.001": "PowerShell", "T1059.003": "Windows Command Shell", "T1059.004": "Unix Shell",
    "T1059.005": "Visual Basic", "T1070.001": "Clear Windows Event Logs", "T1071": "Application Layer Protocol",
    "T1071.001": "Web Protocols", "T1071.004": "DNS", "T1082": "System Information Discovery",
    "T1087": "Account Discovery", "T1095": "Non-Application Layer Protocol", "T1098": "Account Manipulation",
    "T1105": "Ingress Tool Transfer", "T1106": "Native API", "T1113": "Screen Capture", "T1115": "Clipboard Data",
    "T1129": "Shared Modules", "T1134.004": "Parent PID Spoofing", "T1136": "Create Account", "T1140": "Deobfuscate/Decode Files or Information",
    "T1204": "User Execution", "T1204.002": "Malicious File", "T1218.005": "Mshta", "T1218.010": "Regsvr32",
    "T1218.011": "Rundll32", "T1485": "Data Destruction", "T1486": "Data Encrypted for Impact",
    "T1490": "Inhibit System Recovery", "T1497.001": "System Checks", "T1497.003": "Time Based Evasion",
    "T1505.003": "Web Shell", "T1539": "Steal Web Session Cookie", "T1543": "Create or Modify System Process",
    "T1543.002": "Systemd Service", "T1543.003": "Windows Service", "T1546.003": "Windows Management Instrumentation Event Subscription",
    "T1546.004": "Unix Shell Configuration Modification", "T1546.012": "Image File Execution Options Injection",
    "T1547": "Boot or Logon Autostart Execution", "T1547.001": "Registry Run Keys / Startup Folder",
    "T1555": "Credentials from Password Stores", "T1555.003": "Credentials from Web Browsers",
    "T1560": "Archive Collected Data", "T1562.001": "Disable or Modify Tools", "T1564.003": "Hidden Window",
    "T1567": "Exfiltration Over Web Service", "T1571": "Non-Standard Port", "T1574.001": "DLL Search Order Hijacking",
    "T1574.002": "DLL Side-Loading", "T1620": "Reflective Code Loading", "T1622": "Debugger Evasion",
    "T1027.010": "Command Obfuscation", "T1218": "System Binary Proxy Execution", "T1078": "Valid Accounts",
}

MAX_REPORT_FINDINGS = 3000


def _finding_brief(f: Dict[str, Any], desc_limit: int = 400) -> Dict[str, Any]:
    desc = str(f.get("description") or "")
    return {
        "finding_id": f["finding_id"], "agent_id": f["agent_id"],
        "agent_label": AGENT_LABELS.get(f["agent_id"], f["agent_id"]),
        "evidence_id": f.get("evidence_id"), "candidate_id": f.get("candidate_id"),
        "title": f.get("title"), "description": desc[:desc_limit] + ("…" if len(desc) > desc_limit else ""),
        "artifact_type": f.get("artifact_type"), "severity": f.get("severity"),
        "confidence": f.get("confidence"), "classification": f.get("classification"),
        "timestamp": f.get("timestamp"), "file_path": f.get("file_path"), "sha256": f.get("sha256"),
        "tool": f.get("tool"), "method": f.get("method"), "mitre": f.get("mitre") or [],
        "iocs": (f.get("iocs") or [])[:40], "created_at": f.get("created_at"),
    }


class ReportBuilder:
    def __init__(self, db: Database, settings: Settings, correlation: Optional[CorrelationEngine] = None):
        self.db = db
        self.settings = settings
        self.correlation = correlation or CorrelationEngine(db, settings)

    # ------------------------------------------------------------------ #
    def build(self, investigation_id: str) -> Dict[str, Any]:
        inv = self.db.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"unknown investigation {investigation_id}")
        findings = self.db.list_findings(investigation_id)[:MAX_REPORT_FINDINGS]
        evidence = self.db.list_evidence(investigation_id)
        candidates = self.db.list_candidates(investigation_id)
        correlations = self.db.list_correlations(investigation_id)
        observables = self.db.list_observables(investigation_id)
        timeline = self.db.list_timeline(investigation_id)
        events = self.db.list_events(investigation_id=investigation_id, limit=3000)
        tasks = self.db.list_tasks(investigation_id)
        ai_record = self.db.latest_ai_analysis(investigation_id)
        counts = self.db.investigation_counts(investigation_id)
        summary = inv.get("summary") or {}
        ai_result = (ai_record or {}).get("result") if ai_record else None
        ai_status = (ai_record or {}).get("status") if ai_record else "not_run"

        by_agent: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for f in findings:
            by_agent[f["agent_id"]].append(f)

        evidence_by_id = {e["evidence_id"]: e for e in evidence}
        ev_brief = lambda eid: self._evidence_brief(evidence_by_id.get(eid)) if eid else None

        # ---------------- 1. Executive summary ----------------
        sev_counts = Counter(f.get("severity") or "medium" for f in findings)
        conf_counts = Counter(f.get("confidence") or "medium" for f in findings)
        cls_counts = Counter(f.get("classification") or Classification.SUSPICIOUS_INDICATOR.value for f in findings)
        r = {"high": 0, "medium": 1, "low": 2}
        top_findings = sorted(
            [f for f in findings if f.get("artifact_type") not in
             ("memory_summary", "disk_summary", "network_summary", "malware_static_analysis") or f.get("severity") in ("critical", "high")],
            key=lambda f: (SEVERITY_ORDER.get(f.get("severity"), 0) * -1, str(f.get("created_at"))))[:8]
        malware_summaries = [f for f in by_agent.get("malware_agent", []) if f.get("artifact_type") == "malware_static_analysis"]
        verdicts = Counter()
        for f in malware_summaries:
            title = str(f.get("title") or "")
            for label in ("malicious_test_artifact", "malicious_indicators", "suspicious", "low_suspicion", "no_static_indicators"):
                if label in title:
                    verdicts[label] += 1
                    break
        agent_status = summary.get("agent_status") or {}
        exec_parts: List[str] = []
        exec_parts.append(
            f"Investigation {inv['investigation_id']} ('{inv.get('title')}') was processed by SENTINEL DFIR's "
            f"autonomous multi-agent pipeline for {inv.get('analyst') or 'an unspecified analyst'}. "
            f"Status: {inv.get('status')}."
        )
        if evidence:
            kinds = Counter(e["kind"] for e in evidence if not e.get("parent_evidence_id"))
            exec_parts.append(
                f"Evidence analysed: {len([e for e in evidence if not e.get('parent_evidence_id')])} primary artifact(s) "
                f"({', '.join(f'{v} {k}' for k, v in sorted(kinds.items()))}) plus "
                f"{len([e for e in evidence if e.get('parent_evidence_id')])} extracted analysis artifact(s). "
                "All primary evidence is stored read-only and SHA-256 verified."
            )
        if agent_status:
            parts = []
            for aid in ("disk_agent", "memory_agent", "network_agent", "malware_agent"):
                st = agent_status.get(aid)
                if st:
                    parts.append(f"{AGENT_LABELS.get(aid, aid)}: {st.get('status')}")
            if parts:
                exec_parts.append("Agent outcomes: " + "; ".join(parts) + ".")
        exec_parts.append(
            f"Deterministic analysis produced {len(findings)} findings "
            f"({', '.join(f'{k}={v}' for k, v in sorted(sev_counts.items(), key=lambda kv: -SEVERITY_ORDER.get(kv[0], 0)))}), "
            f"{counts.get('correlations', 0)} evidence-based cross-agent correlation(s), and a unified timeline of "
            f"{counts.get('timeline', 0)} entries. Malware candidates analysed: {len([c for c in candidates if c.get('status') == 'completed'])}"
            f" of {len(candidates)}" + (f"; verdicts: {', '.join(f'{k}={v}' for k, v in verdicts.items())}." if verdicts else ".")
        )
        if verdicts.get("malicious_indicators") or verdicts.get("malicious_test_artifact"):
            exec_parts.append("One or more candidate samples present clear static indicators of malicious behaviour (or a known test artifact) — see the Malware Findings section.")
        if sev_counts.get("critical") or sev_counts.get("high"):
            exec_parts.append(f"{sev_counts.get('critical', 0) + sev_counts.get('high', 0)} high/critical finding(s) require analyst review.")
        if ai_status == "completed" and ai_result:
            exec_parts.append("An optional Groq AI interpretation is included separately and labelled as AI-generated; it cites only existing finding IDs and is not a detection source.")
        else:
            exec_parts.append("No AI interpretation is included (Groq not configured, disabled or call failed); all results above are deterministic.")
        executive_summary = {
            "narrative": " ".join(exec_parts),
            "key_findings": [_finding_brief(f) for f in top_findings],
            "severity_counts": {k: int(sev_counts.get(k, 0)) for k in ("critical", "high", "medium", "low", "info")},
            "confidence_counts": {k: int(conf_counts.get(k, 0)) for k in ("high", "medium", "low")},
            "classification_counts": {k: int(v) for k, v in cls_counts.items()},
            "agents": {aid: summary.get("agent_status", {}).get(aid) for aid in
                       ("disk_agent", "memory_agent", "network_agent", "malware_agent")},
            "ai_executive_summary": (ai_result or {}).get("executive_summary") if ai_status == "completed" else None,
            "ai_status": ai_status,
        }

        # ---------------- 2. Investigation scope ----------------
        scope = {
            "investigation_id": inv["investigation_id"], "title": inv.get("title"),
            "description": inv.get("description"), "analyst": inv.get("analyst"),
            "created_at": inv.get("created_at"), "started_at": inv.get("started_at"),
            "completed_at": inv.get("completed_at"), "status": inv.get("status"),
            "evidence_scope": [
                {"evidence_id": e["evidence_id"], "kind": e["kind"], "filename": e["original_filename"],
                 "sha256": e["sha256"], "size_bytes": e["size_bytes"]} for e in evidence if not e.get("parent_evidence_id")
            ],
            "agents_requested": ["disk_agent", "memory_agent", "network_agent", "malware_agent (event-driven)", "correlation_engine"],
            "methods": {
                "dynamic_analysis": "disabled — malware samples are never executed (static analysis only)",
                "external_network_from_workers": "disabled by default (Volatility runs with --offline; no sandbox/cloud submission)",
                "ai_reasoning": "optional Groq interpretation of existing evidence only; not a detection engine",
                "correlation": "deterministic observable matches across agents; timestamps never used to infer causality",
            },
            "limitations_summary": summary.get("limitations") or [],
            "environment": summary.get("environment") or {},
            "timing": summary.get("timing") or {},
        }

        # ---------------- 3. Evidence inventory ----------------
        inv_evidence = []
        for e in evidence:
            item = {
                "evidence_id": e["evidence_id"], "kind": e["kind"], "source": e.get("source"),
                "original_filename": e["original_filename"], "sha256": e["sha256"], "size_bytes": e["size_bytes"],
                "ingested_at": e.get("ingested_at"), "integrity_status": e.get("integrity_status"),
                "parent_evidence_id": e.get("parent_evidence_id"),
                "metadata": self._trim_meta(e.get("metadata") or {}),
                "finding_count": sum(1 for f in findings if f.get("evidence_id") == e["evidence_id"]),
            }
            inv_evidence.append(item)

        # ---------------- 4-7. per-agent findings ----------------
        def agent_section(agent_id: str) -> Dict[str, Any]:
            fs = by_agent.get(agent_id, [])
            sev = Counter(f.get("severity") for f in fs)
            st = (summary.get("agent_status") or {}).get(agent_id) or {}
            return {
                "agent_id": agent_id, "agent_label": AGENT_LABELS.get(agent_id, agent_id),
                "status": st.get("status"), "duration_seconds": st.get("duration_seconds"),
                "finding_count": len(fs), "severity_counts": dict(sev),
                "artifacts_by_type": dict(Counter(f.get("artifact_type") for f in fs).most_common()),
                "findings": [_finding_brief(f, desc_limit=700) for f in fs],
            }

        disk_section = agent_section("disk_agent")
        memory_section = agent_section("memory_agent")
        network_section = agent_section("network_agent")
        malware_section = agent_section("malware_agent")
        malware_section["candidates"] = [
            {"candidate_id": c["candidate_id"], "sha256": c["sha256"], "filename": c["filename"],
             "artifact_type": c.get("artifact_type"), "size_bytes": c.get("size_bytes"), "status": c.get("status"),
             "error": c.get("error"), "sources": [
                 {"source_agent": s.get("source_agent"), "finding_id": s.get("finding_id"),
                  "evidence_id": s.get("evidence_id"), "original_path": s.get("original_path")}
                 for s in (c.get("sources") or [])],
             "verdict": self._candidate_verdict(c, findings)}
            for c in candidates
        ]
        # extraction integrity findings surface in disk/memory/network sections already.

        # ---------------- 8. Cross-agent correlations ----------------
        corr_section = {
            "count": len(correlations),
            "by_type": dict(Counter(c["correlation_type"] for c in correlations)),
            "by_confidence": dict(Counter(c["confidence"] for c in correlations)),
            "method": ("Each correlation requires the same normalized observable (hash, IP, domain, URL, file path, "
                       "registry key, mutex, email, filename or PID) to be independently referenced by findings of at "
                       "least two different agents. Timestamps are never used to infer relationships or causality."),
            "items": [self._corr_brief(c) for c in correlations],
        }

        # ---------------- 9. Unified incident timeline ----------------
        tl_status = Counter(t.get("timestamp_status") for t in timeline)
        ts_present = [t["timestamp"] for t in timeline if t.get("timestamp")]
        timeline_section = {
            "count": len(timeline), "earliest": min(ts_present) if ts_present else None,
            "latest": max(ts_present) if ts_present else None,
            "timestamp_status_counts": {k: int(v) for k, v in tl_status.items()},
            "ordering_policy": ("Entries are ordered chronologically by recorded UTC timestamp only. Ordering does not "
                                "imply causation. Entries with timestamp_status 'uncertain' come from timezone-less archive "
                                "metadata or unanchored clocks; 'missing' entries had no recorded time and are listed last."),
            "entries": [self._timeline_brief(t) for t in timeline],
        }

        # ---------------- 10. IOCs ----------------
        iocs = self._collect_iocs(findings, observables)

        # ---------------- 11. MITRE ATT&CK ----------------
        mitre = self._collect_mitre(findings, ai_result if ai_status == "completed" else None)

        # ---------------- 12. Severity & confidence ----------------
        per_agent = {}
        for agent_id in ("disk_agent", "memory_agent", "network_agent", "malware_agent", "ai_reasoning"):
            fs = by_agent.get(agent_id, [])
            if not fs:
                continue
            per_agent[agent_id] = {
                "label": AGENT_LABELS.get(agent_id, agent_id), "findings": len(fs),
                "severity": {k: int(sum(1 for f in fs if f.get("severity") == k)) for k in ("critical", "high", "medium", "low", "info")},
                "confidence": {k: int(sum(1 for f in fs if f.get("confidence") == k)) for k in ("high", "medium", "low")},
            }
        sev_conf = {
            "severity_counts": {k: int(sev_counts.get(k, 0)) for k in ("critical", "high", "medium", "low", "info")},
            "confidence_counts": {k: int(conf_counts.get(k, 0)) for k in ("high", "medium", "low")},
            "classification_counts": {k: int(v) for k, v in cls_counts.items()},
            "per_agent": per_agent,
            "criteria": {
                "severity": ("critical = active/confirmed compromise with high impact (e.g. credential dumping markers, "
                             "ransomware behaviour, malicious test artifact); high = strong malicious indicators or high-risk "
                             "capabilities/configuration; medium = suspicious indicators requiring validation; low = weak/anomalous "
                             "indicators; info = factual inventory."),
                "confidence": ("high = direct tool output from verified evidence or exact signature match; medium = deterministic "
                               "heuristic indicator or behavioural inference; low = weak/contextual indicator or AI hypothesis."),
                "classification": ("confirmed_observation = directly recorded fact; suspicious_indicator = deterministic "
                                   "heuristic requiring validation; ai_hypothesis = LLM interpretation citing findings; "
                                   "unverified_conclusion = reserved for leads that could not be validated."),
            },
        }

        # ---------------- 13. Recommended IR actions ----------------
        actions = self._recommended_actions(findings, malware_section, correlations, timeline_section)
        ai_actions: List[str] = []
        ai_next: List[str] = []
        if ai_status == "completed" and ai_result:
            ai_actions = list(ai_result.get("recommended_actions") or [])
            ai_next = list(ai_result.get("next_steps") or [])
        recommended = {
            "deterministic": actions,
            "ai_suggested": ai_actions,
            "ai_next_steps": ai_next,
            "note": ("Deterministic actions are rule-based on the evidence in this report. AI-suggested actions are "
                     "LLM-generated proposals for analyst consideration and require validation."),
        }

        # ---------------- 14. Investigation limitations ----------------
        limitations = self._collect_limitations(inv, findings, evidence, ai_record, summary)

        # ---------------- 15. Technical evidence appendix ----------------
        events_by_type = Counter(e["event_type"] for e in events)
        appendix = {
            "evidence": inv_evidence,
            "chain_of_custody_tail": self._custody(investigation_id),
            "findings_full": findings,
            "correlations_full": correlations,
            "timeline_full": timeline,
            "observables_count": len(observables),
            "observables_by_kind": dict(Counter(o["kind"] for o in observables)),
            "events": {
                "count": len(events), "by_type": dict(events_by_type),
                "first_seq": events[0]["seq"] if events else None, "last_seq": events[-1]["seq"] if events else None,
            },
            "tasks": [
                {"task_id": t["task_id"], "agent_id": t["agent_id"], "kind": t["kind"], "status": t["status"],
                 "attempts": t.get("attempts"), "error": t.get("error"), "created_at": t.get("created_at"),
                 "started_at": t.get("started_at"), "finished_at": t.get("finished_at"),
                 "duration_seconds": self._duration(t.get("started_at"), t.get("finished_at"))}
                for t in tasks
            ],
            "malware_analyses": self._malware_analyses(candidates),
            "ai_record": self._ai_record(ai_record),
            "tool_inventory": self._tool_inventory(),
            "counts": counts,
        }

        report = {
            "report_version": REPORT_VERSION, "generated_at": utc_now(),
            "investigation_id": investigation_id,
            "sections": {
                "1_executive_summary": executive_summary,
                "2_investigation_scope": scope,
                "3_evidence_inventory": {"count": len(inv_evidence), "items": inv_evidence},
                "4_disk_findings": disk_section,
                "5_memory_findings": memory_section,
                "6_network_findings": network_section,
                "7_malware_findings": malware_section,
                "8_cross_agent_correlations": corr_section,
                "9_unified_incident_timeline": timeline_section,
                "10_iocs": iocs,
                "11_mitre_attack": mitre,
                "12_severity_confidence": sev_conf,
                "13_recommended_ir_actions": recommended,
                "14_investigation_limitations": limitations,
                "15_technical_evidence_appendix": appendix,
            },
            "section_titles": [
                "Executive Summary", "Investigation Scope", "Evidence Inventory", "Disk Findings",
                "Memory Findings", "Network Findings", "Malware Findings", "Cross-Agent Correlations",
                "Unified Incident Timeline", "Indicators of Compromise (IOCs)", "MITRE ATT&CK Mapping",
                "Severity and Confidence Assessment", "Recommended IR Actions", "Investigation Limitations",
                "Technical Evidence Appendix",
            ],
        }
        return report

    # ------------------------------------------------------------------ #
    # helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _evidence_brief(e: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not e:
            return None
        return {"evidence_id": e["evidence_id"], "kind": e["kind"], "original_filename": e["original_filename"],
                "sha256": e["sha256"], "size_bytes": e["size_bytes"]}

    @staticmethod
    def _trim_meta(meta: Dict[str, Any]) -> Dict[str, Any]:
        out = {}
        for k, v in (meta or {}).items():
            if isinstance(v, (str, int, float, bool)) or v is None:
                out[k] = v if not isinstance(v, str) or len(v) <= 500 else v[:500] + "…"
            elif isinstance(v, list) and len(v) <= 20 and all(isinstance(x, (str, int, float, bool)) for x in v):
                out[k] = v
        return out

    @staticmethod
    def _duration(start: Optional[str], end: Optional[str]) -> Optional[float]:
        if not start or not end:
            return None
        try:
            from datetime import datetime
            a = datetime.fromisoformat(str(start).replace("Z", "+00:00"))
            b = datetime.fromisoformat(str(end).replace("Z", "+00:00"))
            return round((b - a).total_seconds(), 2)
        except Exception:
            return None

    def _candidate_verdict(self, c: Dict[str, Any], findings: Sequence[Dict[str, Any]]) -> Optional[str]:
        sha = c.get("sha256")
        for f in findings:
            if f.get("agent_id") == "malware_agent" and f.get("sha256") == sha and f.get("artifact_type") == "malware_static_analysis":
                title = str(f.get("title") or "")
                for label in ("malicious_test_artifact", "malicious_indicators", "suspicious", "low_suspicion", "no_static_indicators"):
                    if label in title:
                        return label
                return f.get("severity")
        return None

    @staticmethod
    def _corr_brief(c: Dict[str, Any]) -> Dict[str, Any]:
        return {"correlation_id": c["correlation_id"], "correlation_type": c["correlation_type"],
                "matched_key": c["matched_key"], "confidence": c["confidence"], "agents": c.get("agents") or [],
                "finding_ids": c.get("finding_ids") or [], "evidence_ids": c.get("evidence_ids") or [],
                "description": c.get("description"), "basis": c.get("basis"),
                "kind": (c.get("details") or {}).get("kind"),
                "normalized_value": (c.get("details") or {}).get("normalized_value"),
                "candidate_ids": (c.get("details") or {}).get("candidate_ids") or []}

    @staticmethod
    def _timeline_brief(t: Dict[str, Any]) -> Dict[str, Any]:
        return {"timeline_id": t["timeline_id"], "timestamp": t.get("timestamp"),
                "timestamp_status": t.get("timestamp_status"), "source_agent": t.get("source_agent"),
                "title": t.get("title"), "description": t.get("description"), "severity": t.get("severity"),
                "evidence_id": t.get("evidence_id"), "finding_id": t.get("finding_id"),
                "candidate_id": t.get("candidate_id")}

    def _collect_iocs(self, findings: Sequence[Dict[str, Any]], observables: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
        buckets: Dict[str, Dict[str, Dict[str, Any]]] = defaultdict(dict)
        for f in findings:
            for ioc in f.get("iocs") or []:
                if not isinstance(ioc, dict):
                    continue
                itype = str(ioc.get("type") or "").lower()
                value = ioc.get("value")
                if not itype or value is None:
                    continue
                value = str(value).strip()
                if not value or len(value) > 400:
                    continue
                key = value.lower() if itype not in ("sha256", "sha1", "md5", "imphash") else value.lower()
                entry = buckets[itype].setdefault(key, {"value": value, "type": itype, "agents": [], "finding_ids": [], "count": 0})
                entry["count"] += 1
                if f["agent_id"] not in entry["agents"]:
                    entry["agents"].append(f["agent_id"])
                if f["finding_id"] not in entry["finding_ids"]:
                    entry["finding_ids"].append(f["finding_id"])
        for o in observables:
            kind = str(o.get("kind") or "")
            if kind in ("process_name", "filename", "yara_rule", "user", "service", "scheduled_task"):
                continue
            key = str(o.get("normalized") or "").lower()
            value = str(o.get("value") or "")
            if not key or not value:
                continue
            entry = buckets[kind].setdefault(key, {"value": value, "type": kind, "agents": [], "finding_ids": [], "count": 0})
            if o.get("source_agent") and o["source_agent"] not in entry["agents"]:
                entry["agents"].append(o["source_agent"])
            if o.get("finding_id") and o["finding_id"] not in entry["finding_ids"]:
                entry["finding_ids"].append(o["finding_id"])
        caps = {"sha256": 300, "sha1": 200, "md5": 200, "imphash": 100, "ip": 300, "domain": 300, "url": 300,
                "file_path": 150, "registry_key": 100, "mutex": 100, "email": 50}
        out: Dict[str, Any] = {"by_type": {}, "counts": {}}
        for itype, entries in sorted(buckets.items()):
            ordered = sorted(entries.values(), key=lambda e: (-len(e["agents"]), -e["count"], str(e["value"])))
            cap = caps.get(itype, 100)
            trimmed = [{**e, "finding_ids": e["finding_ids"][:25], "truncated_finding_refs": max(0, len(e["finding_ids"]) - 25)}
                       for e in ordered[:cap]]
            out["by_type"][itype] = trimmed
            out["counts"][itype] = len(ordered)
        return out

    def _collect_mitre(self, findings: Sequence[Dict[str, Any]], ai_result: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        techniques: Dict[str, Dict[str, Any]] = {}
        names: Dict[str, str] = dict(TECHNIQUE_NAMES)
        for f in findings:
            if f.get("artifact_type") == "capa_capabilities":
                for item in f.get("supporting_evidence") or []:
                    if isinstance(item, dict) and item.get("type") == "capa_result":
                        for t in item.get("attack_techniques") or []:
                            if isinstance(t, dict) and t.get("technique_id") and t.get("technique_name"):
                                names[str(t["technique_id"])] = str(t["technique_name"])
            for tid in f.get("mitre") or []:
                tid = str(tid).strip()
                if not tid:
                    continue
                t = techniques.setdefault(tid, {"technique_id": tid, "technique_name": names.get(tid, ""),
                                                "finding_ids": [], "agents": [], "artifact_types": []})
                if f["finding_id"] not in t["finding_ids"]:
                    t["finding_ids"].append(f["finding_id"])
                if f["agent_id"] not in t["agents"]:
                    t["agents"].append(f["agent_id"])
                if f.get("artifact_type") not in t["artifact_types"]:
                    t["artifact_types"].append(f.get("artifact_type"))
        items = sorted(techniques.values(), key=lambda t: (-len(t["finding_ids"]), t["technique_id"]))
        for t in items:
            t["technique_name"] = t["technique_name"] or names.get(t["technique_id"], "")
            t["finding_ids"] = t["finding_ids"][:40]
        ai_items = []
        if ai_result:
            for m in ai_result.get("mitre_mappings") or []:
                if not isinstance(m, dict):
                    continue
                tid = str(m.get("technique_id") or "")
                ai_items.append({"technique_id": tid,
                                 "technique_name": m.get("technique_name") or names.get(tid, ""),
                                 "supporting_finding_ids": m.get("supporting_finding_ids") or [],
                                 "rationale": m.get("rationale") or ""})
        return {
            "count": len(items), "techniques": items, "ai_suggested": ai_items,
            "note": ("Evidence-based mappings come from YARA rule metadata, capa capability mappings and deterministic "
                     "capability rules. AI-suggested mappings are LLM interpretations citing existing findings and are "
                     "reported separately."),
        }

    def _recommended_actions(self, findings: Sequence[Dict[str, Any]], malware_section: Dict[str, Any],
                             correlations: Sequence[Dict[str, Any]], timeline_section: Dict[str, Any]) -> List[str]:
        actions: List[str] = []
        seen = set()

        def add(text: str) -> None:
            if text not in seen:
                seen.add(text)
                actions.append(text)

        art = Counter(f.get("artifact_type") for f in findings)
        mitre = {m for f in findings for m in (f.get("mitre") or [])}
        agents_with_high = sorted({f["agent_id"] for f in findings if f.get("severity") in ("high", "critical")})
        if agents_with_high:
            add("Treat the host(s) associated with the high/critical findings as potentially compromised: preserve volatile "
                "state where still available, isolate from untrusted networks if containment is authorised, and maintain the "
                "chain of custody for all evidence.")
        cands = malware_section.get("candidates") or []
        malicious = [c for c in cands if c.get("verdict") in ("malicious_indicators", "malicious_test_artifact")
                     or (c.get("verdict") is None and False)]
        malicious_sha = [c["sha256"] for c in cands if c.get("verdict") in ("malicious_indicators", "malicious_test_artifact")]
        if malicious_sha:
            add("Block the SHA-256 hash(es) of samples with malicious static indicators at endpoint/email/web controls: "
                + ", ".join(malicious_sha[:8]) + ". Quarantine copies and do NOT execute them; perform deeper static reverse "
                "engineering or detonation only in an isolated, authorised sandbox.")
        if "malware_static_analysis" in art and any("suspicious" in str(f.get("title")) for f in findings if f.get("artifact_type") == "malware_static_analysis"):
            add("Validate suspicious samples in context (origin, parent process, user) before remediation; static capability "
                "indicators can have legitimate explanations.")
        if any(t.startswith("T1003") for t in mitre) or "lsass_handle_access" in art or "credential_access_lsass" in str(art):
            add("Credential-access indicators present (LSASS handle access / credential dumping references): reset passwords for "
                "accounts that were logged on to the affected host, rotate secrets and tokens stored on it, review "
                "authentication logs for anomalous logons, and restrict/audit non-system handles to LSASS.")
        persistence = ("persistence_run_key", "persistence_service", "persistence_scheduled_task", "persistence_startup_folder",
                       "persistence_wmi", "persistence_winlogon", "persistence_cron_systemd", "persistence_file",
                       "registry_run_key", "registry_service", "scheduled_task")
        if any(t in art for t in persistence) or any(t.startswith(("T1547", "T1543", "T1053", "T1546")) for t in mitre):
            add("Persistence indicators present: inventory and verify autoruns (Run keys, services, scheduled tasks, startup "
                "folders, WMI subscriptions, cron/systemd units) on the affected host, remove confirmed malicious entries "
                "after preserving copies, and audit who created them.")
        if any(t.startswith(("T1071", "T1571", "T1095")) for t in mitre) or {"T1041", "T1567"} & mitre or any(
                f.get("artifact_type") in ("network_beaconing", "suspicious_external_connection", "c2_beaconing") for f in findings):
            add("Network command-and-control indicators present: block or monitor the correlated external endpoints/domains at "
                "egress, retain full packet captures and proxy/DNS logs, and review data egress volume and destinations for "
                "exfiltration. Do not treat unfamiliar IPs/domains as malicious without confirming the correlated findings.")
        if any(t.startswith("T1055") for t in mitre) or "memory_injection" in art:
            add("Memory-injection indicators present: review the flagged processes (lineage, loaded modules, dumped regions), "
                "collect and statically analyse the dumped region artifacts, and re-acquire memory if the host is still live.")
        if any(t.startswith("T1486") for t in mitre) or "ransomware_crypto" in str(art):
            add("Potential destructive/ransomware behaviour indicators present: isolate the host immediately, verify offline "
                "backups before any restore, preserve encrypted/affected files and ransom notes for analysis, and check for "
                "shadow-copy/recovery inhibition.")
        if any(f.get("artifact_type") in ("embedded_iocs",) for f in findings) or any(t in ("ip", "domain", "url") for t in (correlations and [])):
            pass
        ioc_agents = {c["matched_key"].split(":", 1)[0] for c in correlations}
        if any(k in ioc_agents for k in ("ip", "domain", "url")):
            add("Centralise network IOCs from the IOC section in monitoring/blocking controls only after analyst validation; "
                "some embedded strings may be benign or unrelated to actual traffic.")
        high_corr = [c for c in correlations if c.get("confidence") == "high"]
        if high_corr:
            add(f"Use the {len(high_corr)} high-confidence cross-agent correlation(s) to scope the incident consistently: the "
                "same hashes/network observables observed independently across evidence sources should be investigated together.")
        if timeline_section.get("timestamp_status_counts", {}).get("missing", 0):
            add("Some findings have no recorded timestamp (see timeline 'missing' entries): corroborate timing using host "
                "event logs or additional evidence before constructing a definitive sequence of events.")
        if any(t.get("artifact_type") == "tool_limitation" for t in findings):
            add("Review the Investigation Limitations section: some optional tools or steps were unavailable or incomplete. "
                "Install missing engines or re-run the affected analysis before finalising conclusions.")
        add("Preserve all original evidence read-only, verify its SHA-256 integrity before and after analysis, and document "
            "chain of custody for any copies extracted during response.")
        return actions[:20]

    def _collect_limitations(self, inv: Dict[str, Any], findings: Sequence[Dict[str, Any]],
                             evidence: Sequence[Dict[str, Any]], ai_record: Optional[Dict[str, Any]],
                             summary: Dict[str, Any]) -> Dict[str, Any]:
        items: List[Dict[str, Any]] = []
        for f in findings:
            if f.get("artifact_type") == "tool_limitation":
                items.append({"source": f["agent_id"], "kind": "tool_or_step_limitation",
                              "text": f"{f['title']}: {str(f.get('description') or '')[:500]}",
                              "finding_id": f.get("finding_id")})
        for e in evidence:
            if e.get("integrity_status") and e["integrity_status"] != "verified":
                items.append({"source": "evidence", "kind": "evidence_integrity",
                              "text": f"Evidence {e['evidence_id']} ({e['original_filename']}) integrity status: {e['integrity_status']}."})
        for lim in summary.get("limitations") or []:
            items.append({"source": "orchestrator", "kind": "workflow", "text": str(lim)[:500]})
        for fail in summary.get("failures") or []:
            items.append({"source": fail.get("agent_id", "agent"), "kind": "agent_failure",
                          "text": f"{fail.get('agent_id')} failed: {str(fail.get('error'))[:400]}"})
        if ai_record is not None and not criteria_no_ai(ai_record):
            items.append({"source": "ai_reasoning", "kind": "ai",
                          "text": f"AI interpretation status: {ai_record.get('status')} — {str(ai_record.get('error') or '')[:300]}"})
        else:
            items.append({"source": "ai_reasoning", "kind": "ai",
                          "text": "Groq AI interpretation was not run or was unavailable (GROQ_API_KEY not configured). "
                                  "Deterministic forensic results are complete without it."})
        if not findings:
            items.append({"source": "pipeline", "kind": "no_findings",
                          "text": "No findings were produced. This may mean the evidence was clean for the checks performed, "
                                  "or that required engines were unavailable (see tool inventory)."})
        tools = self._tool_inventory()
        return {
            "items": items,
            "unavailable_tools": [
                {"name": t["name"], "category": t["category"], "note": t["note"], "purpose": t["purpose"]}
                for t in tools if not t.get("available")
            ],
            "available_tools": [
                {"name": t["name"], "category": t["category"], "note": t["note"], "version": t.get("version")}
                for t in tools if t.get("available")
            ],
            "analysis_policy": [
                "Dynamic malware execution / detonation is not performed (static analysis only).",
                "Analysis workers do not make unrestricted outbound calls; Volatility runs offline unless the operator enables symbol fetching.",
                "AI reasoning (if enabled) interprets only persisted evidence and never acts as a primary detection engine.",
                "Findings without recorded timestamps are marked 'missing' rather than assigned estimated times.",
            ],
        }

    def _tool_inventory(self) -> List[Dict[str, Any]]:
        try:
            from backend.forensic_tools.registry import tool_status
            return tool_status(self.settings, probe_versions=False)
        except Exception:
            return []

    def _custody(self, investigation_id: str) -> List[Dict[str, Any]]:
        try:
            from backend.evidence.manager import EvidenceManager
            mgr = EvidenceManager(self.settings, self.db)
            return mgr.custody_log(investigation_id, limit=80)
        except Exception:
            return []

    def _malware_analyses(self, candidates: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        out = []
        seen = set()
        for c in candidates:
            sha = c.get("sha256")
            if not sha or sha in seen:
                continue
            seen.add(sha)
            rec = self.db.get_analysis(sha)
            if not rec:
                continue
            rep = rec.get("report") or {}
            out.append({
                "analysis_id": rec.get("analysis_id"), "sha256": sha, "md5": rep.get("md5"), "sha1": rep.get("sha1"),
                "size_bytes": rep.get("size_bytes"), "entropy": rep.get("entropy"),
                "file_type": rep.get("file_type"), "verdict": rep.get("verdict"), "family": rep.get("family"),
                "tool_status": rep.get("tool_status"), "ioc_counts": rep.get("ioc_counts"),
                "capabilities": [{"id": cpt.get("id"), "name": cpt.get("name"), "category": cpt.get("category"),
                                  "mitre": cpt.get("mitre"), "confidence": cpt.get("confidence")}
                                 for cpt in (rep.get("capabilities") or [])],
                "capa": {"status": (rep.get("capa") or {}).get("status"),
                         "capability_count": len((rep.get("capa") or {}).get("capabilities") or []),
                         "attack_techniques": (rep.get("capa") or {}).get("attack_techniques") or []},
                "floss": {"status": (rep.get("floss") or {}).get("status"), "counts": (rep.get("floss") or {}).get("counts")},
                "yara_matches": [{"rule": m.get("rule"), "severity": m.get("severity"), "tags": m.get("tags"),
                                  "description": m.get("description"), "engine": m.get("engine")}
                                 for m in ((rep.get("yara") or {}).get("matches") or [])],
                "pe": self._pe_brief(rep.get("pe")),
                "mitre": rep.get("mitre"), "limitations": rep.get("limitations"),
                "static_only": True, "dynamic_analysis": rep.get("dynamic_analysis"),
                "analyzed_at": rep.get("analyzed_at"),
            })
        return out

    @staticmethod
    def _pe_brief(pe: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not pe:
            return None
        return {"ok": pe.get("ok"), "engine": pe.get("engine"), "machine": pe.get("machine"), "magic": pe.get("magic"),
                "is_dll": pe.get("is_dll"), "timestamp_utc": pe.get("timestamp_utc"),
                "imphash": pe.get("imphash"), "import_count": pe.get("import_count"),
                "imported_dlls": pe.get("imported_dlls"), "section_count": len(pe.get("sections") or []),
                "sections": [{"name": s.get("name"), "entropy": s.get("entropy"), "raw_size": s.get("raw_size")}
                             for s in (pe.get("sections") or [])[:20]],
                "has_authenticode_signature": pe.get("has_authenticode_signature"),
                "anomalies": pe.get("anomalies"), "version_info": pe.get("version_info"),
                "error": pe.get("error")}

    def _ai_record(self, ai_record: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        if not ai_record:
            return None
        return {"analysis_id": ai_record.get("analysis_id"), "status": ai_record.get("status"),
                "provider": ai_record.get("provider"), "model": ai_record.get("model"),
                "cached": ai_record.get("cached"), "error": ai_record.get("error"),
                "citations_rejected": ai_record.get("citations_rejected"),
                "citations_dropped": ai_record.get("citations_dropped"),
                "token_estimate": ai_record.get("token_estimate"), "created_at": ai_record.get("created_at"),
                "result": ai_record.get("result"),
                "note": ("AI output is an interpretation of existing findings. Hypotheses, MITRE suggestions and actions "
                         "are AI-generated and must be validated by an analyst.")}


def criteria_no_ai(ai_record: Optional[Dict[str, Any]]) -> bool:
    return bool(ai_record and ai_record.get("status") == "completed")
