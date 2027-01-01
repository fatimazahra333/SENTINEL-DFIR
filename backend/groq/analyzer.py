"""AI reasoning layer: interprets existing deterministic evidence with Groq.

Guarantees
----------
- The LLM is NOT a detection engine. It receives a compact, bounded context
  built only from findings, correlations, the timeline and tool limitations
  already produced by the deterministic pipeline.
- Output is requested as JSON, validated with the Pydantic model
  :class:`AiReasoningOutput`, and citation-checked: every hypothesis, MITRE
  mapping and correlation explanation must cite at least one existing finding
  ID. Items citing unknown IDs are dropped and counted.
- Rate limits, timeouts, bad JSON and missing credentials degrade gracefully:
  the analysis record is stored with status ``unavailable``/``failed`` and the
  deterministic investigation/report continues unaffected.
- Responses are cached in the ``llm_cache`` table keyed by a hash of the
  model + prompt messages, so repeated report generation does not re-bill.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import os
import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from pydantic import ValidationError

from backend.config import Settings
from backend.database.db import Database
from backend.groq.client import (
    GroqClient, GroqError, GroqRateLimitError, GroqRequestError, GroqResponseError, GroqUnavailableError,
)
from backend.schemas.models import AiReasoningOutput, Classification, utc_now

logger = logging.getLogger(__name__)

SYSTEM_PROMPT = (
    "You are the reasoning assistant of SENTINEL DFIR. You are NOT a detection engine. "
    "You receive a compact summary of findings that deterministic forensic tools already extracted from real "
    "evidence (disk, memory, network, static malware analysis) plus deterministic cross-agent correlations and "
    "the incident timeline. Your job is to INTERPRET that existing evidence: explain probable behaviour, "
    "highlight corroborated findings, map techniques to MITRE ATT&CK, assess confidence, and recommend "
    "investigation/response next steps.\n"
    "Hard rules:\n"
    "1. Use only facts present in the provided context. Never invent hosts, users, files, hashes, domains, IP "
    "addresses, tools, findings or timestamps.\n"
    "2. Every hypothesis, every MITRE technique mapping and every correlation explanation MUST cite one or more "
    "supporting finding IDs (format FND-XXXXXXXXXXXX) that exist in the context. Do not cite IDs that are not "
    "present.\n"
    "3. Distinguish confirmed observations (deterministic tool output) from suspicious indicators and from your "
    "own hypotheses. Phrase hypotheses as hypotheses and state uncertainty explicitly.\n"
    "4. Do not claim that an IP address, domain or file is malicious without supporting evidence from the context. "
    "Absence of evidence is not evidence of absence.\n"
    "5. Do not infer causality from timestamps alone.\n"
    "6. Respond with a single JSON object only, using exactly these keys: executive_summary (string), "
    "confirmed_observations (array of strings), suspicious_indicators (array of strings), hypotheses (array of "
    "objects: claim, confidence [low|medium|high], supporting_finding_ids [array], reasoning), "
    "correlation_explanations (array of objects: correlation_id, explanation, supporting_finding_ids), "
    "mitre_mappings (array of objects: technique_id, technique_name, supporting_finding_ids, rationale), "
    "recommended_actions (array of strings), next_steps (array of strings), uncertainties (array of strings), "
    "confidence_assessment (string), limitations (array of strings).\n"
    "Be concise and token-efficient. Prefer fewer, well-supported hypotheses over speculation."
)

MAX_FINDINGS_IN_PROMPT = 70
MAX_CORRELATIONS_IN_PROMPT = 25
MAX_TIMELINE_IN_PROMPT = 30
MAX_DESC_CHARS = 170
MAX_LISTED_OBSERVABLES = 30

_FND_TOKEN_RE = re.compile(r"\bFND-[A-Z0-9]{12}\b")
_TECHNIQUE_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
BORING_ARTIFACT_TYPES = {"memory_summary", "disk_summary", "network_summary", "tool_limitation", "evidence_inventory"}


def _clip(value: Any, limit: int) -> str:
    text = " ".join(str(value or "").split())
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


class GroqAnalyzer:
    def __init__(self, settings: Settings, db: Database, client: Optional[GroqClient] = None):
        self.settings = settings
        self.db = db
        self._client = client

    @property
    def client(self) -> GroqClient:
        if self._client is None:
            # Read the key/model from the current environment as well (supports late .env setup).
            self._client = GroqClient(
                api_key=self.settings.groq_api_key or os.environ.get("GROQ_API_KEY") or None,
                model=os.environ.get("GROQ_MODEL") or self.settings.groq_model,
                base_url=self.settings.groq_base_url, timeout=self.settings.groq_timeout_seconds,
                max_retries=self.settings.groq_max_retries,
                min_interval_seconds=self.settings.groq_min_interval_seconds,
            )
        return self._client

    # ------------------------------------------------------------------ #
    # context construction (token-efficient, deterministic, bounded)
    # ------------------------------------------------------------------ #
    def _select_findings(self, findings: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        def rank(f: Dict[str, Any]) -> Tuple[int, int, str]:
            boring = 1 if f.get("artifact_type") in BORING_ARTIFACT_TYPES else 0
            return (boring, SEVERITY_RANK.get(str(f.get("severity")), 4), str(f.get("finding_id")))
        ordered = sorted(findings, key=rank)
        return ordered[:MAX_FINDINGS_IN_PROMPT]

    def build_context(self, investigation_id: str, focus: Optional[str] = None) -> Tuple[str, Dict[str, Any]]:
        inv = self.db.get_investigation(investigation_id) or {}
        findings = self.db.list_findings(investigation_id)
        correlations = self.db.list_correlations(investigation_id)
        timeline = self.db.list_timeline(investigation_id)
        evidence = self.db.list_evidence(investigation_id)
        candidates = self.db.list_candidates(investigation_id)
        counts = self.db.investigation_counts(investigation_id)

        selected = self._select_findings(findings)
        by_agent: Dict[str, int] = {}
        by_sev: Dict[str, int] = {}
        for f in findings:
            by_agent[f["agent_id"]] = by_agent.get(f["agent_id"], 0) + 1
            by_sev[f["severity"]] = by_sev.get(f["severity"], 0) + 1

        lines: List[str] = []
        lines.append(f"INVESTIGATION: {inv.get('investigation_id')} | title: {_clip(inv.get('title'), 120)} | "
                     f"status: {inv.get('status')} | analyst: {_clip(inv.get('analyst'), 60) or 'n/a'}")
        if inv.get("description"):
            lines.append(f"SCOPE DESCRIPTION: {_clip(inv.get('description'), 300)}")
        lines.append("EVIDENCE: " + "; ".join(
            f"{e['evidence_id']} {e['kind']} '{_clip(e['original_filename'], 70)}' {e['size_bytes']}B sha256={e['sha256'][:16]}…"
            for e in evidence[:20]) + (f" (+{max(0, len(evidence) - 20)} more)" if len(evidence) > 20 else ""))
        lines.append(f"COUNTS: findings={counts.get('findings', 0)} by_agent={json.dumps(by_agent, sort_keys=True)} "
                     f"by_severity={json.dumps(by_sev, sort_keys=True)} correlations={len(correlations)} "
                     f"timeline={len(timeline)} candidates={len(candidates)}")
        lim_findings = [f for f in findings if f.get("artifact_type") == "tool_limitation"][:6]
        if lim_findings:
            lines.append("TOOL LIMITATIONS: " + " | ".join(
                f"[{f['finding_id']}] {_clip(f['title'], 110)}" for f in lim_findings))
        lines.append("")
        lines.append(f"FINDINGS (top {len(selected)} of {len(findings)} by severity; cite only these IDs):")
        used_ids = set()
        for f in selected:
            used_ids.add(f["finding_id"])
            mitre = ",".join((f.get("mitre") or [])[:5])
            extra = []
            if f.get("sha256"):
                extra.append("sha256=" + f["sha256"][:16] + "…")
            if f.get("file_path"):
                extra.append("path=" + _clip(f["file_path"], 70))
            if f.get("timestamp"):
                extra.append("ts=" + str(f["timestamp"])[:19])
            ioc_bits = []
            for ioc in (f.get("iocs") or [])[:6]:
                if isinstance(ioc, dict) and ioc.get("type") and ioc.get("value") is not None:
                    if ioc["type"] in ("sha256", "sha1", "md5"):
                        continue
                    ioc_bits.append(f"{ioc['type']}={_clip(ioc['value'], 46)}")
            lines.append(
                f"[{f['finding_id']}] {f['agent_id']} | {f['severity']}/{f['confidence']} | {f['classification']} | "
                f"{f['artifact_type']} | {_clip(f['title'], 110)} | {_clip(f['description'], MAX_DESC_CHARS)}"
                + (f" | mitre={mitre}" if mitre else "")
                + (f" | {' '.join(extra)}" if extra else "")
                + (f" | iocs: {'; '.join(ioc_bits[:4])}" if ioc_bits else "")
            )
        lines.append("")
        if correlations:
            lines.append(f"CORRELATIONS (deterministic observable matches, top {min(len(correlations), MAX_CORRELATIONS_IN_PROMPT)} of {len(correlations)}):")
            for c in correlations[:MAX_CORRELATIONS_IN_PROMPT]:
                lines.append(f"[{c['correlation_id']}] {c['correlation_type']} {c['confidence']} | key={_clip(c['matched_key'], 90)} | "
                             f"agents={','.join(c['agents'])} | findings={','.join(c['finding_ids'][:6])} | "
                             f"{_clip(c['description'], 120)}")
            lines.append("")
        if timeline:
            lines.append(f"TIMELINE (ordered by recorded UTC time; order is not causality; top {min(len(timeline), MAX_TIMELINE_IN_PROMPT)} of {len(timeline)}; missing/uncertain timestamps are flagged):")
            shown = 0
            for t in timeline:
                if shown >= MAX_TIMELINE_IN_PROMPT:
                    break
                if t.get("finding_id") and t["finding_id"] not in used_ids:
                    continue
                ts = t.get("timestamp") or "NO-TIMESTAMP"
                lines.append(f"{ts[:19]} [{t['timestamp_status']}] {t['source_agent']} | {_clip(t['title'], 80)} | finding={t.get('finding_id')}")
                shown += 1
            lines.append("")
        if focus:
            lines.append(f"ANALYST FOCUS: {_clip(focus, 400)}")
        lines.append("TASK: Interpret the evidence above. Produce the JSON object described in the system prompt. "
                     "Keep executive_summary under 140 words, at most 6 hypotheses, 6 recommended actions and 6 next steps. "
                     "Every hypothesis, correlation explanation and MITRE mapping must include existing finding IDs.")

        context = "\n".join(lines)
        max_chars = int(self.settings.groq_max_context_chars)
        if len(context) > max_chars:
            # Hard cap: truncate conservatively at a line boundary so we never exceed the model's TPM limits.
            cut = context[: max_chars - 200]
            nl = cut.rfind("\n")
            if nl > max_chars * 0.6:
                cut = cut[:nl]
            context = cut + "\n...[context truncated to fit the configured GROQ_MAX_CONTEXT_CHARS budget]"
        meta = {"finding_ids": used_ids, "correlation_ids": {c["correlation_id"] for c in correlations},
                "candidate_ids": {c["candidate_id"] for c in candidates}, "context_chars": len(context)}
        return context, meta

    # ------------------------------------------------------------------ #
    # citation validation
    # ------------------------------------------------------------------ #
    def validate_citations(self, parsed: Dict[str, Any], meta: Dict[str, Any]) -> Tuple[AiReasoningOutput, int, List[str]]:
        valid_findings: set = meta["finding_ids"]
        dropped: List[str] = []

        def check_ids(raw_ids: Any, where: str) -> List[str]:
            out: List[str] = []
            if not isinstance(raw_ids, list):
                return out
            for rid in raw_ids:
                rid_s = str(rid).strip().upper()
                if rid_s in valid_findings:
                    if rid_s not in out:
                        out.append(rid_s)
                else:
                    dropped.append(f"{where}:{rid}")
            return out

        data = dict(parsed) if isinstance(parsed, dict) else {}
        # Coerce loosely typed lists
        for list_key in ("confirmed_observations", "suspicious_indicators", "recommended_actions",
                         "next_steps", "uncertainties", "limitations"):
            val = data.get(list_key)
            if isinstance(val, str):
                data[list_key] = [val]
            elif val is None:
                data[list_key] = []
            elif isinstance(val, list):
                data[list_key] = [str(v) for v in val if isinstance(v, (str, int, float))][:20]
            else:
                data[list_key] = []
        hyps = []
        for i, h in enumerate(data.get("hypotheses") or []):
            if not isinstance(h, dict):
                continue
            ids = check_ids(h.get("supporting_finding_ids"), f"hypothesis[{i}]")
            claim = _clip(h.get("claim"), 500)
            if not claim:
                continue
            if not ids:
                dropped.append(f"hypothesis[{i}]:no_valid_citation")
                continue
            conf = str(h.get("confidence") or "low").lower()
            hyps.append({"claim": claim, "confidence": conf if conf in ("low", "medium", "high") else "low",
                         "supporting_finding_ids": ids[:10], "reasoning": _clip(h.get("reasoning"), 800)})
        data["hypotheses"] = hyps[:10]

        mitres = []
        for i, m in enumerate(data.get("mitre_mappings") or []):
            if not isinstance(m, dict):
                continue
            tid = str(m.get("technique_id") or "").strip().upper()
            if not _TECHNIQUE_RE.match(tid):
                dropped.append(f"mitre[{i}]:bad_technique_id:{tid[:20]}")
                continue
            ids = check_ids(m.get("supporting_finding_ids"), f"mitre[{i}]")
            if not ids:
                dropped.append(f"mitre[{i}]:no_valid_citation")
                continue
            mitres.append({"technique_id": tid, "technique_name": _clip(m.get("technique_name"), 120),
                           "supporting_finding_ids": ids[:8], "rationale": _clip(m.get("rationale"), 600)})
        data["mitre_mappings"] = mitres[:20]

        corrs = []
        for i, c in enumerate(data.get("correlation_explanations") or []):
            if not isinstance(c, dict):
                continue
            ids = check_ids(c.get("supporting_finding_ids"), f"correlation[{i}]")
            explanation = _clip(c.get("explanation"), 700)
            if not explanation:
                continue
            if not ids:
                dropped.append(f"correlation[{i}]:no_valid_citation")
                continue
            cid = str(c.get("correlation_id") or "")
            corrs.append({"correlation_id": cid if cid in meta["correlation_ids"] else "",
                          "explanation": explanation, "supporting_finding_ids": ids[:8]})
        data["correlation_explanations"] = corrs[:15]
        data["executive_summary"] = _clip(data.get("executive_summary"), 2500)
        data["confidence_assessment"] = _clip(data.get("confidence_assessment"), 800)

        # Detect fabricated finding IDs mentioned anywhere in free text.
        for key in ("executive_summary", "confidence_assessment"):
            for tok in _FND_TOKEN_RE.findall(str(data.get(key) or "")):
                if tok not in valid_findings:
                    dropped.append(f"{key}:text_mentions_unknown:{tok}")
        for i, h in enumerate(data["hypotheses"]):
            for tok in _FND_TOKEN_RE.findall(h["claim"] + " " + h["reasoning"]):
                if tok not in valid_findings:
                    dropped.append(f"hypothesis[{i}]:text_mentions_unknown:{tok}")

        try:
            model = AiReasoningOutput(**data)
        except ValidationError:
            # Last-resort minimal valid object: keep only safe scalar fields.
            model = AiReasoningOutput(
                executive_summary=data["executive_summary"],
                confirmed_observations=data.get("confirmed_observations") or [],
                recommended_actions=data.get("recommended_actions") or [],
                uncertainties=["AI output failed schema validation; only basic fields were retained."],
            )
        rejected = len([d for d in dropped if "mentions_unknown" in d or "no_valid_citation" in d
                        or "bad_technique_id" in d])
        return model, rejected, dropped

    # ------------------------------------------------------------------ #
    # main entry point
    # ------------------------------------------------------------------ #
    async def analyze(self, investigation_id: str, focus: Optional[str] = None,
                      force: bool = False, publish_ai_findings: bool = False) -> Dict[str, Any]:
        """Run (or skip/degrade) AI interpretation and persist the analysis record."""
        inv = self.db.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"unknown investigation {investigation_id}")
        context, meta = self.build_context(investigation_id, focus)
        system_msg = {"role": "system", "content": SYSTEM_PROMPT}
        user_msg = {"role": "user", "content": context}
        messages = [system_msg, user_msg]
        prompt_hash = hashlib.sha256(
            (self.client.model + "\n" + SYSTEM_PROMPT + "\n" + context).encode("utf-8", "replace")).hexdigest()
        token_estimate = int((len(SYSTEM_PROMPT) + len(context)) / 4) + 1800

        def _save(record: Dict[str, Any]) -> Dict[str, Any]:
            rec = {"investigation_id": investigation_id, "provider": "groq", "model": self.client.model,
                   "prompt_hash": prompt_hash, "token_estimate": token_estimate, **record}
            return self.db.save_ai_analysis(rec)

        client = self.client
        if not client.available:
            return _save({
                "status": "unavailable", "result": None, "cached": False,
                "error": ("GROQ_API_KEY is not configured. AI interpretation was skipped; the deterministic forensic "
                          "analysis, correlations, timeline and report are complete without it."),
            })

        # ---- cache lookup (exact prompt+model) ----
        cache_key = "groq:" + prompt_hash
        if not force:
            cached = self.db.cache_get(cache_key)
            if cached and isinstance(cached.get("result"), dict):
                try:
                    result = AiReasoningOutput(**cached["result"])
                    record = _save({"status": "completed", "result": result.model_dump(), "cached": True,
                                    "citations_rejected": 0, "citations_dropped": [], "error": None,
                                    "raw_keys": list(cached["result"].keys())})
                    return self._post_process(investigation_id, record, publish=publish_ai_findings)
                except Exception:
                    logger.warning("ignoring invalid cached Groq result")

        # ---- live call with one schema-repair retry ----
        last_error: Optional[str] = None
        attempts_allowed = 2
        for call_attempt in range(attempts_allowed):
            try:
                chat = await client.chat_completion(messages, temperature=0.1, max_tokens=1800, json_mode=True)
            except GroqUnavailableError as exc:
                return _save({"status": "unavailable", "result": None, "cached": False, "error": str(exc)[:500]})
            except GroqRateLimitError as exc:
                return _save({"status": "failed", "result": None, "cached": False,
                              "error": f"rate limited: {str(exc)[:400]}"})
            except GroqRequestError as exc:
                return _save({"status": "failed", "result": None, "cached": False,
                              "error": f"request rejected: {str(exc)[:400]}"})
            except GroqResponseError as exc:
                last_error = f"invalid response: {str(exc)[:300]}"
                break
            except GroqError as exc:
                return _save({"status": "failed", "result": None, "cached": False,
                              "error": f"Groq call failed: {str(exc)[:400]}"})
            parsed = chat.parsed
            if parsed is None:
                last_error = "response contained no JSON object"
                break
            try:
                result, rejected, dropped = self.validate_citations(parsed, meta)
            except Exception as exc:  # defensive: validator bug must never break the pipeline
                last_error = f"validation error: {type(exc).__name__}: {str(exc)[:200]}"
                break
            # If nothing survived citation validation but the model returned content, ask once for a repair.
            if (not result.hypotheses and not result.mitre_mappings and not result.executive_summary
                    and call_attempt + 1 < attempts_allowed):
                messages = messages + [
                    {"role": "assistant", "content": chat.content[:3000]},
                    {"role": "user", "content": ("Your JSON was unusable: it was missing executive_summary or cited only "
                                                 "unknown finding IDs. Reply with a corrected, compact JSON object that cites "
                                                 "only finding IDs listed in the FINDINGS section.")},
                ]
                continue
            raw_keys = list(parsed.keys())
            self.db.cache_set(cache_key, chat.model, {"result": result.model_dump(), "prompt_hash": prompt_hash,
                                                      "raw_keys": raw_keys})
            record = _save({"status": "completed", "result": result.model_dump(), "cached": False,
                            "citations_rejected": rejected, "citations_dropped": dropped[:40], "error": None,
                            "raw_keys": raw_keys, "model": chat.model})
            return self._post_process(investigation_id, record, publish=publish_ai_findings)

        return _save({"status": "failed", "result": None, "cached": False,
                      "error": (last_error or "AI reasoning failed")[:500]})

    def _post_process(self, investigation_id: str, record: Dict[str, Any], publish: bool = False) -> Dict[str, Any]:
        """Optionally emit AI hypotheses as findings classified as ai_hypothesis (never as observations)."""
        if not publish:
            return record
        result = record.get("result") or {}
        existing = {f["title"] for f in self.db.list_findings(investigation_id, agent_id="ai_reasoning")}
        from backend.agents.base import stable_hash
        # Lightweight: persist via direct DB insert (no event bus access here).
        for i, h in enumerate(result.get("hypotheses") or []):
            title = f"AI hypothesis: {h['claim'][:240]}"[:280]
            if title in existing:
                continue
            fid = "FND-" + stable_hash(investigation_id, "ai-hypothesis", i, h["claim"]).upper()
            first_support = (h.get("supporting_finding_ids") or [None])[0]
            self.db.insert_finding({
                "finding_id": fid, "investigation_id": investigation_id, "agent_id": "ai_reasoning",
                "evidence_id": None, "title": title,
                "description": (f"[{h['confidence']} confidence] {h.get('reasoning', '')} "
                                f"Cited findings: {', '.join(h.get('supporting_finding_ids') or [])}. "
                                "This is a Groq-generated hypothesis derived only from existing findings; it is not a "
                                "confirmed observation."),
                "artifact_type": "ai_hypothesis", "file_path": None, "timestamp": None, "sha256": None,
                "severity": "low" if h["confidence"] == "low" else "medium",
                "confidence": h.get("confidence", "low"), "tool": f"Groq ({record.get('model')})",
                "method": "LLM interpretation of existing evidence",
                "supporting_evidence": [{"type": "ai_reasoning", "analysis_id": record.get("analysis_id"),
                                         "supporting_finding_ids": h.get("supporting_finding_ids") or [],
                                         "reasoning": h.get("reasoning", ""), "referenced_finding": first_support}],
                "mitre": [], "classification": Classification.AI_HYPOTHESIS.value, "iocs": [],
                "candidate_id": None, "dedupe_key": f"ai-hypothesis:{investigation_id}:{i}:{stable_hash(h['claim'], length=8)}",
            })
        return record
