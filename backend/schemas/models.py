"""Shared Pydantic models and constants for SENTINEL DFIR."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def utc_now_dt() -> datetime:
    return datetime.now(timezone.utc)


def ensure_utc_iso(value: Any) -> Optional[str]:
    """Normalize a datetime / ISO-ish string to an ISO-8601 UTC string.

    Returns None if it cannot be parsed. Never invents a time.
    """
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, (int, float)):
        try:
            dt = datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    else:
        text = str(value).strip()
        if not text:
            return None
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        # normalize >6 fractional digits
        try:
            if "." in text:
                head, _, tail = text.partition(".")
                digits = ""
                idx = 0
                for idx, ch in enumerate(tail):
                    if ch.isdigit():
                        digits += ch
                    else:
                        break
                else:
                    idx = len(tail)
                text = f"{head}.{digits[:6]}{tail[idx:]}"
            dt = datetime.fromisoformat(text)
        except (ValueError, TypeError):
            return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds")


class AgentID(str, Enum):
    DISK = "disk_agent"
    MEMORY = "memory_agent"
    NETWORK = "network_agent"
    MALWARE = "malware_agent"
    ORCHESTRATOR = "orchestrator"
    CORRELATION = "correlation_engine"
    SYSTEM = "system"


class EventType(str, Enum):
    INVESTIGATION_STARTED = "INVESTIGATION_STARTED"
    AGENT_STARTED = "AGENT_STARTED"
    AGENT_PROGRESS = "AGENT_PROGRESS"
    FINDING_DISCOVERED = "FINDING_DISCOVERED"
    MALWARE_CANDIDATE = "MALWARE_CANDIDATE"
    MALWARE_ANALYSIS_STARTED = "MALWARE_ANALYSIS_STARTED"
    MALWARE_ANALYSIS_COMPLETED = "MALWARE_ANALYSIS_COMPLETED"
    AGENT_COMPLETED = "AGENT_COMPLETED"
    AGENT_FAILED = "AGENT_FAILED"
    CORRELATION_UPDATED = "CORRELATION_UPDATED"
    INVESTIGATION_COMPLETED = "INVESTIGATION_COMPLETED"


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Classification(str, Enum):
    CONFIRMED_OBSERVATION = "confirmed_observation"
    SUSPICIOUS_INDICATOR = "suspicious_indicator"
    AI_HYPOTHESIS = "ai_hypothesis"
    UNVERIFIED_CONCLUSION = "unverified_conclusion"


class EvidenceKind(str, Enum):
    DISK = "disk"
    MEMORY = "memory"
    NETWORK = "network"
    UNKNOWN = "unknown"


class TaskStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class CandidateStatus(str, Enum):
    PENDING = "pending"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"


SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


def max_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a, 0) >= SEVERITY_ORDER.get(b, 0) else b


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    analyst: str = Field(default="", max_length=120)


class Event(BaseModel):
    event_id: str
    seq: Optional[int] = None
    investigation_id: str
    agent_id: str
    event_type: str
    timestamp: str
    evidence_id: Optional[str] = None
    finding_id: Optional[str] = None
    payload: Dict[str, Any] = Field(default_factory=dict)
    dedupe_key: Optional[str] = None


class Finding(BaseModel):
    finding_id: str
    investigation_id: str
    agent_id: str
    evidence_id: Optional[str] = None
    title: str
    description: str = ""
    artifact_type: str = "artifact"
    file_path: Optional[str] = None
    timestamp: Optional[str] = None
    sha256: Optional[str] = None
    severity: str = "medium"
    confidence: str = "medium"
    tool: str = "builtin"
    method: str = "deterministic"
    supporting_evidence: List[Any] = Field(default_factory=list)
    mitre: List[str] = Field(default_factory=list)
    classification: str = Classification.SUSPICIOUS_INDICATOR.value
    iocs: List[Dict[str, Any]] = Field(default_factory=list)
    candidate_id: Optional[str] = None
    created_at: str = Field(default_factory=utc_now)


class CandidateSource(BaseModel):
    source_agent: str
    finding_id: Optional[str] = None
    evidence_id: Optional[str] = None
    original_path: Optional[str] = None
    source_refs: List[Any] = Field(default_factory=list)
    timestamp: Optional[str] = None
    added_at: str = Field(default_factory=utc_now)


class MalwareCandidate(BaseModel):
    candidate_id: str
    investigation_id: str
    sha256: str
    filename: str
    original_path: Optional[str] = None
    artifact_type: str = "file"
    description: str = ""
    severity: str = "medium"
    confidence: str = "medium"
    size_bytes: int = 0
    analysis_copy_relpath: str
    status: str = CandidateStatus.PENDING.value
    primary_source: Optional[CandidateSource] = None
    sources: List[CandidateSource] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now)
    updated_at: str = Field(default_factory=utc_now)


class Observable(BaseModel):
    observable_id: str
    investigation_id: str
    source_agent: str
    kind: str
    value: str
    normalized: str
    evidence_id: Optional[str] = None
    finding_id: Optional[str] = None
    candidate_id: Optional[str] = None
    context: Dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now)


class Correlation(BaseModel):
    correlation_id: str
    investigation_id: str
    correlation_type: str
    matched_key: str
    description: str
    finding_ids: List[str] = Field(default_factory=list)
    evidence_ids: List[str] = Field(default_factory=list)
    agents: List[str] = Field(default_factory=list)
    confidence: str = "medium"
    basis: str = "deterministic observable match"
    details: Dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now)


class TimelineEntry(BaseModel):
    timeline_id: str
    investigation_id: str
    timestamp: Optional[str] = None
    timestamp_status: Literal["exact", "inferred", "uncertain", "missing"] = "exact"
    source_agent: str
    title: str
    description: str = ""
    severity: str = "info"
    evidence_id: Optional[str] = None
    finding_id: Optional[str] = None
    candidate_id: Optional[str] = None
    details: Dict[str, Any] = Field(default_factory=dict)
    ai_explanation: Optional[str] = None


# ---------------------------------------------------------------------------
# Groq reasoning output (validated; every conclusion must cite finding IDs)
# ---------------------------------------------------------------------------
class AiHypothesis(BaseModel):
    claim: str
    confidence: Literal["low", "medium", "high"] = "low"
    supporting_finding_ids: List[str] = Field(default_factory=list)
    reasoning: str = ""


class AiMitreMapping(BaseModel):
    technique_id: str
    technique_name: str = ""
    supporting_finding_ids: List[str] = Field(default_factory=list)
    rationale: str = ""


class AiCorrelationExplanation(BaseModel):
    correlation_id: str = ""
    explanation: str
    supporting_finding_ids: List[str] = Field(default_factory=list)


class AiReasoningOutput(BaseModel):
    """Structured output requested from Groq.

    Extra fields are ignored. Citation validation runs after parsing in
    `backend/groq/analyzer.py` (defence in depth).
    """

    executive_summary: str = ""
    confirmed_observations: List[str] = Field(default_factory=list)
    suspicious_indicators: List[str] = Field(default_factory=list)
    hypotheses: List[AiHypothesis] = Field(default_factory=list)
    correlation_explanations: List[AiCorrelationExplanation] = Field(default_factory=list)
    mitre_mappings: List[AiMitreMapping] = Field(default_factory=list)
    recommended_actions: List[str] = Field(default_factory=list)
    next_steps: List[str] = Field(default_factory=list)
    uncertainties: List[str] = Field(default_factory=list)
    confidence_assessment: str = ""
    limitations: List[str] = Field(default_factory=list)

    @field_validator("hypotheses", "mitre_mappings", "correlation_explanations", mode="before")
    @classmethod
    def _coerce_none_lists(cls, value):
        return [] if value is None else value


class AiAnalysisRecord(BaseModel):
    analysis_id: str
    investigation_id: str
    status: Literal["completed", "unavailable", "failed", "disabled"] = "completed"
    provider: str = "groq"
    model: str = ""
    result: Optional[AiReasoningOutput] = None
    raw_keys: List[str] = Field(default_factory=list)
    citations_rejected: int = 0
    citations_dropped: List[str] = Field(default_factory=list)
    error: Optional[str] = None
    cached: bool = False
    prompt_hash: Optional[str] = None
    token_estimate: int = 0
    created_at: str = Field(default_factory=utc_now)
