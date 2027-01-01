"""Groq client and analyzer tests (mocked - no real API key)."""

from __future__ import annotations

from typing import Any, Dict

import pytest

from backend.groq.analyzer import GroqAnalyzer
from backend.groq.client import (
    GroqClient, GroqError, GroqRateLimitError, GroqRequestError,
    GroqResponseError, GroqUnavailableError,
)
from backend.schemas.models import AiReasoningOutput


def _make_env(tmp_path):
    from backend.config import Settings
    from backend.database.db import Database
    s = Settings()
    s.data_dir = tmp_path / "data"
    s.project_root = tmp_path
    s.groq_api_key = None
    s.ensure_dirs()
    db = Database(s.db_path)
    return s, db


# --------------------------------------------------------------------------- #
# client: unavailable without key
# --------------------------------------------------------------------------- #
def test_client_unavailable_without_key(tmp_path, monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    s, db = _make_env(tmp_path)
    client = GroqClient.from_settings(s)
    assert client.available is False
    import asyncio
    with pytest.raises(GroqUnavailableError):
        asyncio.run(client.chat_completion([{"role": "user", "content": "hi"}]))


def test_analyzer_status_unavailable_without_key(tmp_path, monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    s, db = _make_env(tmp_path)
    analyzer = GroqAnalyzer(s, db)
    assert analyzer.client.available is False
    inv_id = db.create_investigation("No-key test", "", "tester")["investigation_id"]
    import asyncio
    rec = asyncio.run(analyzer.analyze(inv_id))
    assert rec["status"] == "unavailable"
    assert "not configured" in rec["error"]


# --------------------------------------------------------------------------- #
# client: mocked transport behavior
# --------------------------------------------------------------------------- #
class _FakeResponse:
    def __init__(self, status_code: int, json_data=None, text="", headers=None):
        self.status_code = status_code
        self._json = json_data or {}
        self.text = text
        self.headers = headers or {}
    def json(self):
        return self._json


class _FakeSession:
    def __init__(self, handler):
        self.handler = handler
    def post(self, url, headers, json, timeout):
        return self.handler(url, headers, json, timeout)


def _client_with_session(handler, **kw):
    client = GroqClient(api_key="test-key", model="test-model", **kw)
    client._session = _FakeSession(handler)
    return client


def test_client_401_raises_unavailable(tmp_path):
    import asyncio
    def handler(url, headers, json, timeout):
        return _FakeResponse(401, text="Invalid API key")
    client = _client_with_session(handler)
    with pytest.raises(GroqUnavailableError):
        asyncio.run(client.chat_completion([{"role": "user", "content": "hi"}]))


def test_client_429_retries_then_raises_rate_limit(tmp_path):
    import asyncio
    calls = {"n": 0}
    def handler(url, headers, json, timeout):
        calls["n"] += 1
        if calls["n"] < 3:
            return _FakeResponse(429, text="rate limited", )
        return _FakeResponse(200, json_data={
            "choices": [{"message": {"content": '{"executive_summary":"ok"}'}}],
            "model": "test-model", "usage": {},
        })
    client = _client_with_session(handler, max_retries=3, min_interval_seconds=0.0)
    res = asyncio.run(client.chat_completion([{"role": "user", "content": "hi"}]))
    assert res.parsed["executive_summary"] == "ok"
    assert calls["n"] == 3


def test_client_413_raises_request_error_no_retry(tmp_path):
    import asyncio
    calls = {"n": 0}
    def handler(url, headers, json, timeout):
        calls["n"] += 1
        return _FakeResponse(413, text="Request entity too large")
    client = _client_with_session(handler, max_retries=3, min_interval_seconds=0.0)
    with pytest.raises(GroqRequestError) as exc:
        asyncio.run(client.chat_completion([{"role": "user", "content": "x" * 50000}]))
    assert exc.value.status_code == 413
    assert calls["n"] == 1  # 413 is not retried


def test_client_invalid_json_raises_response_error(tmp_path):
    import asyncio
    def handler(url, headers, json, timeout):
        return _FakeResponse(200, json_data=None, text="not json at all")
    client = _client_with_session(handler, max_retries=1, min_interval_seconds=0.0)
    with pytest.raises(GroqResponseError):
        asyncio.run(client.chat_completion([{"role": "user", "content": "hi"}]))


def test_client_5xx_retries_then_raises(tmp_path):
    import asyncio
    def handler(url, headers, json, timeout):
        return _FakeResponse(500, text="internal error")
    client = _client_with_session(handler, max_retries=2, min_interval_seconds=0.0)
    with pytest.raises(GroqError):
        asyncio.run(client.chat_completion([{"role": "user", "content": "hi"}]))


# --------------------------------------------------------------------------- #
# analyzer: citation validation drops unknown finding IDs
# --------------------------------------------------------------------------- #
def test_analyzer_drops_hypotheses_with_unknown_citations(tmp_path, monkeypatch):
    s, db = _make_env(tmp_path)
    analyzer = GroqAnalyzer(s, db)
    inv_id = db.create_investigation("Citation test", "", "tester")["investigation_id"]

    # monkeypatch the client to return a canned response citing an unknown ID
    class _FakeClient:
        available = True
        model = "test-model"
        async def chat_completion(self, messages, **kw):
            from backend.groq.client import ChatResult
            return ChatResult(
                content='{"executive_summary":"test","hypotheses":[{"claim":"x","confidence":"high","supporting_finding_ids":["FND-UNKNOWN000000000001"],"reasoning":"r"}],'
                        '"suspicious_indicators":[],"confirmed_observations":[],'
                        '"correlation_explanations":[],"mitre_mappings":[],"recommended_actions":[],'
                        '"next_steps":[],"uncertainties":[],"confidence_assessment":"medium","limitations":[]}',
                parsed={"executive_summary": "test",
                        "hypotheses": [{"claim": "x", "confidence": "high",
                                        "supporting_finding_ids": ["FND-UNKNOWN000000000001"],
                                        "reasoning": "r"}],
                        "suspicious_indicators": [], "confirmed_observations": [],
                        "correlation_explanations": [], "mitre_mappings": [],
                        "recommended_actions": [], "next_steps": [],
                        "uncertainties": [], "confidence_assessment": "medium",
                        "limitations": []},
                model="test-model", usage={}, attempts=1, latency_ms=10,
            )

    analyzer._client = _FakeClient()
    import asyncio
    rec = asyncio.run(analyzer.analyze(inv_id, force=True))
    assert rec["status"] == "completed", rec.get("error")
    output = rec.get("result") or {}
    # hypothesis citing unknown ID should be dropped
    assert output.get("hypotheses") == [], f"unknown-citation hypothesis not dropped: {output.get('hypotheses')}"


def test_analyzer_pydantic_output_model_is_valid():
    out = AiReasoningOutput(
        executive_summary="summary",
        confirmed_observations=["obs 1"],
        suspicious_indicators=["ind 1"],
        hypotheses=[{"claim": "h", "confidence": "medium",
                     "supporting_finding_ids": ["FND-AAAAAAAAAAAA"], "reasoning": "r"}],
        correlation_explanations=[],
        mitre_mappings=[{"technique_id": "T1059", "technique_name": "Command and Scripting Interpreter",
                         "supporting_finding_ids": ["FND-AAAAAAAAAAAA"], "rationale": "r"}],
        recommended_actions=["act 1"], next_steps=["step 1"],
        uncertainties=["u 1"], confidence_assessment="medium", limitations=["l 1"],
    )
    assert out.executive_summary == "summary"
    assert out.mitre_mappings[0].technique_id == "T1059"


# --------------------------------------------------------------------------- #
# context construction is bounded
# --------------------------------------------------------------------------- #
def test_build_context_bounded(tmp_path):
    s, db = _make_env(tmp_path)
    inv_id = db.create_investigation("Bound context", "", "tester")["investigation_id"]
    analyzer = GroqAnalyzer(s, db)
    context, meta = analyzer.build_context(inv_id)
    assert "INVESTIGATION:" in context
    assert len(context) <= s.groq_max_context_chars + 500, "context should be bounded"
    print(f"context chars: {len(context)} (max {s.groq_max_context_chars})")
