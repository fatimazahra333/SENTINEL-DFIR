"""Minimal, dependency-light Groq (OpenAI-compatible) chat client.

Only used by the reasoning layer; the deterministic forensic pipeline never
depends on it. Handles authentication, timeouts, HTTP 429 rate limits with
Retry-After, transient 5xx errors, request-size (413) failures and JSON-mode
responses. All network I/O happens in a worker thread with a hard timeout.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

import requests

logger = logging.getLogger(__name__)


class GroqError(Exception):
    """Base class for Groq client errors."""


class GroqUnavailableError(GroqError):
    """No API key configured or authentication/authorization failed."""


class GroqRateLimitError(GroqError):
    """HTTP 429 persisted after all retries."""


class GroqRequestError(GroqError):
    """Non-retryable request error (bad request, payload too large, ...)."""

    def __init__(self, message: str, status_code: Optional[int] = None, body: str = ""):
        super().__init__(message)
        self.status_code = status_code
        self.body = body


class GroqResponseError(GroqError):
    """The API responded but the content was missing or not valid JSON."""


@dataclass
class ChatResult:
    content: str
    parsed: Optional[Dict[str, Any]]
    model: str
    usage: Dict[str, Any] = field(default_factory=dict)
    attempts: int = 1
    latency_ms: int = 0


class GroqClient:
    def __init__(self, api_key: Optional[str] = None, model: Optional[str] = None,
                 base_url: Optional[str] = None, timeout: float = 45.0, max_retries: int = 3,
                 min_interval_seconds: float = 1.0, session: Optional[requests.Session] = None):
        self._explicit_key = api_key
        self.model = model or os.environ.get("GROQ_MODEL") or "llama-3.3-70b-versatile"
        self.base_url = (base_url or os.environ.get("GROQ_BASE_URL") or "https://api.groq.com/openai/v1").rstrip("/")
        self.timeout = float(timeout)
        self.max_retries = max(0, int(max_retries))
        self.min_interval_seconds = max(0.0, float(min_interval_seconds))
        self._session = session
        self._last_call = 0.0
        self._lock: Optional[asyncio.Lock] = None
        self._lock_loop: Optional[asyncio.AbstractEventLoop] = None

    @classmethod
    def from_settings(cls, settings: Any) -> "GroqClient":
        return cls(
            api_key=settings.groq_api_key or os.environ.get("GROQ_API_KEY") or None,
            model=settings.groq_model,
            base_url=settings.groq_base_url,
            timeout=settings.groq_timeout_seconds,
            max_retries=settings.groq_max_retries,
            min_interval_seconds=settings.groq_min_interval_seconds,
        )

    @property
    def api_key(self) -> Optional[str]:
        return self._explicit_key or os.environ.get("GROQ_API_KEY") or None

    @property
    def available(self) -> bool:
        return bool(self.api_key)

    def _get_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        if self._lock is None or self._lock_loop is not loop:
            self._lock = asyncio.Lock()
            self._lock_loop = loop
        return self._lock

    async def _throttle(self) -> None:
        if self.min_interval_seconds <= 0:
            return
        lock = self._get_lock()
        async with lock:
            now = time.monotonic()
            wait = self.min_interval_seconds - (now - self._last_call)
            if wait > 0:
                await asyncio.sleep(wait)
            self._last_call = time.monotonic()

    def _post_sync(self, payload: Dict[str, Any], api_key: str) -> requests.Response:
        headers = {"Authorization": f"Bearer {api_key}", "Content-Type": "application/json",
                   "User-Agent": "SENTINEL-DFIR/1.0"}
        sess = self._session or requests
        return sess.post(f"{self.base_url}/chat/completions", headers=headers, json=payload,
                         timeout=(min(10.0, self.timeout), self.timeout))

    async def chat_completion(self, messages: List[Dict[str, str]], *,
                              temperature: float = 0.1, max_tokens: int = 1800,
                              json_mode: bool = True, model: Optional[str] = None) -> ChatResult:
        api_key = self.api_key
        if not api_key:
            raise GroqUnavailableError("GROQ_API_KEY is not configured")
        model_name = model or self.model
        payload: Dict[str, Any] = {
            "model": model_name, "messages": messages, "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if json_mode:
            payload["response_format"] = {"type": "json_object"}

        last_error: Optional[Exception] = None
        started = time.monotonic()
        for attempt in range(1, self.max_retries + 2):
            await self._throttle()
            try:
                resp = await asyncio.wait_for(asyncio.to_thread(self._post_sync, payload, api_key),
                                              timeout=self.timeout + 5.0)
            except asyncio.TimeoutError as exc:
                last_error = GroqError(f"Groq request timed out after {self.timeout:.0f}s")
                logger.warning("Groq request timeout (attempt %d)", attempt)
                await self._sleep_backoff(attempt)
                continue
            except requests.Timeout as exc:
                last_error = GroqError(f"Groq request timed out after {self.timeout:.0f}s")
                logger.warning("Groq timeout (attempt %d)", attempt)
                await self._sleep_backoff(attempt)
                continue
            except requests.RequestException as exc:
                last_error = GroqError(f"Groq connection error: {type(exc).__name__}: {str(exc)[:200]}")
                logger.warning("Groq connection error (attempt %d): %s", attempt, exc)
                await self._sleep_backoff(attempt)
                continue

            status = resp.status_code
            if status == 200:
                try:
                    data = resp.json()
                except ValueError as exc:
                    raise GroqResponseError(f"Groq returned non-JSON HTTP body: {str(exc)[:120]}") from exc
                choices = data.get("choices") or []
                content = ""
                if choices and isinstance(choices[0], dict):
                    content = str((choices[0].get("message") or {}).get("content") or "")
                if not content.strip():
                    raise GroqResponseError("Groq response contained no message content")
                parsed: Optional[Dict[str, Any]] = None
                if json_mode:
                    try:
                        parsed = _parse_json_content(content)
                    except ValueError as exc:
                        raise GroqResponseError(f"Groq content was not valid JSON: {str(exc)[:160]}") from exc
                return ChatResult(content=content, parsed=parsed, model=str(data.get("model") or model_name),
                                  usage=data.get("usage") or {}, attempts=attempt,
                                  latency_ms=int((time.monotonic() - started) * 1000))

            body_text = (resp.text or "")[:600]
            if status == 401 or status == 403:
                raise GroqUnavailableError(f"Groq rejected the API key (HTTP {status}): {body_text[:200]}")
            if status == 429:
                retry_after = _retry_after_seconds(resp.headers.get("Retry-After"))
                last_error = GroqRateLimitError(f"Groq rate limit reached (HTTP 429): {body_text[:200]}")
                if attempt <= self.max_retries:
                    wait = retry_after if retry_after is not None else min(20.0, 1.5 * (2 ** (attempt - 1)))
                    wait = min(30.0, max(0.5, wait))
                    logger.warning("Groq rate limited; waiting %.1fs (attempt %d)", wait, attempt)
                    await asyncio.sleep(wait)
                    continue
                raise last_error
            if status in (413,) or (status == 400 and "too large" in body_text.lower()) or status == 422:
                raise GroqRequestError(f"Groq rejected the request as invalid/too large (HTTP {status}): {body_text[:240]}",
                                       status_code=status, body=body_text)
            if status >= 500 or status == 408:
                last_error = GroqError(f"Groq server error (HTTP {status}): {body_text[:200]}")
                logger.warning("Groq server error %s (attempt %d)", status, attempt)
                await self._sleep_backoff(attempt)
                continue
            raise GroqRequestError(f"Groq request failed (HTTP {status}): {body_text[:240]}",
                                   status_code=status, body=body_text)
        assert last_error is not None
        raise last_error

    async def _sleep_backoff(self, attempt: int) -> None:
        if attempt <= self.max_retries:
            await asyncio.sleep(min(8.0, 0.75 * (2 ** (attempt - 1))))


def _retry_after_seconds(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    try:
        return float(value)
    except ValueError:
        pass
    try:
        from email.utils import parsedate_to_datetime
        import datetime as _dt
        dt = parsedate_to_datetime(value)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        return max(0.0, (dt - _dt.datetime.now(_dt.timezone.utc)).total_seconds())
    except Exception:
        return None


def _parse_json_content(content: str) -> Dict[str, Any]:
    text = content.strip()
    if text.startswith("```"):
        # tolerate fenced JSON even though response_format=json_object was requested
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
        text = text.strip()
    try:
        obj = json.loads(text)
    except ValueError:
        start = text.find("{")
        end = text.rfind("}")
        if start == -1 or end <= start:
            raise ValueError("no JSON object found in content")
        obj = json.loads(text[start:end + 1])
    if not isinstance(obj, dict):
        raise ValueError("JSON content is not an object")
    return obj
