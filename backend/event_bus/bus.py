"""Durable event bus backed by the SQLite event log.

Equivalent semantics to Redis Streams for SENTINEL's needs:
- every event is persisted with a monotonically increasing sequence number;
- publishers get idempotent deduplication through optional dedupe keys;
- consumers track a durable per-subscriber offset and can resume after restart;
- in-process condition notifications give low-latency delivery, while a short
  database poll timeout keeps cross-process/new-loop consumers working.

The bus does not require Redis to be installed/operating; the same interface
can be backed by Redis later without touching agents.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence

from backend.database.db import Database
from backend.schemas.models import Event, EventType, utc_now

logger = logging.getLogger(__name__)


class EventBus:
    def __init__(self, db: Database):
        self.db = db
        self._cond: Optional[asyncio.Condition] = None
        self._cond_loop: Optional[asyncio.AbstractEventLoop] = None

    def _condition(self) -> asyncio.Condition:
        loop = asyncio.get_running_loop()
        if self._cond is None or self._cond_loop is not loop:
            self._cond = asyncio.Condition()
            self._cond_loop = loop
        return self._cond

    async def _notify(self) -> None:
        cond = self._condition()
        async with cond:
            cond.notify_all()

    # ------------------------------------------------------------------ #
    # publishing
    # ------------------------------------------------------------------ #
    async def publish(self, investigation_id: str, event_type: str | EventType,
                      agent_id: str, payload: Optional[Dict[str, Any]] = None,
                      evidence_id: Optional[str] = None, finding_id: Optional[str] = None,
                      dedupe_key: Optional[str] = None, event_id: Optional[str] = None,
                      timestamp: Optional[str] = None) -> Dict[str, Any]:
        """Persist and broadcast an event. Returns the stored event dict.

        `seq` and `inserted` are included in the returned dict for callers;
        they are stripped when serializing through Event.
        """
        ev_type = event_type.value if isinstance(event_type, EventType) else str(event_type)
        event = {
            "event_id": event_id or ("EVT-" + uuid.uuid4().hex[:16].upper()),
            "investigation_id": investigation_id,
            "agent_id": agent_id,
            "event_type": ev_type,
            "timestamp": timestamp or utc_now(),
            "evidence_id": evidence_id,
            "finding_id": finding_id,
            "payload": payload or {},
            "dedupe_key": dedupe_key,
        }
        stored, inserted = self.db.append_event(event)
        stored["inserted"] = inserted
        if inserted:
            await self._notify()
        return stored

    # ------------------------------------------------------------------ #
    # reading / waiting
    # ------------------------------------------------------------------ #
    def list_events(self, investigation_id: Optional[str] = None, after_seq: int = 0,
                    event_types: Optional[Sequence[str]] = None, limit: int = 500) -> List[Dict[str, Any]]:
        return self.db.list_events(investigation_id=investigation_id, after_seq=after_seq,
                                   event_types=event_types, limit=limit)

    async def wait_for_events(self, investigation_id: Optional[str], after_seq: int,
                              event_types: Optional[Sequence[str]] = None,
                              timeout: float = 0.25, limit: int = 500) -> List[Dict[str, Any]]:
        """Return persisted events with seq > after_seq, waiting up to timeout."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(0.0, timeout)
        while True:
            events = self.db.list_events(investigation_id=investigation_id, after_seq=after_seq,
                                         event_types=event_types, limit=limit)
            if events:
                return events
            remaining = deadline - loop.time()
            if remaining <= 0:
                return []
            cond = self._condition()
            try:
                async with cond:
                    await asyncio.wait_for(cond.wait(), timeout=min(remaining, 0.25))
            except asyncio.TimeoutError:
                continue

    async def next_event(self, investigation_id: Optional[str], after_seq: int,
                         event_types: Optional[Sequence[str]] = None,
                         timeout: float = 0.25) -> Optional[Dict[str, Any]]:
        events = await self.wait_for_events(investigation_id, after_seq, event_types, timeout, limit=1)
        return events[0] if events else None

    # ------------------------------------------------------------------ #
    # durable consumer subscription
    # ------------------------------------------------------------------ #
    async def subscribe(self, investigation_id: Optional[str], subscriber_id: str,
                        event_types: Optional[Sequence[str]],
                        handler: Callable[[Dict[str, Any]], Awaitable[Any]],
                        stop_event: Optional[asyncio.Event] = None,
                        poll_timeout: float = 0.2,
                        error_handler: Optional[Callable[[Dict[str, Any], Exception], Any]] = None) -> None:
        """Consume matching events from the durable offset for subscriber_id.

        Handler completion advances the durable offset. Handlers must be
        idempotent because a crash between handler completion and offset
        persistence can cause redelivery. Handler exceptions are logged and
        forwarded to error_handler; the consumer keeps running.
        """
        offset = self.db.get_consumer_offset(subscriber_id)
        stop = stop_event or asyncio.Event()
        while not stop.is_set():
            events = await self.wait_for_events(investigation_id, offset, event_types,
                                                timeout=poll_timeout)
            if not events:
                continue
            for ev in events:
                if stop.is_set():
                    return
                try:
                    await handler(ev)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:  # keep the stream alive
                    logger.exception("event handler error for %s: %s", subscriber_id, exc)
                    if error_handler is not None:
                        try:
                            res = error_handler(ev, exc)
                            if asyncio.iscoroutine(res):
                                await res
                        except Exception:
                            logger.exception("error_handler failed")
                offset = ev["seq"]
                self.db.set_consumer_offset(subscriber_id, offset)

    def event_to_model(self, event: Dict[str, Any]) -> Event:
        return Event(
            event_id=event["event_id"],
            seq=event.get("seq"),
            investigation_id=event["investigation_id"],
            agent_id=event["agent_id"],
            event_type=event["event_type"],
            timestamp=event["timestamp"],
            evidence_id=event.get("evidence_id"),
            finding_id=event.get("finding_id"),
            payload=event.get("payload") or {},
            dedupe_key=event.get("dedupe_key"),
        )
