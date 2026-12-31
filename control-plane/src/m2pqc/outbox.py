from __future__ import annotations

import threading
import time
import uuid
from typing import Any, Callable

from .errors import ServiceError
from .repository import SQLiteRepository

OutboxHandler = Callable[[dict[str, Any]], Any]


class OutboxWorker:
    """Leased durable-work executor with bounded retries and poison-event handling."""

    def __init__(
        self,
        repository: SQLiteRepository,
        handlers: dict[str, OutboxHandler],
        *,
        owner: str | None = None,
        lease_seconds: float = 60,
        max_attempts: int = 5,
        retry_delay_seconds: float = 1,
    ) -> None:
        self.repository = repository
        self.handlers = handlers
        self.owner = owner or f"worker_{uuid.uuid4().hex}"
        self.lease_seconds = lease_seconds
        self.max_attempts = max_attempts
        self.retry_delay_seconds = retry_delay_seconds

    def run_once(self, limit: int = 10) -> list[dict[str, str]]:
        results: list[dict[str, str]] = []
        events = self.repository.lease_outbox(self.owner, limit, self.lease_seconds)
        for event in events:
            event_id = event["eventId"]
            handler = self.handlers.get(event["eventType"])
            if handler is None:
                state = self.repository.retry_outbox(
                    event_id, self.owner, "OUTBOX_HANDLER_MISSING", event["attempts"], 0,
                )
                results.append({"eventId": event_id, "state": state})
                continue
            try:
                handler(event)
            except ServiceError as exc:
                # A non-retryable failure is moved directly to dead; an uncertain
                # signing operation is handled inside SigningService, not retried here.
                max_attempts = self.max_attempts if exc.retryable else event["attempts"]
                state = self.repository.retry_outbox(
                    event_id, self.owner, exc.code, max_attempts,
                    self.retry_delay_seconds if exc.retryable else 0,
                )
                results.append({"eventId": event_id, "state": state, "code": exc.code})
            except Exception:
                state = self.repository.retry_outbox(
                    event_id, self.owner, "OUTBOX_HANDLER_FAILED",
                    self.max_attempts, self.retry_delay_seconds,
                )
                results.append({"eventId": event_id, "state": state, "code": "OUTBOX_HANDLER_FAILED"})
            else:
                completed = self.repository.complete_outbox(event_id, self.owner)
                results.append({"eventId": event_id, "state": "completed" if completed else "lost"})
        return results

    def run_forever(self, stop: threading.Event, poll_interval: float = 0.5) -> None:
        while not stop.is_set():
            results = self.run_once(limit=10)
            if not results:
                stop.wait(poll_interval)
            else:
                time.sleep(0)
