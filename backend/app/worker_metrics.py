"""Low-cardinality counters scoped to an explicit worker batch."""

from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Event
from typing import Literal

Outcome = Literal[
    "claimed",
    "completed",
    "retry_scheduled",
    "terminal_failure",
    "provider_failure",
    "provider_rate_limited",
    "lease_lost",
]
_batch: ContextVar[Counter[str] | None] = ContextVar("worker_batch_counters", default=None)
_stop: ContextVar[Event | None] = ContextVar("worker_batch_stop", default=None)


@contextmanager
def batch_counters(stop: Event | None = None):
    counts: Counter[str] = Counter()
    token = _batch.set(counts)
    signal = _stop.set(stop)
    try:
        yield counts
    finally:
        _batch.reset(token)
        _stop.reset(signal)


def stop_requested() -> bool:
    flag = _stop.get()
    return flag is not None and flag.is_set()


def record(outcome: Outcome) -> None:
    counts = _batch.get()
    if counts is not None:
        counts[outcome] += 1
