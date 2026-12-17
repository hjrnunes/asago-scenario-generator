"""The retries the model client makes after a transport error or a 429.

A request retries once, after a short fixed delay, when the provider failed
before it answered: an HTTP 5xx status, or a connection error that is not a
timeout.  A request sent with ``rate_limit_backoff`` also retries an HTTP 429
up to ``MAX_RATE_LIMIT_RETRIES`` times, after the numeric ``Retry-After``
header (capped) or, without one, an exponential delay with jitter.  A timeout,
every other 4xx status, and every failure to parse or validate an answer are
never retried.  The SDK client keeps ``max_retries=0``, so each attempt
reaches this code.

Every attempt reaches ``provider-calls.jsonl`` (see ``provider_record``), and
every active :func:`count_transport_retries` scope counts the retry, so call
tallies include it.  The same scopes count the client's service-tier fallback
request (see ``llm``), which follows an HTTP 429 on the configured tier.
"""

from __future__ import annotations

import random
import threading
import time
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from typing import Any, Callable, Iterator, TypeVar

DEFAULT_RETRY_DELAY_SECONDS = 1.0
RETRY_DELAY_SECONDS = DEFAULT_RETRY_DELAY_SECONDS
MAX_RATE_LIMIT_RETRIES = 3
RATE_LIMIT_BASE_DELAY_SECONDS = 2.0
RATE_LIMIT_MAX_DELAY_SECONDS = 60.0
_RATE_LIMIT_JITTER = 0.25
_sleep = time.sleep
_jitter = random.random

_T = TypeVar("_T")


def retryable_failure(error: BaseException) -> dict[str, Any] | None:
    """Describe *error* as ``{"type", "status_code"}`` when it earns the retry."""
    import openai

    if isinstance(error, openai.APITimeoutError):
        return None
    if isinstance(error, openai.APIConnectionError):
        return {"type": type(error).__name__, "status_code": None}
    if isinstance(error, openai.APIStatusError) and 500 <= error.status_code <= 599:
        return {"type": type(error).__name__, "status_code": error.status_code}
    return None


def rate_limit_failure(error: BaseException) -> dict[str, Any] | None:
    """Describe *error* as ``{"type", "status_code"}`` when it is an HTTP 429."""
    import openai

    if isinstance(error, openai.APIStatusError) and error.status_code == 429:
        return {"type": type(error).__name__, "status_code": 429}
    return None


def rate_limit_delay(error: BaseException, retry_number: int) -> float:
    """Seconds to wait before the *retry_number*-th (1-based) 429 retry."""
    header = getattr(getattr(error, "response", None), "headers", None)
    value = header.get("retry-after") if header is not None else None
    try:
        asked = float(value) if value is not None else None
    except ValueError:
        asked = None
    if asked is not None and asked >= 0:
        return min(asked, RATE_LIMIT_MAX_DELAY_SECONDS)
    base = RATE_LIMIT_BASE_DELAY_SECONDS * 2 ** (retry_number - 1)
    return min(
        base * (1 + _RATE_LIMIT_JITTER * _jitter()), RATE_LIMIT_MAX_DELAY_SECONDS
    )


@dataclass
class RetryPlan:
    """The retries one send has left: one transport retry, bounded 429 retries."""

    rate_limit_backoff: bool = False
    transport_retried: bool = False
    rate_limit_retries: int = 0

    def next(self, error: BaseException) -> tuple[dict[str, Any], float] | None:
        """Spend a retry on *error*; return its failure record and delay, or None."""
        failed = retryable_failure(error)
        if failed is not None and not self.transport_retried:
            self.transport_retried = True
            return failed, RETRY_DELAY_SECONDS
        failed = rate_limit_failure(error)
        if (
            failed is not None
            and self.rate_limit_backoff
            and self.rate_limit_retries < MAX_RATE_LIMIT_RETRIES
        ):
            self.rate_limit_retries += 1
            return failed, rate_limit_delay(error, self.rate_limit_retries)
        return None


def pause(seconds: float) -> None:
    """Wait *seconds* between a failed attempt and its retry."""
    _sleep(seconds)


def retry_once(send: Callable[[], _T], *, rate_limit_backoff: bool = False) -> _T:
    """Call *send*; retry a transport error once and, if asked, a 429 with backoff."""
    plan = RetryPlan(rate_limit_backoff)
    while True:
        try:
            return send()
        except Exception as error:
            retry = plan.next(error)
            if retry is None:
                raise
        note_transport_retry()
        pause(retry[1])


@dataclass
class TransportRetryCount:
    """The client's re-sends inside one :func:`count_transport_retries` scope.

    ``count`` is the transport retries; ``fallbacks`` is the service-tier
    fallback requests.
    """

    count: int = 0
    fallbacks: int = 0


_COUNT_LOCK = threading.Lock()
_COUNTS: ContextVar[tuple[TransportRetryCount, ...]] = ContextVar(
    "transport_retry_counts", default=()
)


@contextmanager
def count_transport_retries() -> Iterator[TransportRetryCount]:
    """Count the retries made inside the block; scopes nest and each counts."""
    scope = TransportRetryCount()
    token = _COUNTS.set((*_COUNTS.get(), scope))
    try:
        yield scope
    finally:
        _COUNTS.reset(token)


def note_transport_retry() -> None:
    """Add one retry to every active counting scope."""
    with _COUNT_LOCK:
        for scope in _COUNTS.get():
            scope.count += 1


def note_service_tier_fallback() -> None:
    """Add one service-tier fallback request to every active counting scope."""
    with _COUNT_LOCK:
        for scope in _COUNTS.get():
            scope.fallbacks += 1
