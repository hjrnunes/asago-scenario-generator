"""Per-request provider record and replay for the STPA pipeline.

``calls.jsonl`` is the call-site log: it holds the lifecycle and usage of each
call, and names the records here that the call sent (``sequence`` and
``request_sha256``) instead of copying their text.  This module records one
level lower, at the single transport seam in ``LLMClient``, so a run keeps
every request exactly as sent and every provider response exactly as
returned.  The same seam can serve those responses back, which makes a
recorded run replayable without a model endpoint.

Record format (one JSON object per line of ``provider-calls.jsonl``)::

    {
      "kind": "provider-call-record-v1",
      "sequence": 7,
      "identity": {"stage": ..., "step": ..., "slot_id": ...,
                   "scenario_id": ..., "attempt_number": 1},
      "request": {"api": ..., "model": ..., "messages": [...],
                  "parameters": {...}},
      "request_sha256": "...",
      "outcome": "response" | "error",
      "response": {"id", "model", "finish_reason", "usage", "body"} | null,
      "error": {"type", "message", "status_code", "provider_failure",
                "rejection_sha256"} | null,     # the digest on an HTTP 400 only
      "local_rejection": {"type", "message"} | null,
      "timestamp": "...", "duration_ms": 123,
      "retry_of": {"type", "status_code"},     # only on a transport retry
      "source": "replay" | "live" | "refused"  # only in a replay-fill run
    }

``source`` appears only when a run fills a replay with live requests (see
:class:`ReplayFill`): ``replay`` marks a response served from the recording,
``live`` a request sent through the client, and ``refused`` a request the
live-request budget stopped before it left the machine.  Records without the
key read as before, so older recordings and strict replays are unchanged.

After a transport error (HTTP 5xx or a non-timeout connection error) the
client retries once.  The failed attempt and the retry are two records with the
same identity and request digest; the retry's record carries ``retry_of``, the
error class and status of the attempt it retries.  Other records have no
``retry_of`` key, so recordings made before the retry existed read unchanged.

The error of an HTTP 400 carries ``rejection_sha256`` (see
:func:`rejection_digest`): the SHA-256 of the error's full text before
redaction and truncation, or ``null`` when that text names a size limit.  The
text itself is recorded only as the redacted ``message``.  A replay records the
value its recording holds, and an error recorded before the key existed
replays without it.

The error's ``provider_failure`` records whether the live failure was a
provider or transport failure (see :func:`is_provider_failure`), not an
answer that could not be read.  A replay raises the rebuilt error with that
category, so callers decide on a re-ask as the live run did.  An error
recorded before the key existed is classified by its recorded type.  A
malformed response body the SDK could not decode replays as a
``json.JSONDecodeError``.

The request holds only per-call arguments.  The endpoint, credential, and
connection headers belong to the SDK client, never to a request, and the
recorder drops any parameter that names one.
"""

from __future__ import annotations

import functools
import hashlib
import importlib
import json
import re
import threading
import time
from collections import Counter, defaultdict, deque
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, cast

from pydantic import BaseModel

from asago_scenario_generator.stpa.infra.call_log import (
    ERROR_DETAIL_LIMIT,
    CallLog,
    _safe_error,
    jsonl_lines,
)
from asago_scenario_generator.stpa.infra.transport_retry import (
    RetryPlan,
    note_transport_retry,
    pause,
)

RECORD_FILENAME = "provider-calls.jsonl"
RECORD_KIND = "provider-call-record-v1"
# Error text that names a size limit: a context length or window, tokens, or a
# maximum length.  Such an HTTP 400 answers the request's size, not its form.
SIZE_LIMIT_TEXT = re.compile(
    r"\bcontext (?:length|window)\b|\btokens?\b|\bmaximum length\b", re.IGNORECASE
)
# The error record key of an HTTP 400's rejection digest.
REJECTION_FIELD = "rejection_sha256"
# The error record key of whether the live error was a provider failure.
PROVIDER_FAILURE_FIELD = "provider_failure"
# The attribute a replayed HTTP 400 keeps its recorded rejection digest in,
# and its values for a live error and for a record without the key.
_REPLAYED_REJECTION = "replayed_rejection_sha256"
_LIVE = object()
_NOT_RECORDED = object()

_CONNECTION_PARAMETERS = frozenset(
    {
        "base_url",
        "api_key",
        "extra_headers",
        "headers",
        "default_headers",
        "authorization",
    }
)


class ReplayMissError(RuntimeError):
    """A request has no recorded response."""


class ReplayedProviderError(RuntimeError):
    """A recorded provider failure, raised again during replay."""

    def __init__(self, error_type: str, message: str, status_code: Any = None) -> None:
        super().__init__(message)
        self.recorded_type = error_type
        self.status_code = status_code


class ReplayedJSONDecodeError(json.JSONDecodeError):
    """A recorded undecodable response body, raised again during replay."""

    def __init__(self, message: str) -> None:
        super().__init__(message, "", 0)
        self.args = (message,)
        self.recorded_type = "JSONDecodeError"


# Set on a replayed error: the provider-failure category the live error had.
_PROVIDER_FAILURE = "_asago_provider_failure"


def _provider_failure_types() -> tuple[type[BaseException], ...]:
    import openai

    return (
        openai.APIConnectionError,
        openai.APIStatusError,
        TimeoutError,
        ConnectionError,
    )


def is_provider_failure(error: BaseException | None) -> bool:
    """Tell whether *error* is a provider or transport failure, not a bad reply.

    These are the errors raised when no usable reply arrived: a timeout, any
    HTTP status error (a 4xx, or a 5xx the transport retry did not clear), or
    a connection error, from the SDK or as a built-in exception.  A replayed
    error carries the category its live error was recorded with.
    """
    if error is None:
        return False
    recorded = getattr(error, _PROVIDER_FAILURE, None)
    if isinstance(recorded, bool):
        return recorded
    return isinstance(error, _provider_failure_types())


def _named_provider_failure(name: str) -> bool:
    """Classify a recorded error by its class name, for a record with no category."""
    import openai

    candidate = getattr(openai, name, None) or _BUILTIN_TRANSPORT_ERRORS.get(name)
    return isinstance(candidate, type) and issubclass(
        candidate, _provider_failure_types()
    )


class ReplayIncompleteError(RuntimeError):
    """A replayed run sent requests that the record does not contain."""


class LiveRequestBudgetError(RuntimeError):
    """A replay-fill run needed more live requests than its budget allows."""


@dataclass(frozen=True)
class ReplayFill:
    """Send requests the recording lacks live, within a request budget.

    *max_live_requests* counts every request that leaves the machine, a
    transport retry included.  Requests whose identity stage is in
    *live_stages* go live even when the recording holds them; those recorded
    responses stay unused.
    """

    max_live_requests: int
    live_stages: frozenset[str] = frozenset()


@dataclass(frozen=True)
class CallIdentity:
    """Pipeline-level identity of the call that issues a provider request."""

    stage: str
    step: str
    slot_id: str | None = None
    scenario_id: str | None = None
    attempt_number: int = 1

    def as_record(self) -> dict[str, Any]:
        return asdict(self)


_IDENTITY: ContextVar[CallIdentity | None] = ContextVar(
    "provider_call_identity", default=None
)


@contextmanager
def call_identity(identity: CallIdentity) -> Iterator[None]:
    """Attribute provider requests sent inside the block to *identity*."""
    token = _IDENTITY.set(identity)
    try:
        yield
    finally:
        _IDENTITY.reset(token)


def _request_value(value: Any) -> Any:
    """Convert one request argument to canonical JSON-compatible data."""
    if isinstance(value, type) and issubclass(value, BaseModel):
        return {
            "pydantic_model": value.__name__,
            "json_schema": value.model_json_schema(),
        }
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, Mapping):
        return {str(key): _request_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_request_value(item) for item in value]
    return _scalar_request_value(value)


def _scalar_request_value(value: Any) -> Any:
    """Keep JSON scalars and stringify anything else."""
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def canonical_request(api: str, request: Mapping[str, Any]) -> dict[str, Any]:
    """Build the replayable request: model, messages, and every other control."""
    parameters = {
        key: _request_value(value)
        for key, value in request.items()
        if key not in {"model", "messages"} and key not in _CONNECTION_PARAMETERS
    }
    return {
        "api": api,
        "model": request.get("model"),
        "messages": _request_value(request.get("messages", [])),
        "parameters": parameters,
    }


def request_digest(request: Mapping[str, Any]) -> str:
    """Return the SHA-256 of the canonical JSON form of *request*."""
    payload = json.dumps(
        request, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _plain(value: Any) -> Any:
    """Return a JSON-compatible copy, stringifying anything unserializable."""
    return json.loads(json.dumps(value, default=str))


def _response_body(response: Any) -> Any:
    """Serialize a provider response without dropping provider-specific fields."""
    dump = getattr(response, "model_dump", None)
    if isinstance(response, BaseModel) and callable(dump):
        return _plain(dump(mode="json"))
    choices = getattr(response, "choices", None) or []
    first = choices[0] if choices else None
    message = getattr(first, "message", None)
    return _plain(
        {
            "id": getattr(response, "id", None),
            "model": getattr(response, "model", None),
            "choices": [
                {
                    "finish_reason": getattr(first, "finish_reason", None),
                    "message": {"content": getattr(message, "content", None)},
                }
            ]
            if first is not None
            else [],
            "usage": getattr(response, "usage", None),
        }
    )


def _response_record(response: Any) -> dict[str, Any]:
    body = _response_body(response)
    choices = body.get("choices") if isinstance(body, dict) else None
    first = choices[0] if isinstance(choices, list) and choices else {}
    return {
        "id": body.get("id") if isinstance(body, dict) else None,
        "model": body.get("model") if isinstance(body, dict) else None,
        "finish_reason": first.get("finish_reason")
        if isinstance(first, dict)
        else None,
        "usage": body.get("usage") if isinstance(body, dict) else None,
        "body": body,
    }


def _error_record(error: BaseException) -> dict[str, Any]:
    record = {
        "type": getattr(error, "recorded_type", type(error).__name__),
        "message": _safe_error(str(error)),
        "status_code": getattr(error, "status_code", None),
    }
    if record["status_code"] == 400:
        replayed = getattr(error, _REPLAYED_REJECTION, _LIVE)
        if replayed is _LIVE:
            record[REJECTION_FIELD] = _text_rejection_digest(str(error))
        elif replayed is not _NOT_RECORDED:
            record[REJECTION_FIELD] = replayed
    return record


def _text_rejection_digest(text: str) -> str | None:
    """Digest an HTTP 400's full error text, or ``None`` if it names a size limit."""
    if SIZE_LIMIT_TEXT.search(text):
        return None
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def rejection_digest(error: BaseException) -> str | None:
    """Identify an HTTP 400 by the SHA-256 of its full error text.

    Two live 400s share a digest exactly when their full, unredacted texts are
    equal; for an SDK error the text holds the reply body.  Text that names a
    size limit (:data:`SIZE_LIMIT_TEXT`), decided on that full text, gives
    ``None``.  A replayed 400 gives the value its record holds, so a replay
    decides as the live run did.  One recorded before the record held the
    value gives the digest of its recorded ``message``, unless that message
    is not the full text: one redacted or cut at the recorded length gives
    ``None``, as does one that names a size limit.
    """
    replayed = getattr(error, _REPLAYED_REJECTION, _LIVE)
    if replayed is _LIVE:
        return _text_rejection_digest(str(error))
    if replayed is _NOT_RECORDED:
        text = str(error)
        if "[redacted" in text or len(text) >= ERROR_DETAIL_LIMIT:
            return None
        return _text_rejection_digest(text)
    return cast(str | None, replayed)


@dataclass
class _Attempt:
    """One provider request awaiting its final outcome."""

    sequence: int
    identity: CallIdentity | None
    request: dict[str, Any]
    digest: str
    timestamp: str
    started_ns: int
    duration_ms: int = 0
    response: dict[str, Any] | None = None
    error: dict[str, Any] | None = None
    local_rejection: dict[str, Any] | None = None
    retry_of: dict[str, Any] | None = None
    source: str | None = None

    def as_record(self) -> dict[str, Any]:
        record = {
            "kind": RECORD_KIND,
            "sequence": self.sequence,
            "identity": self.identity.as_record() if self.identity else None,
            "request": self.request,
            "request_sha256": self.digest,
            "outcome": "error" if self.error is not None else "response",
            "response": self.response,
            "error": self.error,
            "local_rejection": self.local_rejection,
            "timestamp": self.timestamp,
            "duration_ms": self.duration_ms,
        }
        if self.retry_of is not None:
            record["retry_of"] = self.retry_of
        if self.source is not None:
            record["source"] = self.source
        return record


def _replay_key(identity: Mapping[str, Any] | None, digest: str) -> str:
    return json.dumps([identity, digest], sort_keys=True)


_BUILTIN_TRANSPORT_ERRORS: dict[str, type[Exception]] = {
    cls.__name__: cls
    for cls in (
        TimeoutError,
        ConnectionError,
        ConnectionRefusedError,
        ConnectionResetError,
        ConnectionAbortedError,
        OSError,
        RuntimeError,
        ValueError,
    )
}


@functools.lru_cache(maxsize=1)
def _sdk_http() -> Any:
    """Return the HTTP library module the installed ``openai`` SDK is built on.

    openai 2.x uses ``httpx`` and openai 3.x uses ``httpx2``; its errors only
    accept that library's Request and Response. The SDK's public default client
    is a subclass of the library's client, so a request it builds names the module.
    """
    import openai

    with openai.DefaultHttpxClient() as client:
        request = client.build_request("GET", "https://replay.invalid/")
    return importlib.import_module(type(request).__module__.split(".")[0])


def _rebuild_error(error: Mapping[str, Any]) -> BaseException:
    """Recreate a recorded provider failure as the class the live call raised.

    Call sites branch on the exception class (the service-tier fallback only
    retries ``openai.RateLimitError`` with HTTP 429) and log its class name, so
    a replay must raise the same class with the same message and status.  A
    class this module cannot rebuild replays as :class:`ReplayedProviderError`.
    """
    import openai

    name, message = str(error["type"]), str(error["message"])
    status_code = error.get("status_code")
    request = _sdk_http().Request("POST", "https://replay.invalid/v1/chat/completions")
    candidate = getattr(openai, name, None)
    try:
        rebuilt = _rebuild_openai_error(candidate, message, status_code, request)
        if rebuilt is None:
            rebuilt = _rebuild_builtin_error(name, message, status_code)
    except Exception:  # noqa: BLE001 - fall back to the generic replayed error
        rebuilt = None
    if rebuilt is None:
        rebuilt = ReplayedProviderError(name, message, status_code)
    category = error.get(PROVIDER_FAILURE_FIELD)
    setattr(
        rebuilt,
        _PROVIDER_FAILURE,
        category if isinstance(category, bool) else _named_provider_failure(name),
    )
    if status_code == 400:
        setattr(rebuilt, _REPLAYED_REJECTION, error.get(REJECTION_FIELD, _NOT_RECORDED))
    return rebuilt


def _rebuild_openai_error(
    candidate: Any, message: str, status_code: Any, request: Any
) -> BaseException | None:
    """Rebuild an ``openai`` error class, or ``None`` when its shape does not fit."""
    import openai

    if not (isinstance(candidate, type) and issubclass(candidate, openai.APIError)):
        return None
    if issubclass(candidate, openai.APITimeoutError):
        return candidate(request=request)
    if issubclass(candidate, openai.APIConnectionError):
        return candidate(message=message, request=request)
    if issubclass(candidate, openai.APIStatusError) and status_code is not None:
        return candidate(
            message,
            response=_sdk_http().Response(int(status_code), request=request),
            body=None,
        )
    return None


def _rebuild_builtin_error(
    name: str, message: str, status_code: Any
) -> BaseException | None:
    """Rebuild a built-in error that round-trips its message exactly."""
    if name == "JSONDecodeError" and status_code is None:
        return ReplayedJSONDecodeError(message)
    candidate = _BUILTIN_TRANSPORT_ERRORS.get(name)
    if candidate is None or status_code is not None:
        return None
    rebuilt = candidate(message)
    return rebuilt if str(rebuilt) == message else None


class ProviderCallReplayer:
    """Serve recorded responses by call identity and request digest.

    Byte-identical requests are common (parallel workers asking the same
    question for different scenarios), and their recorded responses differ.
    Keying on identity as well as digest gives each caller its own response
    whatever order threads arrive in; requests that share both are served in
    recorded sequence order.
    """

    def __init__(self, directory: Path) -> None:
        path = Path(directory) / RECORD_FILENAME
        records = [
            json.loads(line) for line in jsonl_lines(path.read_text(encoding="utf-8"))
        ]
        records.sort(key=lambda record: record["sequence"])
        self.directory = Path(directory)
        self._pending: dict[str, deque[dict[str, Any]]] = defaultdict(deque)
        for record in records:
            key = _replay_key(record.get("identity"), record["request_sha256"])
            self._pending[key].append(record)
        self.stages = frozenset(
            record["identity"]["stage"] for record in records if record.get("identity")
        )
        self._lock = threading.Lock()
        self.unmatched: list[dict[str, Any]] = []

    def take(self, digest: str, identity: CallIdentity | None) -> dict[str, Any] | None:
        """Remove and return the next record for this request, or ``None``."""
        identity_record = identity.as_record() if identity else None
        with self._lock:
            queue = self._pending.get(_replay_key(identity_record, digest))
            return queue.popleft() if queue else None

    @staticmethod
    def play(record: Mapping[str, Any]) -> Any:
        """Return the recorded response, or raise the recorded error."""
        if record["outcome"] == "error":
            raise _rebuild_error(record["error"])
        from openai.types.chat import ChatCompletion

        return ChatCompletion.model_validate(record["response"]["body"])

    def serve(self, digest: str, identity: CallIdentity | None) -> Any:
        """Return the recorded response for *digest* or raise the recorded error."""
        record = self.take(digest, identity)
        if record is None:
            identity_record = identity.as_record() if identity else None
            with self._lock:
                self.unmatched.append(
                    {"request_sha256": digest, "identity": identity_record}
                )
            raise ReplayMissError(
                f"no recorded response for request {digest} issued by {identity_record}"
            )
        return self.play(record)

    def retry_recorded(
        self,
        digest: str,
        identity: CallIdentity | None,
        failed: Mapping[str, Any],
    ) -> bool:
        """Report whether the next record for this request retries *failed*.

        A recording made before the retry existed holds a transport error with
        no retry after it; replay must surface that error as the run did.
        """
        identity_record = identity.as_record() if identity else None
        with self._lock:
            queue = self._pending.get(_replay_key(identity_record, digest))
            return bool(queue) and queue[0].get("retry_of") == dict(failed)

    def unused(self) -> list[dict[str, Any]]:
        """Return recorded requests the replay never sent."""
        with self._lock:
            return [
                {
                    "sequence": record["sequence"],
                    "request_sha256": record["request_sha256"],
                    "identity": record["identity"],
                }
                for queue in self._pending.values()
                for record in queue
            ]


_UNATTRIBUTED = "unattributed"


class _FillLedger:
    """Counts the requests of one replay-fill run; safe across worker threads."""

    def __init__(self, policy: ReplayFill) -> None:
        self.policy = policy
        self._lock = threading.Lock()
        self._served = 0
        self._refused = 0
        self._live_by_stage: Counter[str] = Counter()

    def count_served(self) -> None:
        with self._lock:
            self._served += 1

    def reserve_live(self, stage: str | None) -> bool:
        """Claim one live request for *stage*; refuse it once the budget is spent."""
        with self._lock:
            if sum(self._live_by_stage.values()) >= self.policy.max_live_requests:
                self._refused += 1
                return False
            self._live_by_stage[stage or _UNATTRIBUTED] += 1
            return True

    @property
    def refused(self) -> int:
        with self._lock:
            return self._refused

    def summary(self, replayer: ProviderCallReplayer) -> dict[str, Any]:
        with self._lock:
            live = dict(sorted(self._live_by_stage.items()))
            return {
                "mode": "fill",
                "replay_source": str(replayer.directory),
                "live_stages": sorted(self.policy.live_stages),
                "max_live_requests": self.policy.max_live_requests,
                "served_requests": self._served,
                "live_requests": sum(live.values()),
                "live_requests_by_stage": live,
                "unused_recorded_responses": len(replayer.unused()),
                "refused_requests": self._refused,
            }


class ProviderCallSession:
    """Records every provider exchange and optionally serves them from a record.

    With *fill*, a request the record lacks (or whose stage *fill* forces live)
    is sent through ``send`` instead of ending the run in a replay miss.
    """

    def __init__(
        self,
        *,
        record_dir: Path | None,
        replayer: ProviderCallReplayer | None = None,
        fill: ReplayFill | None = None,
    ) -> None:
        self.record_dir = Path(record_dir) if record_dir is not None else None
        self.replayer = replayer
        self.call_log = CallLog()
        self._ledger = _FillLedger(fill) if fill is not None else None
        self._lock = threading.Lock()
        self._local = threading.local()
        self._sequence = self._existing_records()

    @property
    def replay_only(self) -> bool:
        """Whether every request is served from the record (no endpoint needed)."""
        return self.replayer is not None and self._ledger is None

    @property
    def budget_refusals(self) -> int:
        return self._ledger.refused if self._ledger is not None else 0

    def fill_summary(self) -> dict[str, Any] | None:
        """Describe a replay-fill run's requests, or ``None`` outside fill mode."""
        if self._ledger is None or self.replayer is None:
            return None
        return self._ledger.summary(self.replayer)

    def _existing_records(self) -> int:
        if self.record_dir is None:
            return 0
        path = self.record_dir / RECORD_FILENAME
        if not path.exists():
            return 0
        with path.open(encoding="utf-8") as handle:
            return sum(1 for line in handle if line.strip())

    def _next_sequence(self) -> int:
        with self._lock:
            self._sequence += 1
            return self._sequence

    def _write(self, attempt: _Attempt) -> None:
        if self.record_dir is None:
            return
        line = json.dumps(attempt.as_record(), ensure_ascii=False) + "\n"
        with self._lock:
            self.record_dir.mkdir(parents=True, exist_ok=True)
            with (self.record_dir / RECORD_FILENAME).open(
                "a", encoding="utf-8"
            ) as handle:
                handle.write(line)

    @contextmanager
    def scope(self) -> Iterator[None]:
        """Hold requests until the caller finishes locally validating the response.

        A response that the client later rejects (length stop, schema failure)
        is recorded with the rejection, because the request still happened.
        """
        pending: list[_Attempt] = []
        self._local.pending = pending
        self._local.scope_requests = []
        try:
            yield
        except Exception as error:
            if pending and pending[-1].error is None:
                pending[-1].local_rejection = _error_record(error)
            raise
        finally:
            self._local.pending = None
            for attempt in pending:
                self._write(attempt)
            self._local.scope_requests = [
                {"sequence": attempt.sequence, "request_sha256": attempt.digest}
                for attempt in pending
                if self.record_dir is not None
            ]

    def scope_requests(self) -> list[dict[str, Any]]:
        """Return the records this thread's latest scope wrote.

        Each is the ``sequence`` and ``request_sha256`` of one record, in the
        order sent; a call log entry names them to join its records.  A
        session without a record directory writes none.
        """
        return list(getattr(self._local, "scope_requests", None) or ())

    def exchange_with_retry(
        self,
        *,
        api: str,
        request: Mapping[str, Any],
        send: Callable[[], Any],
        rate_limit_backoff: bool = False,
    ) -> Any:
        """Perform a request; retry a transport error once and, if asked, a 429.

        Each attempt is its own record, and a retry's record names the
        failure it retries.  A replay retries only when the record holds that
        retry, so it neither pauses nor requests more than the run did.
        """
        plan = RetryPlan(rate_limit_backoff)
        retry_of: dict[str, Any] | None = None
        while True:
            try:
                return self.exchange(
                    api=api, request=request, send=send, retry_of=retry_of
                )
            except Exception as error:
                retry = plan.next(error)
                if retry is None or not self._retry_wanted(api, request, retry[0]):
                    raise
            retry_of = retry[0]
            note_transport_retry()
            if self._local.went_live:
                pause(retry[1])

    def _retry_wanted(
        self, api: str, request: Mapping[str, Any], failed: Mapping[str, Any]
    ) -> bool:
        if self.replayer is None or self._local.went_live:
            return True
        digest = request_digest(canonical_request(api, request))
        return self.replayer.retry_recorded(digest, _IDENTITY.get(), failed)

    def exchange(
        self,
        *,
        api: str,
        request: Mapping[str, Any],
        send: Callable[[], Any],
        retry_of: dict[str, Any] | None = None,
    ) -> Any:
        """Perform one provider request through record and, if set, replay."""
        canonical = canonical_request(api, request)
        attempt = _Attempt(
            sequence=self._next_sequence(),
            identity=_IDENTITY.get(),
            request=canonical,
            digest=request_digest(canonical),
            timestamp=datetime.now(timezone.utc).isoformat(),
            started_ns=time.perf_counter_ns(),
            retry_of=retry_of,
        )
        pending = getattr(self._local, "pending", None)
        if pending is not None:
            pending.append(attempt)
        try:
            response = self._dispatch(attempt, send)
        except Exception as error:
            attempt.error = {
                **_error_record(error),
                PROVIDER_FAILURE_FIELD: is_provider_failure(error),
            }
            raise
        else:
            attempt.response = _response_record(response)
            return response
        finally:
            attempt.duration_ms = (time.perf_counter_ns() - attempt.started_ns) // (
                1_000_000
            )
            if pending is None:
                self._write(attempt)

    def _dispatch(self, attempt: _Attempt, send: Callable[[], Any]) -> Any:
        """Serve the attempt from the record or send it, as the session is set."""
        self._local.went_live = self.replayer is None
        if self.replayer is None:
            return send()
        if self._ledger is None:
            return self.replayer.serve(attempt.digest, attempt.identity)
        return self._fill(self.replayer, self._ledger, attempt, send)

    def _fill(
        self,
        replayer: ProviderCallReplayer,
        ledger: _FillLedger,
        attempt: _Attempt,
        send: Callable[[], Any],
    ) -> Any:
        """Serve a recorded response, or send the request live within the budget."""
        stage = attempt.identity.stage if attempt.identity else None
        record = None
        if stage not in ledger.policy.live_stages:
            record = replayer.take(attempt.digest, attempt.identity)
        if record is not None:
            attempt.source = "replay"
            ledger.count_served()
            return replayer.play(record)
        if not ledger.reserve_live(stage):
            attempt.source = "refused"
            raise LiveRequestBudgetError(
                f"the budget of {ledger.policy.max_live_requests} live request(s) "
                f"is spent; request {attempt.digest} was not sent"
            )
        attempt.source = "live"
        self._local.went_live = True
        return send()


def provider_requests_of(client: Any) -> list[dict[str, Any]]:
    """Return the records the latest scope of *client*'s session sent, if any."""
    session = getattr(client, "session", None)
    if not isinstance(session, ProviderCallSession):
        return []
    return session.scope_requests()


@contextmanager
def provider_call_session(
    *,
    record_dir: Path | None,
    replay_dir: Path | None = None,
    fill: ReplayFill | None = None,
) -> Iterator[ProviderCallSession]:
    """Record provider requests into *record_dir*; serve them from *replay_dir*.

    The caller hands the yielded session to every ``LLMClient`` that should
    record through it; concurrent worker threads of those clients share one
    sequence.
    A replay that sent a request the record lacks raises
    :class:`ReplayIncompleteError` on clean exit, because call sites catch and
    log provider errors and would otherwise hide the miss.

    With *fill*, a request the record lacks goes live instead, and the budget
    replaces that error: a run that needed a live request beyond
    ``max_live_requests`` raises :class:`LiveRequestBudgetError` on clean exit
    for the same reason.
    """
    replayer = _open_replayer(record_dir, replay_dir, fill)
    session = ProviderCallSession(record_dir=record_dir, replayer=replayer, fill=fill)
    yield session
    _raise_if_incomplete(session, replayer, fill)


def _open_replayer(
    record_dir: Path | None, replay_dir: Path | None, fill: ReplayFill | None
) -> ProviderCallReplayer | None:
    """Load the record to replay, after rejecting a configuration that cannot work."""
    if (
        replay_dir is not None
        and record_dir is not None
        and Path(replay_dir).resolve() == Path(record_dir).resolve()
    ):
        raise ValueError("replay directory must differ from the record directory")
    replayer = (
        ProviderCallReplayer(Path(replay_dir)) if replay_dir is not None else None
    )
    if fill is not None:
        _check_fill(fill, replayer)
    return replayer


def _raise_if_incomplete(
    session: ProviderCallSession,
    replayer: ProviderCallReplayer | None,
    fill: ReplayFill | None,
) -> None:
    """Raise on clean exit when the run missed the record or spent its budget."""
    if replayer is not None and replayer.unmatched:
        raise ReplayIncompleteError(
            f"{len(replayer.unmatched)} request(s) had no recorded response: "
            f"{replayer.unmatched[:3]}"
        )
    if fill is not None and session.budget_refusals:
        raise LiveRequestBudgetError(
            f"{session.budget_refusals} request(s) needed a live request beyond "
            f"the budget of {fill.max_live_requests}"
        )


def _check_fill(fill: ReplayFill, replayer: ProviderCallReplayer | None) -> None:
    """Reject a fill configuration that cannot work before any request is made."""
    if replayer is None:
        raise ValueError("replay fill needs a replay directory")
    if fill.max_live_requests < 0:
        raise ValueError("the live request budget must be non-negative")
    unknown = sorted(fill.live_stages - replayer.stages)
    if unknown:
        raise ValueError(
            f"no recorded request has identity stage {unknown}; "
            f"recorded stages: {sorted(replayer.stages)}"
        )
