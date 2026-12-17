"""The OpenAI SDK's HTTP library (httpx or httpx2) must not leak into our code."""

from __future__ import annotations

import openai
import pytest

from asago_scenario_generator.stpa.infra.llm import _client_timeout
from asago_scenario_generator.stpa.infra.provider_record import _rebuild_error


def test_client_timeout_is_accepted_by_the_sdk() -> None:
    timeout = _client_timeout(30.0)

    assert isinstance(timeout, openai.Timeout)
    assert timeout.connect == 10.0
    assert timeout.read == 30.0
    client = openai.OpenAI(
        api_key="test", base_url="http://127.0.0.1:1/v1", timeout=timeout
    )
    assert client.timeout == timeout


def test_client_timeout_bounds_connect_by_the_request_deadline() -> None:
    assert _client_timeout(2.5).connect == 2.5


@pytest.mark.parametrize(
    ("record", "expected"),
    [
        ({"type": "APITimeoutError", "message": "t"}, openai.APITimeoutError),
        ({"type": "APIConnectionError", "message": "c"}, openai.APIConnectionError),
        (
            {"type": "RateLimitError", "message": "slow", "status_code": 429},
            openai.RateLimitError,
        ),
        (
            {"type": "InternalServerError", "message": "boom", "status_code": 503},
            openai.InternalServerError,
        ),
    ],
)
def test_replayed_openai_errors_use_the_sdk_http_types(
    record: dict[str, object], expected: type[BaseException]
) -> None:
    error = _rebuild_error(record)

    assert type(error) is expected
    if isinstance(error, openai.APIStatusError):
        assert error.status_code == record["status_code"]
        assert error.response.request is error.request
