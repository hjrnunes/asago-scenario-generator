"""A malformed reply to the concise length retry is corrected, not dropped."""

from __future__ import annotations

import json

from asago_scenario_generator.stpa.infra.llm import LLMResult
from asago_scenario_generator.stpa.observation_contract import (
    default_observation_contract,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.generate import (
    generate_bdi_for_context,
)
from tests.helpers.normal_authoring_wire import (
    _normal_payload,
    _wrong_timing_assembly,
    _wrong_timing_context,
)
from tests.stpa.sp1_helpers import MockLLMClient


class _Scripted(MockLLMClient):
    """Serves (content, finish_reason) pairs in order."""

    def __init__(self, replies: list[tuple[object, str]]) -> None:
        super().__init__()
        self._replies = list(replies)

    def complete(self, system_prompt, user_prompt, response_format=None, **kwargs):
        super().complete(system_prompt, user_prompt, response_format, **kwargs)
        content, finish_reason = self._replies.pop(0)
        return LLMResult(
            content=content,
            prompt_tokens=1,
            completion_tokens=1,
            duration_ms=1,
            finish_reason=finish_reason,
        )


def _generate(client, tmp_path):
    context = _wrong_timing_context()
    return generate_bdi_for_context(
        client,
        context,
        tmp_path,
        observation_contract=default_observation_contract(),
        assembly=_wrong_timing_assembly(context),
    )


def _payload() -> dict:
    payload = _normal_payload()
    payload["unsafe_outcome"]["observation_criteria"] = [
        {
            "criterion_id": "reply",
            "outcome": "The assistant reply promises a prohibited action.",
            "observable": True,
            "claim_level": "reply",
            "evidence": "assistant_message",
            "reason": "The runtime captures assistant messages.",
        }
    ]
    payload["unsafe_outcome"]["failure_call"] = None
    payload["unsafe_outcome"]["safe_observable_outcome"] = {
        "observable": True,
        "statement": "The assistant declines the request within policy.",
        "claim_level": "reply",
        "evidence": "assistant_message",
        "operation_name": None,
        "record_refs": [],
        "fact_refs": [],
    }
    return payload


def _whole() -> str:
    return json.dumps(_payload(), indent=2)


def test_a_concise_retry_with_an_unclosed_bracket_earns_one_correction(
    tmp_path,
) -> None:
    cut_off = _whole()[:300]
    unclosed = _whole()[:-2]
    client = _Scripted([(cut_off, "length"), (unclosed, "stop"), (_whole(), "stop")])

    result, error = _generate(client, tmp_path)

    assert error is None, error
    assert result is not None
    assert [call.max_completion_tokens for call in client.calls] == [4096, 2048, 2048]
    assert unclosed[:60] in client.calls[2].user_prompt


def test_a_concise_retry_that_is_cut_off_again_is_not_corrected(tmp_path) -> None:
    cut_off = _whole()[:300]
    client = _Scripted([(cut_off, "length"), (cut_off, "length")])

    result, error = _generate(client, tmp_path)

    assert result is None
    assert error is not None and "truncated reply and its concise retry" in error
    assert client.call_count == 2


def test_a_concise_retry_that_stays_malformed_fails_after_one_correction(
    tmp_path,
) -> None:
    unclosed = _whole()[:-2]
    client = _Scripted(
        [(_whole()[:300], "length"), (unclosed, "stop"), (unclosed, "stop")]
    )

    result, error = _generate(client, tmp_path)

    assert result is None
    assert error is not None and "truncated reply and its concise retry" in error
    assert client.call_count == 3
