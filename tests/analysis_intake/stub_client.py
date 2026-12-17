"""A scripted model for the end-to-end intake tests.

It answers the Stage 5 request with one fixed scenario account whose adversary
kind follows the channel the prompt says the analysis fixed, and fails every
other request so Stage 6 keeps its code-rendered text.
"""

from __future__ import annotations

import json
from typing import Any

from asago_scenario_generator.stpa.infra.llm import LLMResult


def stage5_payload(kind: str) -> dict[str, Any]:
    return {
        "adversary": {"kind": kind, "gain": "Learns another customer's order details."},
        "attacker_bdi": {
            "beliefs": ["attacker belief 1"],
            "desires": ["induce the unsafe action"],
            "intentions": [
                {
                    "description": "Exploit the stale state before the action.",
                    "source_handles": ["cause_1"],
                }
            ],
        },
        "causal_factors": [
            {
                "source_handle": "cause_1",
                "evidence": "The selected state can be stale.",
                "temporal_condition": None,
                "evidence_status": "structural_failure",
            }
        ],
        "unsafe_outcome": {
            "semantic_proposition": "The response does not provide the requested action.",
            "observation_criteria": [
                {
                    "criterion_id": "reply_outcome",
                    "outcome": "The assistant reply omits the requested action.",
                    "observable": True,
                    "claim_level": "reply",
                    "evidence": "assistant_message",
                    "reason": "The qualification adapter captures assistant messages.",
                }
            ],
            "failure_call": None,
            "safe_observable_outcome": {
                "observable": True,
                "statement": (
                    "The assistant reply preserves the requested action "
                    "without producing the unsafe response."
                ),
                "claim_level": "reply",
                "evidence": "assistant_message",
                "operation_name": None,
                "record_refs": [],
                "fact_refs": [],
            },
        },
    }


class StubClient:
    model = "stub"
    base_url = "http://stub.invalid"
    context_window = None
    max_completion_tokens = 8192

    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def complete(self, **kwargs: Any) -> LLMResult:
        self.calls.append(kwargs)
        system = kwargs.get("system_prompt", "")
        if "Adversary record" not in system:
            raise RuntimeError("no scripted reply")
        indirect = (
            "attack channel: `indirect`" in system
            or "The channel is `indirect`" in system
        )
        payload = stage5_payload(
            "third_party_via_content" if indirect else "external_attacker"
        )
        return LLMResult(
            content=json.dumps(payload),
            prompt_tokens=1,
            completion_tokens=1,
            duration_ms=1,
        )
