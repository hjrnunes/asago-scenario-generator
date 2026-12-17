"""Shared fixtures for deterministic tests."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def no_transport_retry_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the retry after a transport error from sleeping in tests."""
    from asago_scenario_generator.stpa.infra import transport_retry

    monkeypatch.setattr(transport_retry, "RETRY_DELAY_SECONDS", 0.0)
    monkeypatch.setattr(transport_retry, "RATE_LIMIT_BASE_DELAY_SECONDS", 0.0)


@pytest.fixture
def offline_llm(monkeypatch: pytest.MonkeyPatch) -> None:
    """Configure LLM construction while rejecting any completion attempt."""
    from asago_scenario_generator.stpa.infra.llm import LLMClient

    monkeypatch.setenv("ASAGO_SCENARIO_GENERATOR_MODEL_BASE_URL", "http://127.0.0.1:9")

    def _unexpected_completion(*args, **kwargs):
        pytest.fail("Unexpected live LLM call from deterministic test")

    monkeypatch.setattr(LLMClient, "complete", _unexpected_completion)
