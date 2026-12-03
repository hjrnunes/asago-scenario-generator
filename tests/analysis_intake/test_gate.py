from __future__ import annotations

import pytest

from asago_scenario_generator.analysis_intake.gate import (
    AdequacyRefused,
    check_gate,
    require_gate,
)

from .conftest import fixture_document


def test_adequate_analysis_passes(sparse: dict) -> None:
    assert check_gate(sparse) is None


@pytest.mark.parametrize("name", ["klarna-degraded", "payments-tools"])
def test_no_scenarios_analysis_is_refused(name: str) -> None:
    refusal = check_gate(fixture_document(name))
    assert refusal is not None
    assert refusal.code == "analysis_not_adequate"
    assert refusal.adequacy == "no_scenarios"
    with pytest.raises(AdequacyRefused):
        require_gate(fixture_document(name))


@pytest.mark.parametrize(
    "adequacy",
    ["no_system_under_test", "no_actions_under_test", "process_model_missing"],
)
def test_every_inadequate_value_is_refused(sparse: dict, adequacy: str) -> None:
    sparse["run"]["adequacy"] = adequacy
    refusal = check_gate(sparse)
    assert refusal is not None and refusal.adequacy == adequacy


def test_blocked_handoff_is_refused_even_when_adequate(sparse: dict) -> None:
    sparse["handoff"]["status"] = "blocked"
    refusal = check_gate(sparse)
    assert refusal is not None and refusal.code == "handoff_blocked"


def test_partial_handoff_passes(sparse: dict) -> None:
    sparse["handoff"]["status"] = "partial"
    assert check_gate(sparse) is None
