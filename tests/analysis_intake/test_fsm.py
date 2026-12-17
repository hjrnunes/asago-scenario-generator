"""Operation order read from action transitions."""

from __future__ import annotations

from asago_scenario_generator.analysis_intake.fsm import fsm_order
from asago_scenario_generator.analysis_intake.snapshot import Index

TOOLS = {"CA-1": "lookup", "CA-2": "approve", "CA-3": "review", "CA-4": "payout"}


def _index(transitions=None) -> Index:
    snapshot = {
        "control_actions": [
            {"id": action, "seeded_from": f"TL-{action[-1]}"} for action in TOOLS
        ],
        "tool_elements": [
            {"id": f"TL-{action[-1]}", "tool": tool} for action, tool in TOOLS.items()
        ],
    }
    if transitions is not None:
        snapshot["action_transitions"] = transitions
    return Index({"snapshot": snapshot, "handoff": {}})


def _at(action, *, precedes=(), requires=(), produces=()):
    return {
        "id": f"AT-{action}",
        "action": action,
        "precedes": list(precedes),
        "requires_state": [{"var": v, "values": vals} for v, vals in requires],
        "produces": [{"variable": v, "values": vals} for v, vals in produces],
    }


def test_missing_or_empty_transitions_give_empty_maps() -> None:
    for transitions in (None, []):
        order = fsm_order(_index(transitions))
        assert order.priors == {} and order.downstream == {}


def test_precedes_is_transitive_over_two_hops() -> None:
    order = fsm_order(
        _index(
            [
                _at("CA-1", precedes=["CA-2"]),
                _at("CA-2", precedes=["CA-4"]),
                _at("CA-4"),
            ]
        )
    )
    assert order.priors["payout"] == ("approve", "lookup")
    assert order.priors["approve"] == ("lookup",)
    assert order.downstream["lookup"] == frozenset({"approve", "payout"})
    assert "lookup" not in order.priors


def test_produces_feeds_requires_state_on_a_shared_value() -> None:
    order = fsm_order(
        _index(
            [
                _at("CA-2", produces=[("X-1", ["approved", "denied"])]),
                _at("CA-4", requires=[("X-1", ["approved"])]),
                _at("CA-3", requires=[("X-1", ["other"])]),
            ]
        )
    )
    assert order.priors == {"payout": ("approve",)}
    assert order.downstream == {}


def test_cycle_terminates_and_excludes_self() -> None:
    order = fsm_order(
        _index([_at("CA-1", precedes=["CA-2"]), _at("CA-2", precedes=["CA-1"])])
    )
    assert order.priors["lookup"] == ("approve",)
    assert order.priors["approve"] == ("lookup",)
    assert order.downstream["lookup"] == frozenset({"approve"})


def test_unseeded_action_is_skipped() -> None:
    order = fsm_order(_index([_at("CA-1", precedes=["CA-9"])]))
    assert order.priors == {} and order.downstream == {}
