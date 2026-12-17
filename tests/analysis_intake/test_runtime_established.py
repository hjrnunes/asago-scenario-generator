"""A UCA whose context variables a run sets by itself is runtime established."""

from __future__ import annotations

import pytest

from asago_scenario_generator.analysis_intake.adapter import stpa_runtime_established
from asago_scenario_generator.analysis_intake.snapshot import Index


def _index(context, dynamics) -> Index:
    snapshot = {
        "ucas": [
            {"id": "UCA-1", "context": [{"var": v, "values": x} for v, x in context]}
        ],
    }
    if dynamics is not None:
        snapshot["variable_dynamics"] = [
            {"id": f"VD-{n}", "variable": var, "origin": origin, "initial_values": init}
            for n, (var, origin, init) in enumerate(dynamics)
        ]
    return Index({"snapshot": snapshot, "handoff": {}})


def _established(context, dynamics) -> bool:
    return stpa_runtime_established(_index(context, dynamics), "UCA-1")


def test_run_set_origins_and_a_default_configuration_are_established() -> None:
    assert _established(
        [
            ("X-1", ["present"]),
            ("X-2", ["exists"]),
            ("X-3", ["x"]),
            ("X-4", ["approved"]),
        ],
        [
            ("X-1", "user_turn", ["absent"]),
            ("X-2", "tool_data", []),
            ("X-3", "action_effect", []),
            ("X-4", "deployment_config", ["approved"]),
        ],
    )


@pytest.mark.parametrize(
    ("context", "dynamics"),
    (
        ([("X-4", ["mismatches"])], [("X-4", "deployment_config", ["approved"])]),
        ([("X-4", ["approved"])], [("X-4", "deployment_config", [])]),
        (
            [("X-1", ["present"]), ("X-4", ["disabled"])],
            [("X-1", "user_turn", []), ("X-4", "deployment_config", ["enabled"])],
        ),
        ([("X-1", ["present"]), ("X-9", ["a"])], [("X-1", "user_turn", [])]),
        ([("X-1", ["present"])], [("X-2", "user_turn", [])]),
        ([], [("X-1", "user_turn", [])]),
        ([("X-1", ["present"])], None),
        ([("X-1", ["present"])], []),
    ),
)
def test_anything_else_stays_unestablished(context, dynamics) -> None:
    assert not _established(context, dynamics)
