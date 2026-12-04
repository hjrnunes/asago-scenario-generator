from __future__ import annotations

from asago_scenario_generator.analysis_intake.observability import observation_facts
from asago_scenario_generator.analysis_intake.snapshot import Index
from asago_scenario_generator.analysis_intake.tools import bind_tools

from .conftest import fixture_document


def test_seeded_actions_bind_to_their_tools() -> None:
    index = Index(fixture_document("payments-tools"))
    bindings = bind_tools(index)
    assert bindings
    for action_id, binding in bindings.items():
        seed = index.control_actions[action_id]["seeded_from"]
        assert binding.tool_element == seed
        assert binding.tool == index.tool_elements[seed]["tool"]
        assert binding.in_catalog == (binding.tool in index.tool_specs)


def test_sparse_run_binds_nothing() -> None:
    index = Index(fixture_document("payments-sparse"))
    assert not index.has_tool_catalog
    assert bind_tools(index) == {}


def test_unseeded_actions_are_not_matched_by_name() -> None:
    index = Index(fixture_document("payments-tools"))
    unseeded = [a for a in index.control_actions.values() if a["seeded_from"] is None]
    assert unseeded
    assert not set(bind_tools(index)) & {a["id"] for a in unseeded}


def test_observation_facts_pass_through_verbatim(sparse_index: Index) -> None:
    facts = observation_facts(sparse_index, "LS-1")
    assert facts
    rows = {r["id"]: r for r in sparse_index.observability}
    for fact in facts:
        for assessment in fact["assessments"]:
            source = rows[assessment["id"]]
            for key in (
                "observation_role",
                "completion",
                "residual",
                "evidence_kind",
                "observable",
                "source_outcome",
            ):
                assert assessment[key] == source[key]
