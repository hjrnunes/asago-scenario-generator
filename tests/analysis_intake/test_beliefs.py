from __future__ import annotations

from types import SimpleNamespace

from asago_scenario_generator.analysis_intake.projection import apply_projected_beliefs
from asago_scenario_generator.stpa.models.causal_factor import (
    CausalFactor,
    CausalFactorKind,
)

from asago_scenario_generator.analysis_intake.beliefs import (
    StatedBelief,
    project_branch_beliefs,
    project_factor_belief,
)
from asago_scenario_generator.analysis_intake.branches import expand_scenario
from asago_scenario_generator.analysis_intake.snapshot import Index


def test_inadequate_context_knowledge_states_the_belief(sparse_index: Index) -> None:
    (branch,) = expand_scenario(sparse_index, "LS-15")
    stated = [
        s for s in project_branch_beliefs(sparse_index, branch) if s.status == "stated"
    ]
    assert stated
    belief = stated[0]
    assert belief.variable_ids == ("X-1",)
    assert belief.variable_names == (
        "supplier identity and invoice authenticity status",
    )
    assert belief.holders and belief.belief_ids
    reasons = {
        row["reason"]
        for row in sparse_index.context_knowledge
        if row["id"] in belief.assessments
    }
    assert set(belief.statements) == reasons  # verbatim from the records


def test_decision_rule_factors_state_no_belief(sparse_index: Index) -> None:
    (branch,) = expand_scenario(sparse_index, "LS-9")
    by_part = {
        f: sparse_index.causal_factors[f]["decision_part"] for f in branch.factor_ids
    }
    rule = next(f for f, part in by_part.items() if part == "control_algorithm")
    result = project_factor_belief(sparse_index, "LS-9", rule)
    assert (result.status, result.reason) == ("none", "decision_part_control_algorithm")
    assert result.variable_ids == ()


def test_other_inputs_factor_states_no_belief(sparse: dict) -> None:
    sparse["snapshot"]["causal_factors"][0]["decision_part"] = "other_inputs"
    index = Index(sparse)
    factor = sparse["snapshot"]["causal_factors"][0]["id"]
    scenario = next(
        s["id"]
        for s in sparse["snapshot"]["loss_scenarios"]
        if factor in s["requires"] + [x for g in s["alternatives"] for x in g]
    )
    result = project_factor_belief(index, scenario, factor)
    assert (result.status, result.reason) == ("none", "decision_part_other_inputs")


def test_no_inadequate_record_states_nothing_cleanly(sparse: dict) -> None:
    for row in sparse["snapshot"]["context_knowledge"]:
        row["verdict"] = "adequate"
    index = Index(sparse)
    (branch,) = expand_scenario(index, "LS-15")
    for item in project_branch_beliefs(index, branch):
        assert item.status == "none"
        assert item.reason in {
            "no_inadequate_context_knowledge",
            "decision_part_control_algorithm",
            "decision_part_other_inputs",
            "decision_part_controller_mode",
            "decision_part_responsibility",
        }


def test_snapshot_context_knowledge_is_the_only_source(sparse: dict) -> None:
    sparse["snapshot"]["context_knowledge"] = []
    index = Index(sparse)
    (branch,) = expand_scenario(index, "LS-15")
    assert all(s.status == "none" for s in project_branch_beliefs(index, branch))


class _Spec:
    def __init__(self, factors):
        self.scenario_id = "SCN-001"
        self.threat_source = SimpleNamespace(ica_id="ICA-1")
        self.causal_factors = factors

    def model_copy(self, update):
        copy = _Spec(update.get("causal_factors", self.causal_factors))
        return copy


def _stated(factor_id: str, variable: str, statement: str) -> StatedBelief:
    return StatedBelief(
        factor_id,
        "stated",
        None,
        (variable,),
        (f"name of {variable}",),
        (),
        (),
        (),
        (statement,),
    )


def _factor(source_id: str) -> CausalFactor:
    return CausalFactor(
        kind=CausalFactorKind.process_model_flaw,
        source_id=source_id,
        description="the belief is wrong",
    )


def test_every_stated_belief_is_kept_across_factors() -> None:
    adapted = SimpleNamespace(
        pm_variable={"PM-1-1": "X-1", "PM-1-2": "X-2"},
        bindings={
            "ICA-1": SimpleNamespace(
                beliefs=(
                    _stated("FAC-1", "X-1", "the supplier is genuine"),
                    _stated("FAC-2", "X-2", "the owner approved"),
                )
            )
        },
    )
    spec = _Spec([_factor("PM-1-1"), _factor("PM-1-2")])
    (projected,), payload = apply_projected_beliefs([spec], adapted)
    first, second = projected.causal_factors
    assert first.flawed_belief == "the supplier is genuine"
    assert first.process_model_variable.pm_id == "PM-1-1"
    assert second.flawed_belief == "the owner approved"
    assert second.process_model_variable.pm_id == "PM-1-2"
    carried = payload["scenarios"][0]["carried"]
    assert [c["analysis_factors"] for c in carried] == [["FAC-1"], ["FAC-2"]]


def test_an_unmatched_factor_takes_the_unclaimed_beliefs_without_dropping_any() -> None:
    adapted = SimpleNamespace(
        pm_variable={"PM-1-1": "X-1", "PM-1-2": "X-2"},
        bindings={
            "ICA-1": SimpleNamespace(
                beliefs=(
                    _stated("FAC-1", "X-1", "the supplier is genuine"),
                    _stated("FAC-2", "X-2", "the owner approved"),
                    _stated("FAC-3", "X-2", "the list is current"),
                )
            )
        },
    )
    spec = _Spec([_factor("PM-1-1"), _factor("PM-9-9")])
    (projected,), _ = apply_projected_beliefs([spec], adapted)
    first, other = projected.causal_factors
    assert first.flawed_belief == "the supplier is genuine"
    assert other.flawed_belief == "the owner approved the list is current"
