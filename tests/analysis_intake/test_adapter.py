"""The adapter turns realised branches into the models Stage 5 consumes."""

from __future__ import annotations

from asago_scenario_generator.analysis_intake.adapter import adapt
from asago_scenario_generator.analysis_intake.ledger import route_analysis
from asago_scenario_generator.analysis_intake.snapshot import Index

from .conftest import fixture_document


def _adapted():
    index = Index(fixture_document("payments-sparse"))
    intake = route_analysis(index)
    return index, intake, adapt(index, intake)


def test_every_realised_branch_has_one_threat_and_one_binding() -> None:
    _, intake, adapted = _adapted()
    threats = adapted.threat_set.structural_threats
    assert len(threats) == len(intake.realised) == len(adapted.bindings)
    assert len({t.ica_id for t in threats}) == len(threats)


def test_each_binding_resolves_by_its_ica_id() -> None:
    _, _, adapted = _adapted()
    for threat in adapted.threat_set.structural_threats:
        binding = adapted.binding_for_ica(threat.ica_id)
        assert binding.ica_id == threat.ica_id
        assert binding.channel.channel in {"direct", "indirect"}


def test_each_requirement_is_its_own_constraint_with_an_obligation() -> None:
    _, _, adapted = _adapted()
    constraints = adapted.loss_analysis.security_constraints
    assert constraints
    assert len({c.constraint_id for c in constraints}) == len(constraints)
    hazards = {h.hazard_id for h in adapted.loss_analysis.hazards}
    for constraint in constraints:
        assert set(constraint.related_hazards) <= hazards
