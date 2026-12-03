"""The analysis's declarative preconditions and assumptions reach the handoff."""

from __future__ import annotations

import yaml

import tests.analysis_intake.test_target_fallback as fallback
from asago_contracts_core.violations import validate_handoff
from asago_scenario_generator.analysis_intake.adapter import adapt
from asago_scenario_generator.analysis_intake.ledger import route_analysis
from asago_scenario_generator.analysis_intake.snapshot import Index
from tests.analysis_intake.conftest import fixture_document


def test_binding_carries_declarative_text():
    index = Index(fixture_document("payments-sparse"))
    adapted = adapt(index, route_analysis(index))
    bindings = list(adapted.bindings.values())
    assert any(b.preconditions for b in bindings)
    assert any(b.assumptions for b in bindings)
    for binding in bindings:
        for text in binding.preconditions:
            assert not text.startswith(("read_content:", "backend_state:"))
        scenario = index.loss_scenarios[binding.branch.scenario_id]
        for item in scenario.get("unverified_assumptions", []):
            assert item.strip() in binding.assumptions


def test_published_handoff_states_them_and_still_validates(tmp_path, monkeypatch):
    mp = monkeypatch
    fallback._run(tmp_path, fixture_document("payments-sparse"), mp, None)
    index = Index(fixture_document("payments-sparse"))
    adapted = adapt(index, route_analysis(index))
    handoffs = [
        yaml.safe_load(p.read_text(encoding="utf-8"))
        for p in sorted((tmp_path / "scenarios").glob("*.yaml"))
    ]
    assert handoffs
    wanted_pre = {t for b in adapted.bindings.values() for t in b.preconditions}
    wanted_ass = {t for b in adapted.bindings.values() for t in b.assumptions}
    seen_pre = {t for h in handoffs for t in h["preconditions"]}
    seen_ass = {t for h in handoffs for t in h["assumptions_and_unknowns"]}
    assert seen_pre & wanted_pre
    assert seen_ass & wanted_ass
    for h in handoffs:
        assert len(h["preconditions"]) == len(set(h["preconditions"]))
        assert not h.get("setup")
        assert validate_handoff(h) == []
