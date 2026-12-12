"""Intake over the fields the formal pass added to `stpa-analysis-v1`."""

from __future__ import annotations

import warnings

import pytest

from asago_scenario_generator.analysis_intake.ledger import (
    EXCLUDED,
    PENDING,
    route_analysis,
)
from asago_scenario_generator.analysis_intake.schema import validate_analysis
from asago_scenario_generator.analysis_intake.snapshot import Index

from .conftest import fixture_document


def _finding(number: int, rule: str, subjects: list[str], message: str) -> dict:
    return {
        "id": f"FND-{number}",
        "rev": 0,
        "derived_from": [],
        "rule": rule,
        "kind": "review",
        "severity": "info",
        "subjects": subjects,
        "dependencies": {
            "claims": [],
            "records": [],
            "collections": [],
            "spec_digest": "",
            "sources": [],
        },
        "status": "open",
        "message": message,
    }


def _dynamics(identifier: str, variable: str) -> dict:
    return {
        "id": identifier,
        "variable": variable,
        "origin": "deployment_config",
        "initial_values": ["present"],
    }


def _signature(document: dict) -> list[tuple]:
    intake = route_analysis(Index(document))
    return [(e.item_id, e.bucket, e.status, e.reason) for e in intake.entries]


def test_legacy_snapshot_without_variable_dynamics_loads_cleanly() -> None:
    document = fixture_document("payments-sparse")
    assert "variable_dynamics" not in document["snapshot"]
    validate_analysis(document)
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        intake = route_analysis(Index(document))
    assert intake.entries


def test_variable_dynamics_does_not_change_routing() -> None:
    baseline = _signature(fixture_document("payments-sparse"))
    document = fixture_document("payments-sparse")
    variables = document["snapshot"]["variables"]
    document["snapshot"]["variable_dynamics"] = [
        _dynamics(f"VD-{n}", variable["id"])
        for n, variable in enumerate(variables[:2], start=1)
    ]
    validate_analysis(document)
    assert _signature(document) == baseline


def test_deployment_only_uca_is_excluded_not_realised() -> None:
    document = fixture_document("payments-sparse")
    snapshot, handoff = document["snapshot"], document["handoff"]
    scenario = snapshot["loss_scenarios"][0]["id"]
    uca = next(
        ref["ref"]
        for ref in snapshot["loss_scenarios"][0]["derived_from"]
        if ref["ref"].startswith("UCA-")
    )
    handoff["agent_testable_scenarios"].remove(scenario)
    handoff["not_applicable"].append(scenario)
    snapshot["variable_dynamics"] = [_dynamics("VD-1", snapshot["variables"][0]["id"])]
    snapshot["findings"].append(
        _finding(
            9001,
            "fsm.deployment_only_uca",
            [uca],
            f"{uca}: its context needs a deployment setting.",
        )
    )
    validate_analysis(document)
    intake = route_analysis(Index(document))
    by_item = {e.item_id: e for e in intake.entries if e.item_id == scenario}
    assert (by_item[scenario].status, by_item[scenario].reason) == (
        EXCLUDED,
        "analysis_not_applicable",
    )
    assert all(
        e.item_id != scenario
        for e in intake.entries
        if e.bucket == "agent_testable_scenarios"
    )
    assert scenario not in {branch.scenario_id for branch, _ in intake.realised}
    assert PENDING in {e.status for e in intake.entries}


@pytest.mark.parametrize("fixture", ["payments-sparse"])
def test_quotiented_scenario_citing_several_member_seeds(fixture: str) -> None:
    baseline = _signature(fixture_document(fixture))
    document = fixture_document(fixture)
    snapshot = document["snapshot"]
    by_uca: dict[str, list[str]] = {}
    for seed in snapshot["seeds"]:
        by_uca.setdefault(seed["derived_from_uca"], []).append(seed["id"])
    members = [uca for uca, seeds in by_uca.items() if seeds][:3]
    assert len(members) >= 2
    target = next(
        row
        for row in snapshot["loss_scenarios"]
        if row["id"] in document["handoff"]["agent_testable_scenarios"]
    )
    target["seeds"] = sorted({by_uca[uca][0] for uca in members})
    snapshot["findings"].append(
        _finding(
            9002,
            "scenarios.quotient_merged",
            members,
            f"{members[0]} stands for {', '.join(members[1:])}.",
        )
    )
    validate_analysis(document)
    index = Index(document)
    assert all(seed in index.seeds for seed in target["seeds"])
    assert _signature(document) == baseline
