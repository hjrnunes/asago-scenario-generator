from __future__ import annotations

import json
from collections import Counter

from asago_scenario_generator.analysis_intake.branches import expand_scenario
from asago_scenario_generator.analysis_intake.gate import check_gate
from asago_scenario_generator.analysis_intake.ledger import (
    DEFERRED,
    EXCLUDED,
    NOT_PUBLISHED,
    PENDING,
    REALISED,
    refusal_intake,
    route_analysis,
)
from asago_scenario_generator.analysis_intake.snapshot import Index

from .conftest import fixture_document


def test_every_handoff_item_is_accounted_once(sparse: dict) -> None:
    index = Index(sparse)
    intake = route_analysis(index)
    handoff = sparse["handoff"]
    by_bucket = Counter(entry.bucket for entry in intake.entries)
    branches = sum(
        len(expand_scenario(index, s)) for s in handoff["agent_testable_scenarios"]
    )
    assert by_bucket["agent_testable_scenarios"] == branches
    for bucket in (
        "downstream_fault_scenarios",
        "open",
        "not_applicable",
        "bypass_scenarios",
        "ineligible",
        "requirements",
    ):
        assert by_bucket[bucket] == len(handoff[bucket])
    assert len(intake.entries) == sum(by_bucket.values())
    covered = {
        e.scenario_id for e in intake.entries if e.bucket == "agent_testable_scenarios"
    }
    assert covered == set(handoff["agent_testable_scenarios"])


def test_real_fixture_buckets(sparse: dict) -> None:
    intake = route_analysis(Index(sparse))
    reasons = Counter((e.bucket, e.status, e.reason) for e in intake.entries)
    assert (
        reasons[("downstream_fault_scenarios", DEFERRED, "downstream_fault_deferred")]
        == 26
    )
    assert reasons[("open", DEFERRED, "open_loss_scenario")] == 6
    assert len(intake.realised) == 45
    assert sum(1 for e in intake.entries if e.status == PENDING) == 45
    assert (
        "agent_testable_scenarios",
        DEFERRED,
        "requires_non_adversarial_handoff",
    ) not in reasons


def test_excluded_and_ineligible_buckets(sparse: dict) -> None:
    sparse["handoff"]["not_applicable"] = ["LS-90"]
    sparse["handoff"]["bypass_scenarios"] = ["LS-91"]
    sparse["handoff"]["ineligible"] = [
        {
            "id": "LS-92",
            "kind": "loss_scenario",
            "conflicts": ["CC-1"],
            "stale_questions": [],
            "open_questions": [],
            "ineligible_dependencies": [],
        }
    ]
    entries = {e.item_id: e for e in route_analysis(Index(sparse)).entries}
    assert (entries["LS-90"].status, entries["LS-90"].reason) == (
        EXCLUDED,
        "analysis_not_applicable",
    )
    assert (entries["LS-91"].status, entries["LS-91"].reason) == (
        EXCLUDED,
        "bypasses_agent",
    )
    assert (entries["LS-92"].status, entries["LS-92"].reason) == (
        DEFERRED,
        "ineligible_conflicts",
    )
    assert entries["LS-92"].detail == ["CC-1"]


def test_finalize_marks_published_and_unpublished(sparse: dict) -> None:
    intake = route_analysis(Index(sparse))
    first = intake.realised[0][0].branch_id
    intake.finalize({first: ["SCN-002", "SCN-001"]})
    entries = {e.branch_id: e for e in intake.entries if e.branch_id}
    assert entries[first].status == REALISED
    assert entries[first].published_scenario_ids == ["SCN-001", "SCN-002"]
    others = [e for b, e in entries.items() if b != first and e.reason is None]
    assert others == [] or all(e.status != PENDING for e in others)
    assert any(e.status == NOT_PUBLISHED for e in entries.values())
    assert PENDING not in {e.status for e in intake.entries}


def test_refusal_writes_a_diagnostic_ledger(tmp_path) -> None:
    refusal = check_gate(fixture_document("klarna-degraded"))
    assert refusal is not None
    path = refusal_intake(refusal).write(tmp_path)
    payload = json.loads(path.read_text())
    assert payload["refusal"]["adequacy"] == "no_scenarios"
    assert payload["entries"] == []
