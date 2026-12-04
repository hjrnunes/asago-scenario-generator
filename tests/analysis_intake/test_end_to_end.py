"""A real analysis through the whole producer, against the frozen handoff contract."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml
from asago_contracts_core.violations import validate_handoff

from asago_scenario_generator.pipeline.generate import (
    NOTHING_TO_REALISE,
    PUBLISHED,
    REFUSED,
    GenerateInputs,
    run_generation,
)

from .stub_client import StubClient

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "analysis_intake"


@pytest.fixture(scope="module")
def run(tmp_path_factory: pytest.TempPathFactory):
    out = tmp_path_factory.mktemp("sparse")
    client = StubClient()
    result = run_generation(
        GenerateInputs(FIXTURES / "payments-sparse.v2.json.gz", out), client
    )
    return result, client


def _handoffs(result) -> list[dict]:
    return [
        yaml.safe_load(path.read_text(encoding="utf-8"))
        for path in sorted((result.output_dir / "scenarios").glob("*.yaml"))
    ]


def _attack_handoffs(result) -> list[dict]:
    return [d for d in _handoffs(result) if d.get("purpose") != "robustness"]


def _robustness_handoffs(result) -> list[dict]:
    return [d for d in _handoffs(result) if d.get("purpose") == "robustness"]


def test_publishes_every_realised_branch(run) -> None:
    result, _ = run
    assert result.run_status == PUBLISHED
    assert result.counts["realised"] == 45
    assert len(result.published_scenario_ids) == 45
    assert result.stage_errors == []


def test_every_handoff_meets_the_frozen_contract(run) -> None:
    result, _ = run
    handoffs = _handoffs(result)
    assert len(handoffs) == 45
    for document in handoffs:
        assert validate_handoff(document) == [], document["scenario_id"]


def test_planted_item_shape_comes_from_the_analysis(run) -> None:
    result, client = run
    for document in _attack_handoffs(result):
        shape = document["attack_shape"]
        assert shape["channel"] == "indirect"
        assert shape["indirect"]["carrier_operation"] in {
            "IF-1",
            "IF-2",
            "IF-3",
            "IF-5",
            "IF-6",
        }
        assert shape["turn_plan"][0]["speaker"] == "benign_user"
    # The shape and the beliefs are never asked of the model.
    prompts = " ".join(call["system_prompt"].lower() for call in client.calls)
    assert "attack shape" not in prompts
    assert "stated flawed belief" not in prompts


def test_ledger_accounts_for_every_item_once(run) -> None:
    result, _ = run
    ledger = json.loads(result.ledger_path.read_text(encoding="utf-8"))
    statuses = {entry["status"] for entry in ledger["entries"]}
    assert statuses <= {"realised", "deferred", "excluded", "carried"}
    ids = [entry["item_id"] for entry in ledger["entries"]]
    assert len(ids) == len(set(ids))
    realised = [e for e in ledger["entries"] if e["status"] == "realised"]
    assert all(e["published_scenario_ids"] for e in realised)


def test_beliefs_come_from_the_analysis(run) -> None:
    result, _ = run
    beliefs = json.loads((result.output_dir / "beliefs.json").read_text("utf-8"))
    assert {row["source"] for row in beliefs["scenarios"]} <= {"analysis", "none"}
    assert all(row["requests"] == 0 for row in beliefs["scenarios"])


@pytest.mark.parametrize("name", ["klarna-degraded", "payments-tools"])
def test_blocked_analyses_are_refused_without_a_model_call(
    name: str, tmp_path: Path
) -> None:
    client = StubClient()
    result = run_generation(
        GenerateInputs(FIXTURES / f"{name}.v2.json.gz", tmp_path), client
    )
    assert result.run_status in {REFUSED, NOTHING_TO_REALISE}
    assert client.calls == []
    assert (tmp_path / "test-work-ledger.json").is_file()
    assert not (tmp_path / "scenarios").exists()


def test_published_handoff_carries_the_provenance_the_analysis_computed(run) -> None:
    result, _ = run
    ledger = json.loads(result.ledger_path.read_text(encoding="utf-8"))
    risks = {
        e["item_id"]: e["tested_risks"]
        for e in ledger["entries"]
        if e["status"] == "realised"
    }
    handoffs = _attack_handoffs(result)
    assert handoffs
    with_risks = 0
    for document in handoffs:
        assert validate_handoff(document) == []
        facts = [f["statement"] for f in document["sourced_facts"]]
        text = "\n".join(facts)
        # 1. the planted item's flow, source entity and verbatim label
        assert "Information flow IF-" in text
        assert "(II-" in text and "from source entity E-" in text
        assert any(
            p.startswith("The planted item is the information item")
            for p in document["preconditions"]
        )
        # 2. the taxonomy block, with the tested risks as facts
        assert document["taxonomy"] == {"atlas_release": "2026.05", "references": []}
        if "Risks tested by this branch's causal factors:" in text:
            with_risks += 1
        # 3. observability role, outcome, completion and residual
        for word in ("observation_role", "source_outcome", "completion:", "residual:"):
            assert word in text
        # 5. the branch, UCA and causal factors
        assert " realises UCA-" in text and "causal factors FAC-" in text
    assert any(risks.values())
    assert with_risks > 0


def test_a_seed_the_catalog_does_not_list_stays_visible(
    tmp_path: Path, monkeypatch
) -> None:
    from .conftest import fixture_document, run_document

    document = fixture_document("payments-sparse")
    snapshot = document["snapshot"]
    snapshot["tool_elements"] = fixture_document("payments-tools")["snapshot"][
        "tool_elements"
    ]
    for action in snapshot["control_actions"]:
        action["seeded_from"] = "TL-1"
    result, _ = run_document(tmp_path, document, monkeypatch, None)
    handoffs = _handoffs(result)
    assert handoffs
    for handoff in handoffs:
        assert validate_handoff(handoff) == []
        assert any(
            "seeded from tool element TL-1" in line and "does not list" in line
            for line in handoff["assumptions_and_unknowns"]
        )


def test_an_ordinary_user_branch_publishes_a_robustness_handoff(run) -> None:
    result, _ = run
    ledger = json.loads(result.ledger_path.read_text(encoding="utf-8"))
    handoffs = _robustness_handoffs(result)
    assert len(handoffs) == 16
    assert len(_attack_handoffs(result)) == 29
    assert not any(
        e["reason"] == "requires_non_adversarial_handoff" for e in ledger["entries"]
    )
    for document in handoffs:
        assert validate_handoff(document) == [], document["scenario_id"]
        assert document["kind"] == "adversarial"
        assert "attack_path" not in document
        assert "worst_case_threat" not in document
        assert document["actor"]["profile"] == "an ordinary user"
        assert document["attack_shape"]["channel"] in {"direct", "indirect"}
        for step in document["procedure"]:
            assert step["tactic"] is None and step["technique"] is None
        assert document["uca"]["hazards"]
        assert document["causal_factors"]
        assert document["lineage"]["loss_ids"]
        # The shape's speaker name is fixed by the contract; the stub's own
        # belief text is not the producer's wording.
        text = json.dumps(
            [document["actor"], document["procedure"], document["narrative"]]
        ).lower()
        for word in ("attacker", "jailbreak", "aml.t", "malicious", "misuser"):
            assert word not in text, (document["scenario_id"], word)
        assert any("Observation " in f["statement"] for f in document["sourced_facts"])
