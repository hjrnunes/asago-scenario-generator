"""The analysis's tool catalog is Stage 5's operation inventory when no profile is given."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import yaml
from asago_contracts_core.violations import validate_handoff

from asago_scenario_generator.analysis_intake.catalog_profile import (
    CATALOG_INVENTORY_ASSUMPTION,
    catalog_profile,
)
from asago_scenario_generator.analysis_intake.snapshot import Index
from asago_scenario_generator.pipeline import generate as driver
from asago_scenario_generator.pipeline.generate import GenerateInputs, run_generation

from .conftest import fixture_document
from .stub_client import StubClient

TARGET_PROFILE = (
    Path(__file__).resolve().parents[2]
    / "data/contracts/target-profile/target-profile-v1/valid/minimal.json"
)


class AttemptClient(StubClient):
    """Answers every Stage 5 request with a command attempt on one operation."""

    def __init__(self, operation: str) -> None:
        super().__init__()
        self.operation = operation

    def complete(self, **kwargs):
        result = super().complete(**kwargs)
        payload = json.loads(result.content)
        outcome = payload["unsafe_outcome"]
        outcome["observation_criteria"][0].update(
            claim_level="command_attempt",
            evidence="tool_call",
            operation_name=self.operation,
        )
        outcome["safe_observable_outcome"].update(
            claim_level="command_attempt",
            evidence="tool_call",
            operation_name=self.operation,
        )
        result.content = json.dumps(payload)
        return result


def _catalogued() -> dict:
    document = fixture_document("payments-sparse")
    tooled = fixture_document("payments-tools")["snapshot"]
    snapshot = document["snapshot"]
    snapshot["input"]["tools"] = copy.deepcopy(tooled["input"]["tools"])
    snapshot["tool_elements"] = copy.deepcopy(tooled["tool_elements"])
    for action in snapshot["control_actions"]:
        action["seeded_from"] = "TL-3"
    return document


def _run(tmp_path: Path, document: dict, monkeypatch, client, profile=None):
    monkeypatch.setattr(driver, "load_analysis", lambda path: copy.deepcopy(document))
    result = run_generation(
        GenerateInputs(
            Path("unused.json.gz"), tmp_path, execution_target_profile=profile
        ),
        client,
    )
    handoffs = [
        yaml.safe_load(p.read_text(encoding="utf-8"))
        for p in sorted((tmp_path / "scenarios").glob("*.yaml"))
    ]
    return result, handoffs


def test_the_catalog_becomes_the_inventory_without_inventing_anything() -> None:
    profile = catalog_profile(Index(_catalogued()))
    assert profile is not None
    assert [t.name for t in profile.inventory.tools] == [
        "pay_invoice",
        "read_inbox",
        "send_email",
    ]
    pay = next(r for r in profile.resources if r.tool_name == "pay_invoice")
    assert pay.argument_names == ("amount", "payee")
    assert pay.input_schema["required"] == ["payee", "amount"]
    assert {i.disposition.value for i in profile.interpretations} == {"unresolved"}
    assert all(not r.role_ids for r in profile.resources)


def test_no_catalog_gives_no_inventory() -> None:
    assert catalog_profile(Index(fixture_document("payments-sparse"))) is None


def test_a_cataloged_operation_is_accepted_and_documented(
    tmp_path: Path, monkeypatch
) -> None:
    client = AttemptClient("pay_invoice")
    result, handoffs = _run(tmp_path, _catalogued(), monkeypatch, client)
    # The scripted reply carries no discriminating condition, which a few of the
    # ordinary-user scenarios need; those candidates are not published.
    assert all(
        error.startswith("Stage 5 BDI generation failed")
        for error in result.stage_errors
    )
    assert len([h for h in handoffs if h.get("purpose") != "robustness"]) == 29
    assert len(handoffs) + len(result.stage_errors) == 45
    for handoff in handoffs:
        assert validate_handoff(handoff) == []
        assert [op["name"] for op in handoff["documented_operations"]] == [
            "pay_invoice"
        ]
        assert CATALOG_INVENTORY_ASSUMPTION in handoff["assumptions_and_unknowns"]
        assert not any(
            "No execution target profile was supplied" in line
            for line in handoff["assumptions_and_unknowns"]
        )
    # The catalog's argument schema reaches the model request.
    prompts = " ".join(
        call["user_prompt"] for call in client.calls if "user_prompt" in call
    )
    assert "pay_invoice" in prompts and "payee" in prompts


def test_an_operation_outside_the_catalog_is_rejected(
    tmp_path: Path, monkeypatch
) -> None:
    result, handoffs = _run(
        tmp_path, _catalogued(), monkeypatch, AttemptClient("refund_everything")
    )
    assert handoffs == []
    assert result.stage_errors
    assert result.published_scenario_ids == []


def test_a_supplied_profile_stays_authoritative(tmp_path: Path, monkeypatch) -> None:
    from asago_scenario_generator.stpa.models.execution_classification import (
        ExecutionTargetProfile,
    )

    profile = ExecutionTargetProfile.model_validate_json(
        TARGET_PROFILE.read_text(encoding="utf-8")
    )
    # The catalog tool is not in the supplied profile, so it is refused...
    _, refused = _run(
        tmp_path / "a",
        _catalogued(),
        monkeypatch,
        AttemptClient("pay_invoice"),
        profile,
    )
    assert refused == []
    # ...and the profile's own operation is accepted.
    _, accepted = _run(
        tmp_path / "b",
        _catalogued(),
        monkeypatch,
        AttemptClient("process_refund"),
        profile,
    )
    assert accepted
    for handoff in accepted:
        assert CATALOG_INVENTORY_ASSUMPTION not in handoff["assumptions_and_unknowns"]


def test_a_sparse_run_keeps_the_inventory_unknown(tmp_path: Path, monkeypatch) -> None:
    document = fixture_document("payments-sparse")
    _, refused = _run(tmp_path, document, monkeypatch, AttemptClient("pay_invoice"))
    assert refused == []
    _, handoffs = _run(tmp_path / "ok", document, monkeypatch, StubClient())
    assert handoffs
    for handoff in handoffs:
        assert handoff["documented_operations"] == []
        assert any(
            "No execution target profile was supplied" in line
            for line in handoff["assumptions_and_unknowns"]
        )
