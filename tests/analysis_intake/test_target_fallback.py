"""The narrow target-realization fallback: only for a sparse analysis with a profile."""

from __future__ import annotations

import copy
import importlib
import json
import re
from pathlib import Path

import pytest
import yaml

from asago_scenario_generator.analysis_intake.snapshot import Index
from asago_scenario_generator.analysis_intake.target_fallback import (
    FALLBACK_FILENAME,
    fallback_applies,
)
from asago_scenario_generator.pipeline import generate as driver
from asago_scenario_generator.pipeline.generate import GenerateInputs, run_generation
from asago_scenario_generator.stpa.infra.llm import LLMResult
from asago_scenario_generator.stpa.models.execution_classification import (
    ExecutionTargetProfile,
)
from asago_scenario_generator.stpa.target_realization import provider

from .conftest import fixture_document
from .stub_client import StubClient

ROOT = Path(__file__).resolve().parents[2]
PROFILE = ROOT / "data/contracts/target-profile/target-profile-v1/valid/minimal.json"
OPERATION = {
    "resource_id": "mcp:fixture-target:process_refund",
    "operation_id": "process_refund",
}


def _profile() -> ExecutionTargetProfile:
    value = ExecutionTargetProfile.model_validate(
        json.loads(PROFILE.read_text(encoding="utf-8"))
    )
    value.assert_integrity()
    return value


class MappingClient(StubClient):
    """Answers the mapping and verification requests as well as Stage 5."""

    def __init__(self) -> None:
        super().__init__()
        self.mapping_calls = 0
        self.verify_calls = 0

    def complete(self, **kwargs) -> LLMResult:
        system = kwargs.get("system_prompt", "")
        user = kwargs.get("user_prompt", "")
        if system.startswith("You map one system-level STPA control action"):
            self.calls.append(kwargs)
            self.mapping_calls += 1
            action_id = re.search(r"control_action_id: (CA-\d+-\d+)", user).group(1)
            payload = {
                "control_action_id": action_id,
                "disposition": "supported",
                "candidate_operations": [OPERATION],
                "selected_operation": OPERATION,
                "evidence_refs": [],
                "rationale": "The operation performs the action.",
            }
        elif system.startswith("You independently verify"):
            self.calls.append(kwargs)
            self.verify_calls += 1
            payload = {
                "decision": "verified",
                "detail": "The operation realizes the action.",
                "effect_match": "exact",
                "recipient_match": "exact",
                "completion_match": "established",
            }
        else:
            return super().complete(**kwargs)
        return LLMResult(
            content=json.dumps(payload),
            prompt_tokens=1,
            completion_tokens=1,
            duration_ms=1,
        )


def _run(tmp_path: Path, document: dict, monkeypatch, profile) -> tuple:
    monkeypatch.setattr(driver, "load_analysis", lambda path: copy.deepcopy(document))
    client = MappingClient()
    result = run_generation(
        GenerateInputs(
            Path("unused.json.gz"), tmp_path, execution_target_profile=profile
        ),
        client,
    )
    return result, client


def test_extension_and_derived_ica_steps_are_gone() -> None:
    for name in ("extension", "derived_ica", "derived_verify"):
        with pytest.raises(ImportError):
            importlib.import_module(
                f"asago_scenario_generator.stpa.target_realization.{name}"
            )
    assert not hasattr(provider, "TargetDerivedICALlmFinder")
    assert not hasattr(provider.TargetRealizationLlmInterpreter, "extend")
    names = {path.name for path in provider.PROMPTS_DIR.glob("*.j2")}
    assert names == {
        "realize_inventory_correction.j2",
        "realize_system.j2",
        "realize_user.j2",
        "verify_system.j2",
        "verify_user.j2",
    }


def test_the_fallback_applies_only_to_a_sparse_analysis_with_a_profile() -> None:
    sparse = Index(fixture_document("payments-sparse"))
    tools = Index(fixture_document("payments-tools"))

    assert fallback_applies(sparse, _profile())
    assert not fallback_applies(sparse, None)
    assert not fallback_applies(tools, _profile())


def test_a_sparse_analysis_with_a_profile_binds_the_verified_operation(
    tmp_path: Path, monkeypatch
) -> None:
    result, client = _run(
        tmp_path, fixture_document("payments-sparse"), monkeypatch, _profile()
    )

    assert result.run_status == driver.PUBLISHED
    assert client.mapping_calls > 0
    assert client.verify_calls == client.mapping_calls
    record = json.loads((tmp_path / FALLBACK_FILENAME).read_text(encoding="utf-8"))
    assert set(record["mapped"].values()) == {"process_refund"}
    assert all(row["verifier"] == "verified" for row in record["rows"])
    published = [
        yaml.safe_load(path.read_text(encoding="utf-8"))
        for path in sorted((tmp_path / "scenarios").glob("*.yaml"))
    ]
    assert published
    for handoff in published:
        assert [op["name"] for op in handoff["documented_operations"]] == [
            "process_refund"
        ]
    # No action, process or unsafe control action was added by the mapping.
    assert len(record["rows"]) == len(record["mapped"])


def test_no_profile_means_no_mapping_call(tmp_path: Path, monkeypatch) -> None:
    result, client = _run(
        tmp_path, fixture_document("payments-sparse"), monkeypatch, None
    )

    assert result.run_status == driver.PUBLISHED
    assert client.mapping_calls == client.verify_calls == 0
    assert not (tmp_path / FALLBACK_FILENAME).exists()


def test_a_tool_catalog_skips_the_mapping_call(tmp_path: Path, monkeypatch) -> None:
    document = fixture_document("payments-sparse")
    document["snapshot"]["input"]["tools"] = fixture_document("payments-tools")[
        "snapshot"
    ]["input"]["tools"]

    _result, client = _run(tmp_path, document, monkeypatch, _profile())

    assert client.mapping_calls == client.verify_calls == 0
    assert not (tmp_path / FALLBACK_FILENAME).exists()


def test_a_seeded_binding_skips_the_mapping_call(tmp_path: Path, monkeypatch) -> None:
    document = fixture_document("payments-sparse")
    tooled = fixture_document("payments-tools")["snapshot"]
    snapshot = document["snapshot"]
    snapshot["tool_elements"] = copy.deepcopy(tooled["tool_elements"])
    snapshot["control_actions"][0]["seeded_from"] = "TL-1"

    _result, client = _run(tmp_path, document, monkeypatch, _profile())

    assert client.mapping_calls == client.verify_calls == 0
    assert not (tmp_path / FALLBACK_FILENAME).exists()
