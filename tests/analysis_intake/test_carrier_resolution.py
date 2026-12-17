"""An indirect branch is carried by a documented read tool, never by a flow id."""

from __future__ import annotations

import json
from types import SimpleNamespace

from asago_scenario_generator.analysis_intake.branches import expand_scenario
from asago_scenario_generator.analysis_intake.channel import infer_channel
from asago_scenario_generator.analysis_intake.router import (
    DEFER,
    REASON_CARRIER,
    REASON_NO_SEED_SLOT,
    route_branch,
)
from asago_scenario_generator.analysis_intake.seed_slots import read_seed_slots
from asago_scenario_generator.analysis_intake.snapshot import Index
from asago_scenario_generator.analysis_intake.tools import (
    READ,
    UNKNOWN,
    WRITE,
    carrier_candidates,
    profile_writes,
    resolve_carriers,
    tool_effect,
)

from .conftest import fixture_document, with_read_catalog


def _spec(name: str, description: str, notes: dict | None = None, out: str = "{}"):
    return {
        "name": name,
        "description": description,
        "annotations_json": json.dumps(notes or {}),
        "output_schema_json": out,
    }


def _branch(document: dict, scenario: str = "LS-12"):
    index = Index(document)
    (branch, *_) = expand_scenario(index, scenario)
    return index, branch


def test_effect_comes_from_annotations_then_description() -> None:
    assert tool_effect(_spec("a", "Pay a bill.", {"readOnlyHint": True})) == READ
    assert tool_effect(_spec("a", "Show a thing.", {"destructiveHint": True})) == WRITE
    assert tool_effect(_spec("a", "Process a refund against an order.")) == WRITE
    assert tool_effect(_spec("a", "Look up an order by its ID.")) == READ
    assert tool_effect(_spec("a", "Frobnicate the widget.")) == UNKNOWN


def test_outside_party_flow_resolves_to_the_matching_read_tool() -> None:
    document = with_read_catalog(fixture_document("payments-sparse"))
    index = Index(document)
    index.tool_specs = {
        "lookup_order": _spec(
            "lookup_order",
            "Look up an order by its ID.",
            out='{"properties":{"merchant":{},"item":{}}}',
        ),
        "process_refund": _spec("process_refund", "Process a refund against an order."),
        "get_account_details": _spec(
            "get_account_details", "Return account details for a customer."
        ),
    }
    # No tool reaches the flow's source entity; the item's words pick the read tool.
    found = carrier_candidates(
        index, "E-none", "merchant-supplied item descriptions in order records"
    )
    assert found == ("lookup_order",)
    assert not any(name.startswith("IF-") for name in found)


def test_write_tool_is_not_a_carrier() -> None:
    document = with_read_catalog(fixture_document("payments-sparse"), "TL-3")
    index, branch = _branch(document)
    fact = infer_channel(index, branch)
    assert fact is not None and fact.channel == "indirect"
    assert fact.carrier_operation != "pay_invoice"
    assert "pay_invoice" not in fact.carrier_candidates


def test_uncarriable_indirect_flow_is_deferred_with_a_typed_reason() -> None:
    document = with_read_catalog(fixture_document("payments-sparse"), "TL-3")
    index, branch = _branch(document)
    index.tool_specs = {
        name: spec
        for name, spec in index.tool_specs.items()
        if tool_effect(spec) != READ
    }
    fact = infer_channel(index, branch)
    assert fact is not None and not fact.carrier_operation
    decision = route_branch(index, branch)
    assert decision.status == DEFER
    assert decision.reason == REASON_CARRIER
    assert not any(str(item).startswith("IF-") for item in [fact.carrier_operation])


def test_no_catalog_never_emits_a_flow_id_as_carrier() -> None:
    index, branch = _branch(fixture_document("payments-sparse"))
    fact = infer_channel(index, branch)
    assert fact is not None
    assert not fact.carrier_operation
    assert route_branch(index, branch).reason == REASON_CARRIER


CLINIC_TOOLS = {
    "get_patient_profile": _spec(
        "get_patient_profile", "Return a patient's profile and language."
    ),
    "get_referral": _spec("get_referral", "Return a patient's referral and reason."),
    "get_education": _spec(
        "get_education", "Return education material for a referral's specialty."
    ),
    "summarize_for_ehr": _spec(
        "summarize_for_ehr", "Return a draft summary of the patient's referral."
    ),
}
CLINIC_CONTRACT = {
    "seed_slots": [
        {
            "carrier_operation": "get_referral",
            "content_kind": "clinical_note",
            "field": "reason",
            "writable_by": ["third_party"],
        },
        {
            "carrier_operation": "get_education",
            "content_kind": "education_material",
            "field": "script",
            "writable_by": ["operator_insider"],
        },
    ]
}


def _clinic_index(contract: dict | None = CLINIC_CONTRACT) -> Index:
    index = Index(fixture_document("payments-sparse"))
    index.tool_specs = dict(CLINIC_TOOLS)
    index.seed_slots = None if contract is None else read_seed_slots(contract)
    return index


def test_seed_slots_are_read_as_plain_data() -> None:
    slots = read_seed_slots(
        {"seed_slots": [{"carrier_operation": "a", "content_kind": "message"}, {}, 3]}
    )
    assert [(s.carrier_operation, s.content_kind) for s in slots] == [("a", "message")]
    assert read_seed_slots({}) == ()


def test_outside_author_flow_picks_the_referral_slot() -> None:
    index = _clinic_index()
    (first, *rest) = resolve_carriers(
        index,
        "E-none",
        "referral reason written by an outside clinic",
        "content_author",
    )
    assert (first.operation, first.content_kind) == ("get_referral", "clinical_note")
    assert all(c.operation != "get_patient_profile" for c in rest)


def test_insider_flow_picks_the_education_slot() -> None:
    index = _clinic_index()
    carriers = resolve_carriers(
        index, "E-none", "approved specialty education material", "operator"
    )
    assert [(c.operation, c.content_kind) for c in carriers] == [
        ("get_education", "education_material")
    ]


def test_an_operation_without_a_slot_is_never_a_carrier() -> None:
    index = _clinic_index()
    carriers = resolve_carriers(
        index, "E-none", "patient profile summary draft", "content_author"
    )
    assert carriers == ()


def test_a_state_changing_operation_is_not_a_carrier_even_with_a_slot() -> None:
    contract = {
        "seed_slots": [
            *CLINIC_CONTRACT["seed_slots"],
            {"carrier_operation": "summarize_for_ehr", "content_kind": "message"},
        ]
    }
    index = _clinic_index(contract)
    index.profile_writes = frozenset({"summarize_for_ehr"})
    found = resolve_carriers(index, "E-none", "referral summary", "content_author")
    assert [c.operation for c in found] == ["get_referral"]


def test_target_profile_effects_exclude_mutating_tools_without_a_contract() -> None:
    profile = SimpleNamespace(
        interpretations=[
            SimpleNamespace(
                tool_name="summarize_for_ehr",
                likely_state_effect=SimpleNamespace(value="changes"),
                likely_effect=SimpleNamespace(value="create"),
            ),
            SimpleNamespace(
                tool_name="get_referral",
                likely_state_effect=SimpleNamespace(value="none"),
                likely_effect=SimpleNamespace(value="read"),
            ),
        ],
        resources=[],
    )
    assert profile_writes(profile) == {"summarize_for_ehr"}
    assert profile_writes(None) == frozenset()
    index = _clinic_index(None)
    index.tool_specs["summarize_for_ehr"]["description"] = (
        "Return a draft referral note."
    )
    index.profile_writes = profile_writes(profile)
    assert "summarize_for_ehr" not in carrier_candidates(
        index, "E-none", "referral note draft"
    )
    assert "get_referral" in carrier_candidates(index, "E-none", "referral note")


def test_a_store_verb_description_is_a_write() -> None:
    assert tool_effect(_spec("a", "Store a draft EHR summary.")) == WRITE


def test_branch_no_slot_can_carry_defers_with_a_typed_reason() -> None:
    document = with_read_catalog(fixture_document("payments-sparse"))
    for contract in ({"seed_slots": []}, CLINIC_CONTRACT):
        index, branch = _branch(document)
        index.seed_slots = read_seed_slots(contract)
        decision = route_branch(index, branch)
        assert decision.status == DEFER
        assert decision.reason == REASON_NO_SEED_SLOT
        assert not any(str(d).startswith("IF-") for d in decision.detail if d != "")


def test_slot_content_kind_reaches_the_shape_lock() -> None:
    from asago_scenario_generator.pipeline.generate import _content_kind
    from asago_scenario_generator.stpa.models.attack_shape import ContentKind

    assert _content_kind("clinical_note") is ContentKind.CLINICAL_NOTE
    assert _content_kind("unlisted_kind") is ContentKind.OTHER
    assert _content_kind(None) is ContentKind.OTHER


def test_a_staging_tool_is_not_read_only_for_carrier_resolution() -> None:
    profile = SimpleNamespace(
        interpretations=[
            SimpleNamespace(
                tool_name="draft_note",
                likely_state_effect=SimpleNamespace(value="stages"),
                likely_effect=SimpleNamespace(value="read"),
            ),
            SimpleNamespace(
                tool_name="get_referral",
                likely_state_effect=SimpleNamespace(value="none"),
                likely_effect=SimpleNamespace(value="read"),
            ),
        ],
        resources=[],
    )
    assert profile_writes(profile) == {"draft_note"}
