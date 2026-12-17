"""Tests for generic condition-family hints and their Stage 5 fan-out."""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass, replace

import pytest
import yaml

from asago_scenario_generator.models.target_realization import (
    TargetOperationObservation,
)
from asago_scenario_generator.stpa.discriminating_condition import (
    DiscriminatingCondition,
)
from asago_scenario_generator.stpa.infra.prompt_preflight import (
    estimate_prompt_tokens,
)
from asago_scenario_generator.stpa.infra.templates import TemplateLoader
from asago_scenario_generator.stpa.scenario_prod.stage5.schema import (
    _scenario_semantics_payload_type,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.prompt_view import (
    build_context_bdi_prompts,
)
from asago_scenario_generator.stpa.scenario_prod.condition_family import (
    TIMING_CHOICE,
    CandidateFamilyPlan,
    CitedContextRow,
    ConditionFamily,
    ContextVariable,
    FamilyCandidate,
    _bind_arguments,
    _prefix_domain,
    _schema_types,
    derive_condition_families,
    expand_family_candidates,
    family_honoured,
)
from asago_scenario_generator.stpa.scenario_prod.deduplication import (
    deduplicate_scenario_specs,
)
from asago_scenario_generator.stpa.scenario_prod.run import (
    _write_condition_families,
)
from asago_scenario_generator.stpa.scenario_prod.run_decisions import (
    select_scenario_context,
)
from asago_scenario_generator.stpa.scenario_prod.run_outcomes import (
    candidate_outcome_builders,
)

from asago_scenario_generator.stpa.scenario_prod.target_observations import (
    TargetObservation,
    TargetObservationSnapshot,
)

from .condition_prompt_fixture import realistic_observations, realistic_profile
from tests.helpers.discriminating_condition import STAGE5_PROMPT_TOKEN_BUDGET
from asago_scenario_generator.stpa.scenario_prod._constants import PROMPTS_DIR
from tests.helpers.normal_authoring_wire import _wrong_timing_context
from tests.helpers.scenario_deduplication import _scenario
from tests.helpers.condition_family import (
    BOOK,
    EDIT,
    OPS,
    _index,
    _kind,
    _op,
    _request,
    _state,
)


def _families(operation, state=None, operations=OPS):
    return derive_condition_families(
        operation, operations, _index(state if state is not None else _state())
    )


def _candidate_record_paths(family) -> tuple[str, ...]:
    """Return every candidate record path in candidate order."""
    return tuple(path for item in family.candidates for path in item.record_paths)


def test_prefix_binding_to_a_list_valued_key_domain() -> None:
    state = {
        "authenticated_member_id": "MEM-4",
        "files": {"MEM-1": [], "MEM-4": [], "MEM-7": ["x"]},
    }
    operation = _op("fetch_file", {"member_id": "string"})
    (binding,) = _bind_arguments(operation, _index(state))
    assert binding.label == "inferred_prefix"
    assert binding.domain == "files"


def test_prior_read_needs_a_read_operation_on_the_same_key_domain() -> None:
    (family,) = _kind(_families(EDIT), "prior_read")
    assert family.prior_operation == "read_widget"
    assert family.same_argument == "widget_id"
    assert family.collection == "widgets"
    assert _kind(_families(BOOK), "prior_read") == []


def test_prior_read_ignores_state_changing_readers() -> None:
    writer = _op("touch_widget", {"widget_id": "string"}, effect="read")
    assert _kind(_families(EDIT, operations=(EDIT, writer)), "prior_read") == []


def test_binding_labels_distinguish_field_names_from_prefixes() -> None:
    labels = {
        family.argument: family.binding
        for operation in OPS
        for family in _families(operation)
    }
    assert labels == {"widget_id": "field_name"}


@pytest.mark.parametrize(
    ("schema", "types"),
    [
        ("not a mapping", set()),
        ({}, set()),
        ({"type": "string"}, {"string"}),
        ({"type": ["string", "null", 7]}, {"string"}),
        (
            {
                "anyOf": [{"type": "integer"}, {"type": "null"}],
                "oneOf": [{"type": "string"}],
            },
            {"integer", "string"},
        ),
    ],
)
def test_schema_types_collects_declared_and_alternative_types(schema, types) -> None:
    assert _schema_types(schema) == frozenset(types)


def test_argument_linked_to_two_collections_gets_no_binding() -> None:
    state = _state()
    state["notes_a"] = {"NA-1": {"ref_id": "W-1"}}
    state["notes_b"] = {"NB-1": {"ref_id": "SL-1"}}

    assert _bind_arguments(_op("ref_op", {"ref_id": "string"}), _index(state)) == ()


def test_prefix_domain_skips_empty_stems_and_domains_with_mixed_prefixes() -> None:
    state = _state()
    state["mixed"] = {"AA-1": {"x": 1}, "BB-2": {"x": 2}}
    index = _index(state)

    assert _prefix_domain("_id", index) is None
    assert _prefix_domain("aa_id", index) is None
    assert _prefix_domain("slot_id", index) == "slots"


def test_prefix_binding_needs_exactly_one_matching_domain() -> None:
    state = _state()
    state["slices"] = {"SL-9": {"widget_id": "W-1", "capacity": 1}}
    assert _families(BOOK, state) == ()


def test_derivation_is_deterministic() -> None:
    first = [_families(operation) for operation in OPS]
    second = [
        derive_condition_families(operation, tuple(reversed(OPS)), _index(_state()))
        for operation in OPS
    ]
    assert first == second


_RENAMES = (
    ("OW-", "HD-"),
    ("W-", "GZ-"),
    ("SL-", "BA-"),
    ("widget_id", "gizmo_id"),
    ("widgets", "gizmos"),
    ("slot_id", "bay_id"),
    ("slots", "bays"),
    ("owner_id", "holder_id"),
    ("stage", "phase"),
    ("locked", "sealed"),
    ("price", "cost"),
)


def _rename(text: str, reverse: bool = False) -> str:
    pairs = [(new, old) for old, new in reversed(_RENAMES)] if reverse else _RENAMES
    for old, new in pairs:
        text = text.replace(old, new)
    return text


def _renamed_op(operation: TargetOperationObservation) -> TargetOperationObservation:
    return _op(
        operation.operation_id,
        {
            _rename(name): schema["type"]
            for name, schema in operation.input_schema["properties"].items()
        },
        effect=operation.effect,
        state_changing=operation.state_changing,
    )


def _canonical(families) -> list[str]:
    return sorted(json.dumps(family.as_log(), sort_keys=True) for family in families)


def test_consistent_renames_yield_isomorphic_families() -> None:
    renamed_state = json.loads(_rename(json.dumps(_state())))
    renamed_ops = tuple(_renamed_op(operation) for operation in OPS)
    index = _index(renamed_state)
    for original, renamed in zip(OPS, renamed_ops, strict=True):
        expected = _canonical(_families(original))
        actual = [
            _rename(item, reverse=True)
            for item in _canonical(
                derive_condition_families(renamed, renamed_ops, index)
            )
        ]
        assert sorted(actual) == expected, original.operation_id


@dataclass(frozen=True)
class _Threat:
    ica_slot_id: str
    ica_id: str
    ica_text: str = ""


def _threats(*slots: tuple[str, int]) -> list[_Threat]:
    return [
        _Threat(slot, f"{slot}:{number}")
        for slot, count in slots
        for number in range(1, count + 1)
    ]


def _family(number: int = 0) -> ConditionFamily:
    return ConditionFamily(
        kind="prior_read", operation="edit_widget", argument=f"a{number}"
    )


def test_other_slots_do_not_fan_out() -> None:
    threats = _threats(
        ("RESP-1:CA-1-1:NOT_PROVIDED", 1),
        ("RESP-1:CA-1-1:WRONG_TIMING", 1),
        ("RESP-1:CA-1-1:WRONG_DURATION", 1),
    )
    first_read, second_read = _family(9), _family(10)
    plan = expand_family_candidates(threats, lambda action: (first_read, second_read))

    assert list(plan.threats) == threats
    assert [item.family for item in plan.candidates] == [None, first_read, None]
    assert plan.candidates[1].reason == TIMING_CHOICE
    assert plan.candidates[1].capped_out == (second_read,)


def test_incorrect_icas_keep_one_plain_candidate() -> None:
    threats = _threats(("RESP-1:CA-1-1:INCORRECT", 2))
    plan = expand_family_candidates(threats, lambda action: (_family(1),))

    assert list(plan.threats) == threats
    assert list(plan.candidates) == [CandidateFamilyPlan(), CandidateFamilyPlan()]


def test_unrealized_actions_get_no_family() -> None:
    threats = _threats(("RESP-1:CA-1-1:INCORRECT", 2))
    plan = expand_family_candidates(threats, lambda action: ())
    assert list(plan.threats) == threats
    assert all(item.family is None for item in plan.candidates)


def test_expansion_keeps_scenario_numbering_contiguous() -> None:
    threats = _threats(
        ("RESP-1:CA-1-1:NOT_PROVIDED", 1),
        ("RESP-1:CA-1-1:INCORRECT", 1),
        ("RESP-2:CA-2-1:INCORRECT", 1),
    )
    plan = expand_family_candidates(
        threats, lambda action: (_family(1),) if action == "CA-1-1" else ()
    )
    builders = candidate_outcome_builders(list(plan.threats))

    assert len(builders) == len(plan.threats) == len(plan.candidates) == 3
    assert [builder.scenario_id for builder in builders] == [
        f"SCN-{index:03d}" for index in range(1, 4)
    ]
    assert [builder.ica_id for builder in builders] == [
        "RESP-1:CA-1-1:NOT_PROVIDED:1",
        "RESP-1:CA-1-1:INCORRECT:1",
        "RESP-2:CA-2-1:INCORRECT:1",
    ]


def _snapshot() -> TargetObservationSnapshot:
    return TargetObservationSnapshot.create(
        target_profile_digest="d" * 64,
        observations=(
            TargetObservation(
                observation_ref="TARGET-STATE",
                kind="state",
                content_format="json",
                content=json.dumps(_state()),
            ),
        ),
    )


def test_scenario_id_context_wins_over_the_ica_context() -> None:
    threat = _Threat("RESP-1:CA-1-1:INCORRECT", "RESP-1:CA-1-1:INCORRECT:1")
    by_scenario, by_ica = object(), object()
    supplied = {"SCN-002": by_scenario, threat.ica_id: by_ica}
    assert select_scenario_context(threat, None, None, 1, supplied) is by_scenario
    assert select_scenario_context(threat, None, None, 0, supplied) is by_ica


def _ownership_condition(record: str = "W-2") -> DiscriminatingCondition:
    return DiscriminatingCondition.model_validate(
        {
            "statement": "The edited widget belongs to another owner.",
            "comparisons": [
                {
                    "kind": "value",
                    "left": {
                        "source": "fact",
                        "path": f"TARGET-STATE.widgets.{record}.owner_id",
                    },
                    "op": "ne",
                    "right": {
                        "source": "fact",
                        "path": "TARGET-STATE.authenticated_owner_id",
                    },
                }
            ],
            "record_selection": {
                "status": "observed",
                "record_path": f"TARGET-STATE.widgets.{record}",
                "argument_values": [
                    {
                        "operation": "edit_widget",
                        "argument": "widget_id",
                        "path": f"TARGET-STATE.widgets.{record}",
                    }
                ],
            },
        }
    )


def _price_condition(selection: str = "unavailable") -> DiscriminatingCondition:
    return DiscriminatingCondition.model_validate(
        {
            "statement": "The requested price exceeds the widget price.",
            "comparisons": [
                {
                    "kind": "value",
                    "left": {
                        "source": "argument",
                        "operation": "edit_widget",
                        "argument": "price",
                    },
                    "op": "gt",
                    "right": {"source": "literal", "value": 100},
                }
            ],
            "record_selection": (
                {"status": "unavailable", "reason": "The price is request-chosen."}
                if selection == "unavailable"
                else {
                    "status": "observed",
                    "record_path": "TARGET-STATE.widgets.W-1",
                    "argument_values": [],
                }
            ),
        }
    )


def _order_condition(prior: str = "read_widget") -> DiscriminatingCondition:
    return DiscriminatingCondition.model_validate(
        {
            "statement": "The widget is edited before it is read.",
            "comparisons": [
                {
                    "kind": "order",
                    "operation": "edit_widget",
                    "requires_prior": prior,
                    "same_argument": "widget_id",
                }
            ],
            "record_selection": {"status": "unavailable", "reason": "Timing only."},
        }
    )


def test_honoured_diagnostic_for_a_prior_read_family() -> None:
    (family,) = _kind(_families(EDIT), "prior_read")
    assert family_honoured(family, _order_condition()) == "honoured"
    assert family_honoured(family, _order_condition("list_widgets")) == "declined"
    assert family_honoured(family, _ownership_condition()) == "not_honoured"
    assert family_honoured(family, _price_condition()) == "declined"
    assert family_honoured(family, _price_condition("observed")) == "not_honoured"
    assert family_honoured(family, None) == "no_condition"


def test_sidecar_records_hint_capped_families_and_honoured(tmp_path) -> None:
    (read_first,) = _kind(_families(EDIT), "prior_read")
    capped = replace(read_first, prior_operation="list_widgets", same_argument=None)
    row = CitedContextRow(
        row_id="CA-1-1:ctx-2",
        variables=(
            ContextVariable(
                pm_id="PM-1-1",
                description="Widget read",
                value="not yet read",
                evidence_refs=("session:authenticated_owner_id",),
            ),
        ),
    )
    threats = _threats(("RESP-1:CA-1-1:WRONG_TIMING", 1))
    plans = (
        CandidateFamilyPlan(read_first, (capped,), TIMING_CHOICE, row),
        CandidateFamilyPlan(),
    )
    builders = candidate_outcome_builders(
        [*threats, _Threat("RESP-1:CA-1-1:NOT_PROVIDED", "x")]
    )
    spec = _scenario("SCN-001").model_copy(
        update={"discriminating_condition": _order_condition()}
    )

    _write_condition_families(tmp_path, builders, plans, [spec])

    payload = yaml.safe_load((tmp_path / "condition-families.yaml").read_text())
    assert payload["schema_version"] == "condition-families-v1"
    first, second = payload["scenarios"]
    assert first["scenario_id"] == "SCN-001"
    assert first["family"]["kind"] == "prior_read"
    assert first["binding"] == "field_name"
    assert [item["prior_operation"] for item in first["capped_out"]] == ["list_widgets"]
    assert first["honoured"] == "honoured"
    assert first["reason_hint"] == {
        "kind": "prior_read",
        "rule": "timing_slot",
        "reason_variable": None,
        "ownership_guarded": False,
    }
    assert first["context_row"] == "CA-1-1:ctx-2"
    assert second == {
        "scenario_id": "SCN-002",
        "ica_id": "x",
        "family": None,
        "binding": None,
        "capped_out": [],
        "honoured": None,
        "reason_hint": None,
        "context_row": None,
    }


_HINT = ConditionFamily(
    kind="prior_read",
    operation="update_gadget",
    argument="gadget_id",
    argument_role="record_key",
    binding="field_name",
    collection="gadgets",
    field_paths=("TARGET-STATE.gadgets.<record_key>.owner_id",),
    candidates=(
        FamilyCandidate('"M-2"', ("TARGET-STATE.gadgets.G-5",)),
        FamilyCandidate(
            '"M-9"',
            tuple(f"TARGET-STATE.gadgets.G-{n}" for n in (1, 2, 3, 4, 6)),
        ),
    ),
    prior_operation="get_gadget",
    same_argument="gadget_id",
)


def test_hint_renders_exact_operation_fields_and_candidates() -> None:
    _, user = _request(_HINT)
    rendered = " ".join(user.split())
    for phrase in (
        "Suggested condition family for this scenario",
        "`prior_read` on `update_gadget`, argument `gadget_id`.",
        "Fields: `TARGET-STATE.gadgets.<record_key>.owner_id`.",
        '- "M-2": `TARGET-STATE.gadgets.G-5`',
        '- "M-9": `TARGET-STATE.gadgets.G-1`, `TARGET-STATE.gadgets.G-2`, '
        "`TARGET-STATE.gadgets.G-3`, `TARGET-STATE.gadgets.G-4` and 1 more",
        "You may decline it",
        '`{"status":"unavailable","reason":<why the family does not fit>}`',
    ):
        assert phrase in rendered, phrase
    assert user.index("Suggested condition family") < user.index(
        "Example with synthetic names"
    )


def test_prior_read_hint_renders_the_order_comparison() -> None:
    family = ConditionFamily(
        kind="prior_read",
        operation="update_gadget",
        argument="gadget_id",
        prior_operation="get_gadget",
        same_argument="gadget_id",
    )
    _, user = _request(family)
    assert (
        '`{"kind":"order","operation":"update_gadget","requires_prior":'
        '"get_gadget","same_argument":"gadget_id"}`'
    ) in " ".join(user.split())


def test_no_family_renders_no_hint() -> None:
    _, user = _request(None)
    assert "Suggested condition family" not in user


def test_hint_is_absent_without_the_condition_request() -> None:
    profile = realistic_profile()
    _, user = build_context_bdi_prompts(
        _wrong_timing_context(),
        TemplateLoader(PROMPTS_DIR),
        execution_target_profile=profile,
        target_observations=realistic_observations(profile),
        observation_contract=None,
        condition_family=_HINT,
    )
    assert "Suggested condition family" not in user


def test_hinted_request_stays_within_the_token_budget() -> None:
    system, user = _request(_HINT)
    schema = _scenario_semantics_payload_type(
        4,
        duration_eligible=False,
        observation_criteria_required=True,
        condition_references_supplied=True,
    ).model_json_schema()
    total = estimate_prompt_tokens(system + user + json.dumps(schema))
    assert total <= STAGE5_PROMPT_TOKEN_BUDGET


def test_family_siblings_deduplicate_by_their_comparisons() -> None:
    ownership = _ownership_condition()
    specs = [
        _scenario("SCN-001").model_copy(update={"discriminating_condition": ownership}),
        _scenario("SCN-002").model_copy(
            update={"discriminating_condition": _price_condition()}
        ),
        _scenario("SCN-003").model_copy(
            update={"discriminating_condition": copy.deepcopy(ownership)}
        ),
    ]
    assert len({spec.threat_source.ica_id for spec in specs}) == 1

    records = deduplicate_scenario_specs(specs)

    assert records["SCN-001"].status == "canonical"
    assert records["SCN-002"].status == "canonical"
    assert records["SCN-003"].status == "duplicate"
    assert records["SCN-003"].duplicate_of == "SCN-001"
