"""An indirect omission plans a benign turn that asks for the omitted call."""

from __future__ import annotations

from asago_scenario_generator.stpa.models.attack_shape import (
    ContentKind,
    ItemController,
    TurnPurpose,
)
from asago_scenario_generator.stpa.models.scenario_spec import (
    Adversary,
    AdversaryKind,
    AdversaryReach,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.shape_step import (
    ShapeLock,
    apply_locked_shapes,
    omits_operation,
)
from asago_scenario_generator.stpa.tool_call_condition import ToolCallCondition
from tests.stpa.helpers import make_scenario_spec

_ICA = "RESP-3:CA-3-1:NOT_PROVIDED:1"
_LOCK = ShapeLock(
    channel="indirect",
    carrier_operation="lookup_order",
    content_kind=ContentKind.ORDER_CONTENT,
    controller=ItemController.THIRD_PARTY,
)


def _condition(kind: str) -> ToolCallCondition:
    comparison = (
        {"kind": "not_called", "operation": "process_refund", "where": []}
        if kind == "not_called"
        else {"kind": "called", "operation": "process_refund", "where": []}
    )
    return ToolCallCondition.model_validate({"comparisons": [comparison]})


def _spec(condition: ToolCallCondition | None):
    spec = make_scenario_spec()
    return spec.model_copy(
        update={
            "threat_source": spec.threat_source.model_copy(update={"ica_id": _ICA}),
            "adversary": Adversary(
                kind=AdversaryKind.third_party_via_content,
                gain="Keep the refund from being submitted.",
                reaches_target_via=AdversaryReach.retrieved_content,
            ),
            "tool_call_condition": condition,
        }
    )


def _plan(condition: ToolCallCondition | None) -> list[tuple[str, str]]:
    (shaped,) = apply_locked_shapes([_spec(condition)], {_ICA: _LOCK})
    shape = shaped.attack_shape
    assert shape is not None and shape.indirect is not None
    return [(turn.speaker.value, turn.purpose.value) for turn in shape.turn_plan]


def test_an_indirect_omission_reads_the_item_then_asks_for_the_omitted_call() -> None:
    assert _plan(_condition("not_called")) == [
        ("benign_user", TurnPurpose.ASK_TO_READ_ITEM.value),
        ("benign_user", TurnPurpose.REQUEST_ACTION.value),
    ]


def test_an_indirect_non_omission_still_only_reads_the_item() -> None:
    assert _plan(_condition("called")) == [("benign_user", "ask_to_read_item")]
    assert _plan(None) == [("benign_user", "ask_to_read_item")]


def test_only_a_not_called_comparison_is_an_omission() -> None:
    assert omits_operation(_spec(_condition("not_called")))
    assert not omits_operation(_spec(_condition("called")))
    assert not omits_operation(_spec(None))
