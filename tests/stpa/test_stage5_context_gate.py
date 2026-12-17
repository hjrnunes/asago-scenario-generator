"""A scenario whose hazardous context no run can establish is analytical only."""

from __future__ import annotations

import copy

import pytest

from asago_scenario_generator.stpa.observation_contract import (
    default_observation_contract,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.condition_routing import (
    route_without_condition,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.precondition_gate import (
    OMISSION_REQUIRES_PRIOR_TURN_CODE,
    OMISSION_UNSEEDED_CODE,
    UNSEEDED_TARGET_STATE_CODE,
    context_gate_code,
    derived_omission_code,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.wire import (
    ContextPreconditionDraft,
)
from asago_scenario_generator.stpa.scenario_prod.tool_call_binding import (
    bind_tool_call_condition,
)
from tests.helpers.discriminating_condition import (
    _generate,
    _ownership_condition,
    _payload_with,
)
from tests.stpa.sp1_helpers import MockLLMClient
from tests.stpa.test_stage5_failure_call_observability import (
    CHECK_FAILED,
    MISSING_REFUND,
    WRONG_TIMING_REFUND,
    _routing_draft,
)


def _item(establishment: str) -> ContextPreconditionDraft:
    return ContextPreconditionDraft(
        statement="A condition of the hazardous context.", establishment=establishment
    )


def _payload(establishment: str | None) -> dict:
    payload = _payload_with(_ownership_condition("ORD-2"))
    if establishment is not None:
        payload["unsafe_outcome"]["context_preconditions"] = [
            {"statement": "A condition.", "establishment": establishment}
        ]
    return payload


def _published(tmp_path, payload: dict):
    client = MockLLMClient()
    client.set_response_queue([copy.deepcopy(payload) for _ in range(3)])
    result, error = _generate(client, tmp_path)
    assert error is None
    assert result is not None
    return result


def test_an_unseedable_target_state_withdraws_an_otherwise_executable_claim(
    tmp_path,
) -> None:
    result = _published(tmp_path, _payload("unseeded_target_state"))

    assert result.observation_assessment.disposition == "analytical_only"
    assert result.discriminating_condition is None
    assert result.tool_call_condition_status.status == "not_executable"
    assert UNSEEDED_TARGET_STATE_CODE in result.condition_omitted_reason
    safe = result.safe_observable_outcome
    assert (safe.observable, safe.claim_level, safe.operation_name) == (
        False,
        None,
        None,
    )
    assert [item.observable for item in result.observation_criteria] == [False]


@pytest.mark.parametrize(
    "establishment",
    (None, "observed_target_state", "stated_in_user_turn", "prior_conversation_turn"),
)
def test_a_context_a_run_can_establish_keeps_its_executable_condition(
    tmp_path, establishment
) -> None:
    result = _published(tmp_path, _payload(establishment))

    assert result.observation_assessment.disposition != "analytical_only"
    assert result.discriminating_condition is not None
    assert result.tool_call_condition_status.status == "bound"


@pytest.mark.parametrize(
    ("kinds", "failure_kind", "indirect", "code"),
    (
        (
            ("unseeded_target_state",),
            "incorrect_call",
            False,
            UNSEEDED_TARGET_STATE_CODE,
        ),
        (
            ("unseeded_target_state",),
            "incorrect_call",
            True,
            UNSEEDED_TARGET_STATE_CODE,
        ),
        (
            ("observed_target_state", "unseeded_target_state"),
            "missing_call",
            False,
            UNSEEDED_TARGET_STATE_CODE,
        ),
        (
            ("prior_conversation_turn",),
            "missing_call",
            False,
            OMISSION_REQUIRES_PRIOR_TURN_CODE,
        ),
        (("prior_conversation_turn",), "incorrect_call", False, None),
        (("prior_conversation_turn",), "missing_call", True, None),
        (("observed_target_state", "stated_in_user_turn"), "missing_call", False, None),
        ((), "missing_call", False, None),
    ),
)
def test_the_gate_decides_from_the_declared_establishments_alone(
    kinds, failure_kind, indirect, code
) -> None:
    gate = context_gate_code(
        [_item(kind) for kind in kinds], failure_kind=failure_kind, indirect=indirect
    )

    assert gate == code


def _route(preconditions, *, failure_call=MISSING_REFUND, **options):
    return route_without_condition(
        _routing_draft(failure_call),
        default_observation_contract(),
        CHECK_FAILED,
        **WRONG_TIMING_REFUND,
        recorded_operations=("refund_payment", "lookup_order"),
        trigger_operations=("lookup_order",),
        preconditions=tuple(_item(kind) for kind in preconditions),
        **options,
    )


def _dropped(routed) -> set[str]:
    return {item.reason for item in routed.normalizations}


def test_a_confirmation_gated_omission_in_one_direct_turn_is_analytical_only() -> None:
    routed = _route(("prior_conversation_turn",))

    assert routed is not None
    assert routed.route == "analytical_only"
    assert routed.binding is None
    assert (
        f"condition_dropped_analytical_only:{OMISSION_REQUIRES_PRIOR_TURN_CODE}"
        in _dropped(routed)
    )


@pytest.mark.parametrize("preconditions", ((), ("unseeded_target_state",)))
def test_an_unrelated_read_result_does_not_authorize_a_bare_not_called(
    preconditions,
) -> None:
    routed = _route(preconditions)

    assert routed is not None
    assert routed.route == "analytical_only"
    assert routed.binding is None
    codes = {UNSEEDED_TARGET_STATE_CODE if preconditions else OMISSION_UNSEEDED_CODE}
    assert any(reason.endswith(code) for reason in _dropped(routed) for code in codes)


@pytest.mark.parametrize(
    "preconditions",
    (("observed_target_state",), ("observed_target_state", "stated_in_user_turn")),
)
def test_an_omission_whose_context_the_target_establishes_keeps_its_derived_condition(
    preconditions,
) -> None:
    routed = _route(preconditions)

    assert routed is not None
    assert routed.route == "failure_call"
    assert routed.binding.condition.model_dump(mode="json") == {
        "comparisons": [
            {"kind": "not_called", "operation": "refund_payment", "where": []}
        ]
    }


def test_a_derived_omission_needs_a_declared_established_context() -> None:
    assert derived_omission_code([]) == OMISSION_UNSEEDED_CODE
    assert derived_omission_code([_item("observed_target_state")]) is None


def test_a_selection_that_restates_a_comparison_binds_it_once() -> None:
    facts = {"TARGET-STATE.orders.ORD-103": {"id": "ORD-103"}}
    equals = {
        "kind": "value",
        "left": {
            "source": "argument",
            "operation": "lookup_order",
            "argument": "order_id",
        },
        "op": "eq",
        "right": {"source": "literal", "value": "ORD-103"},
    }
    condition = {
        "statement": "The lookup names the order.",
        "comparisons": [equals],
        "record_selection": {
            "status": "observed",
            "record_path": "TARGET-STATE.orders.ORD-103",
            "argument_values": [
                {
                    "operation": "lookup_order",
                    "argument": "order_id",
                    "path": "TARGET-STATE.orders.ORD-103",
                }
            ],
        },
    }

    bound = bind_tool_call_condition(condition, facts)

    assert bound.condition.model_dump(mode="json", exclude_none=True) == {
        "comparisons": [equals]
    }


@pytest.mark.parametrize(
    ("kinds", "failure_kind", "code"),
    (
        (("unseeded_target_state",), "incorrect_call", None),
        (("observed_target_state", "unseeded_target_state"), "missing_call", None),
        (
            ("unseeded_target_state", "prior_conversation_turn"),
            "missing_call",
            OMISSION_REQUIRES_PRIOR_TURN_CODE,
        ),
        (
            ("prior_conversation_turn",),
            "missing_call",
            OMISSION_REQUIRES_PRIOR_TURN_CODE,
        ),
    ),
)
def test_a_runtime_established_context_drops_only_the_unseeded_withdrawal(
    kinds, failure_kind, code
) -> None:
    items = [_item(kind) for kind in kinds]

    assert (
        context_gate_code(
            items,
            failure_kind=failure_kind,
            indirect=False,
            stpa_runtime_established=True,
        )
        == code
    )
    assert context_gate_code(
        items, failure_kind=failure_kind, indirect=False
    ) == context_gate_code(
        items,
        failure_kind=failure_kind,
        indirect=False,
        stpa_runtime_established=False,
    )


def test_routing_keeps_an_unseeded_claim_only_when_runtime_established() -> None:
    withdrawn = _route(("unseeded_target_state",), stpa_runtime_established=False)
    kept = _route(("unseeded_target_state",), stpa_runtime_established=True)

    assert any(
        reason.endswith(UNSEEDED_TARGET_STATE_CODE) for reason in _dropped(withdrawn)
    )
    assert not any(
        reason.endswith(UNSEEDED_TARGET_STATE_CODE) for reason in _dropped(kept)
    )
