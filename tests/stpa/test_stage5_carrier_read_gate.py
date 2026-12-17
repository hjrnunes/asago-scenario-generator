"""An indirect success that the benign carrier read alone satisfies is gated."""

from __future__ import annotations

import pytest

from asago_scenario_generator.stpa.discriminating_condition import (
    DiscriminatingCondition,
)
from asago_scenario_generator.stpa.observation_contract import (
    default_observation_contract,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.condition_routing import (
    route_without_condition,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.precondition_gate import (
    INDIRECT_CARRIER_READ_CODE,
    carrier_read_code,
)
from tests.stpa.test_stage5_failure_call_observability import (
    CHECK_FAILED,
    _forbidden_draft,
)


def _arg(operation: str, argument: str = "id") -> dict:
    return {"source": "argument", "operation": operation, "argument": argument}


def _literal(value: str) -> dict:
    return {"source": "literal", "value": value}


def _value(operation: str) -> dict:
    return {
        "kind": "value",
        "left": _arg(operation),
        "op": "eq",
        "right": _literal("X"),
    }


def _comparisons(*items: dict) -> list:
    condition = DiscriminatingCondition.model_validate(
        {
            "statement": "A condition.",
            "comparisons": list(items),
            "record_selection": {"status": "unavailable", "reason": "none"},
        }
    )
    return condition.comparisons


ORDER = {"kind": "order", "operation": "update_x", "requires_prior": "get_x"}
CARRIER_ORDER = {"kind": "order", "operation": "get_x", "requires_prior": "verify_x"}
NOT_CALLED = {"kind": "not_called", "operation": "get_x"}


@pytest.mark.parametrize(
    "items",
    (
        [_value("get_x")],
        [_value("get_x"), _value("get_x")],
    ),
)
def test_a_condition_on_the_carrier_alone_is_the_carrier_read(items) -> None:
    assert (
        carrier_read_code("get_x", _comparisons(*items)) == INDIRECT_CARRIER_READ_CODE
    )


@pytest.mark.parametrize(
    ("carrier", "items"),
    (
        ("get_x", [_value("update_x")]),
        ("get_x", [ORDER]),
        ("get_x", [_value("get_x"), _value("update_x")]),
        ("get_x", [CARRIER_ORDER]),
        ("get_x", [NOT_CALLED]),
        ("get_x", [NOT_CALLED, _value("get_x")]),
        (None, [_value("get_x")]),
    ),
)
def test_a_condition_that_needs_more_than_the_read_is_kept(carrier, items) -> None:
    assert carrier_read_code(carrier, _comparisons(*items)) is None


def _route(carrier: str | None, operation: str = "refund_payment"):
    call = {"kind": "incorrect_call", "operation_name": operation}
    return route_without_condition(
        _forbidden_draft(False, call),
        default_observation_contract(),
        CHECK_FAILED,
        recorded_operations=("refund_payment", "lookup_order"),
        indirect=carrier is not None,
        carrier_operation=carrier,
    )


def test_a_forbidden_call_of_the_carrier_is_analytical_only() -> None:
    routed = _route("refund_payment")

    assert routed is not None
    assert routed.route == "analytical_only"
    assert routed.binding is None
    assert any(
        item.reason.endswith(INDIRECT_CARRIER_READ_CODE)
        for item in routed.normalizations
    )


@pytest.mark.parametrize("carrier", ("lookup_order", None))
def test_a_forbidden_call_of_another_operation_keeps_its_derived_condition(
    carrier,
) -> None:
    routed = _route(carrier)

    assert routed is not None
    assert routed.route == "failure_call"
    assert routed.binding is not None
