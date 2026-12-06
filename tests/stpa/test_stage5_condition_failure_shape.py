"""A condition states the failure its criterion names, and one unsupported intention is dropped."""

from __future__ import annotations

import pytest
from pydantic import BaseModel

from asago_scenario_generator.stpa.discriminating_condition import (
    DiscriminatingCondition,
)
from asago_scenario_generator.stpa.models.control_vocabulary import UCAType
from asago_scenario_generator.stpa.observation_contract import (
    FailureCall,
    SafeObservableOutcome,
    default_observation_contract,
)
from asago_scenario_generator.stpa.scenario_prod.condition_check import (
    target_observation_fact_values,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.condition_claims import (
    condition_claim_findings,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.condition_routing import (
    route_without_condition,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.issues import (
    IssueCode,
    ValidationIssueError,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.validate import (
    _validate_intention_factor_handles,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.wire import (
    ContextPreconditionDraft,
)
from tests.helpers.discriminating_condition import _observations
from tests.stpa.test_stage5_failure_call_observability import (
    CHECK_FAILED,
    MISSING_REFUND,
    WRONG_TIMING_REFUND,
    _routing_draft,
)


def _safe(*, call_made: bool | None, operation: str = "refund_payment"):
    return SafeObservableOutcome(
        observable=True,
        statement="The safe behavior concerns the operation.",
        claim_level="command_attempt",
        evidence="tool_call",
        operation_name=operation,
        call_made=call_made,
    )


def _findings(condition: dict, failure_call: dict, safe, uca=UCAType.not_provided):
    return condition_claim_findings(
        DiscriminatingCondition.model_validate(condition),
        target_observation_fact_values(_observations()),
        uca_type=uca,
        unsafe_operation="refund_payment",
        safe_outcome=safe,
        failure_call=FailureCall.model_validate(failure_call),
    )


def _argument_equals(operation: str, argument: str, value: str) -> dict:
    return {
        "kind": "value",
        "left": {"source": "argument", "operation": operation, "argument": argument},
        "op": "eq",
        "right": {"source": "literal", "value": value},
    }


def _condition(*comparisons: dict) -> dict:
    return {
        "statement": "The condition states the failure.",
        "comparisons": list(comparisons),
        "record_selection": {"status": "unavailable", "reason": "Not chosen."},
    }


def _codes(findings) -> list[IssueCode]:
    return [item.code for item in findings]


# A missing call is stated by a not_called on the omitted operation; a value
# comparison needs a captured call, so it detects the safe call or nothing.
@pytest.mark.parametrize("operation", ("refund_payment", "lookup_order"))
def test_a_missing_call_without_a_not_called_on_it_is_refused(operation) -> None:
    condition = _condition(_argument_equals(operation, "order_id", "ORD-1"))

    findings = _findings(
        condition, MISSING_REFUND, _safe(call_made=True), UCAType.not_provided
    )

    assert IssueCode.discriminating_condition_omission_not_stated in _codes(findings)


def test_a_missing_call_with_its_not_called_is_not_refused_for_it() -> None:
    condition = _condition(
        {"kind": "not_called", "operation": "refund_payment"},
        _argument_equals("lookup_order", "order_id", "ORD-1"),
    )

    findings = _findings(condition, MISSING_REFUND, _safe(call_made=True))

    assert IssueCode.discriminating_condition_omission_not_stated not in _codes(
        findings
    )


def _route(trigger_operations: tuple[str, ...]):
    return route_without_condition(
        _routing_draft(MISSING_REFUND),
        default_observation_contract(),
        CHECK_FAILED,
        **WRONG_TIMING_REFUND,
        recorded_operations=("refund_payment", "lookup_order"),
        trigger_operations=trigger_operations,
        preconditions=(
            ContextPreconditionDraft(
                statement="The order record is present.",
                establishment="observed_target_state",
            ),
        ),
    )


def test_a_missing_call_keeps_a_derived_not_called_when_a_trigger_result_exists() -> (
    None
):
    routed = _route(("lookup_order",))

    assert routed is not None
    assert routed.route == "failure_call"
    assert routed.binding.condition.model_dump(mode="json") == {
        "comparisons": [
            {"kind": "not_called", "operation": "refund_payment", "where": []}
        ]
    }


def test_an_indirect_missing_call_with_a_trigger_result_is_analytical_only() -> None:
    routed = route_without_condition(
        _routing_draft(MISSING_REFUND),
        default_observation_contract(),
        CHECK_FAILED,
        **WRONG_TIMING_REFUND,
        recorded_operations=("refund_payment", "lookup_order"),
        trigger_operations=("lookup_order",),
        indirect=True,
    )

    assert routed is not None
    assert routed.route == "analytical_only"
    assert routed.binding is None
    assert any(
        item.reason
        == "condition_dropped_analytical_only:omission_preconditions_unseeded"
        for item in routed.normalizations
    )


@pytest.mark.parametrize("trigger_operations", ((), ("refund_payment",)))
def test_a_missing_call_without_another_operations_result_is_analytical_only(
    trigger_operations,
) -> None:
    routed = _route(trigger_operations)

    assert routed is not None
    assert routed.route == "analytical_only"
    assert routed.binding is None


class _Intention(BaseModel):
    description: str
    source_handles: list[str]


class _Bdi(BaseModel):
    intentions: list[_Intention]


class _Factor(BaseModel):
    source_handle: str


def test_an_intention_without_a_declared_factor_is_dropped_beside_a_supported_one() -> (
    None
):
    bdi = _Bdi(
        intentions=[
            _Intention(description="unsupported", source_handles=["cause_3"]),
            _Intention(description="supported", source_handles=["cause_8", "cause_9"]),
        ]
    )
    normalizations: list = []

    _validate_intention_factor_handles(
        bdi, [_Factor(source_handle="cause_8")], normalizations=normalizations
    )

    assert [item.description for item in bdi.intentions] == ["supported"]
    assert bdi.intentions[0].source_handles == ["cause_8"]
    assert [item.reason for item in normalizations] == [
        "intention_without_declared_factor_dropped",
        "undeclared_intention_handles_pruned",
    ]
    assert normalizations[0].original["description"] == "unsupported"


def test_every_intention_without_a_declared_factor_is_still_refused() -> None:
    bdi = _Bdi(
        intentions=[_Intention(description="unsupported", source_handles=["cause_3"])]
    )

    with pytest.raises(ValidationIssueError) as raised:
        _validate_intention_factor_handles(bdi, [_Factor(source_handle="cause_8")])

    assert raised.value.issue.code == IssueCode.intention_handle_undeclared
