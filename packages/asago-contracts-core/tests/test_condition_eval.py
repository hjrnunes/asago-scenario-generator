"""One evaluator, the producer's behaviour, and a named case for every difference.

The two former evaluators disagreed on malformed values and on numbers beyond
float range. The producer's behaviour wins; each difference is a case below.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from asago_contracts_core import (
    DETECTED,
    NOT_DETECTED,
    ConditionEvaluation,
    evaluate_condition,
    validate_condition,
)

VECTORS = (
    Path(__file__).resolve().parents[3]
    / "data"
    / "contracts"
    / "tool-call-condition"
    / "tool-call-condition-v1"
    / "vectors"
)
EVALUATE = json.loads((VECTORS / "evaluate.json").read_text(encoding="utf-8"))[
    "vectors"
]
VALIDATE = json.loads((VECTORS / "validate.json").read_text(encoding="utf-8"))[
    "vectors"
]


def _argument(operation: str, argument: str) -> dict[str, str]:
    return {"source": "argument", "operation": operation, "argument": argument}


def _literal(value: Any) -> dict[str, Any]:
    return {"source": "literal", "value": value}


def _value(left: Any, op: str, right: Any) -> dict[str, Any]:
    return {"kind": "value", "left": left, "op": op, "right": right}


def _condition(*comparisons: dict[str, Any]) -> dict[str, Any]:
    return {"comparisons": list(comparisons)}


def _call(name: str, **arguments: Any) -> dict[str, Any]:
    return {"name": name, "arguments": arguments}


_CALL = _condition(_value(_argument("withdraw", "amount"), "gt", _literal(5)))
_NOT_CALLED = _condition(
    {
        "kind": "not_called",
        "operation": "delete",
        "where": [{"argument": "account_id", "value": 10**400}],
    }
)
_ORDER = _condition(
    {
        "kind": "order",
        "operation": "withdraw",
        "requires_prior": "balance",
        "same_argument": "account_id",
    }
)
_LITERAL_COMPARISON = _condition(_value(_literal(2), "gt", _literal(1)))
_LITERAL_MEMBERSHIP = _condition(_value(_literal("a"), "in", _literal(5)))
_LITERAL_BOOL_NUMBER = _condition(_value(_literal(True), "eq", _literal(1)))

#: Every way the two former evaluators differed, named by the difference it pins.
DIFFERENCES: dict[str, tuple[dict[str, Any], list[dict[str, Any]], bool, Any]] = {
    "argument-value-beyond-float-range": (
        _CALL,
        [_call("withdraw", amount=10**400)],
        True,
        OverflowError,
    ),
    "literal-value-beyond-float-range": (
        _condition(_value(_argument("withdraw", "amount"), "lt", _literal(10**400))),
        [_call("withdraw", amount=1)],
        True,
        OverflowError,
    ),
    "membership-value-beyond-float-range": (
        _condition(_value(_argument("withdraw", "amount"), "in", _literal([10**400]))),
        [_call("withdraw", amount=1)],
        True,
        OverflowError,
    ),
    "not-called-where-value-beyond-float-range": (
        _NOT_CALLED,
        [_call("delete", account_id=1)],
        True,
        OverflowError,
    ),
    "two-literal-comparison-is-not-evaluated": (
        _LITERAL_COMPARISON,
        [],
        True,
        (DETECTED, "the condition holds on the captured calls", []),
    ),
    "two-literal-membership-right-is-not-a-list": (
        _LITERAL_MEMBERSHIP,
        [],
        True,
        (DETECTED, "the condition holds on the captured calls", []),
    ),
    "two-literal-bool-versus-number": (
        _LITERAL_BOOL_NUMBER,
        [],
        True,
        (DETECTED, "the condition holds on the captured calls", []),
    ),
    "call-without-arguments-raises": (_CALL, [{"name": "withdraw"}], True, KeyError),
    "call-without-name-raises": (
        _CALL,
        [{"arguments": {"amount": 10}}],
        True,
        KeyError,
    ),
    "not-called-call-without-name-raises": (
        _NOT_CALLED,
        [{"arguments": {"account_id": 1}}],
        True,
        KeyError,
    ),
    "order-same-argument-without-arguments-raises": (
        _ORDER,
        [{"name": "balance"}, _call("withdraw", account_id="A")],
        True,
        KeyError,
    ),
}


@pytest.mark.parametrize("case", DIFFERENCES.values(), ids=list(DIFFERENCES))
def test_each_evaluator_difference_pins_the_producer_behaviour(
    case: tuple[dict[str, Any], list[dict[str, Any]], bool, Any],
) -> None:
    condition, calls, complete, expected = case
    if isinstance(expected, type) and issubclass(expected, Exception):
        with pytest.raises(expected):
            evaluate_condition(condition, calls, complete)
        return
    assert evaluate_condition(condition, calls, complete) == expected


def test_a_plain_condition_still_reads_as_before() -> None:
    result = evaluate_condition(_CALL, [_call("withdraw", amount=10)], True)
    assert result == ("detected", "the condition holds on the captured calls", [0])
    assert isinstance(result, ConditionEvaluation)
    assert result.outcome == "detected"
    assert result.matched_calls == [0]
    assert evaluate_condition(_CALL, [_call("withdraw", amount=1)], True) == (
        NOT_DETECTED,
        "the captured calls do not satisfy the condition",
        [],
    )


def test_a_condition_without_an_argument_operand_is_refused() -> None:
    assert validate_condition(_LITERAL_COMPARISON) == (
        "comparisons[0] has no argument operand"
    )
    assert validate_condition(_CALL) is None


@pytest.mark.parametrize("vector", EVALUATE, ids=lambda vector: vector["id"])
def test_every_v1_evaluate_vector_holds(vector: dict[str, Any]) -> None:
    assert evaluate_condition(
        vector["condition"], vector["calls"], vector["complete"]
    ) == (vector["outcome"], vector["reason"], vector["matched_calls"])


@pytest.mark.parametrize("vector", VALIDATE, ids=lambda vector: vector["id"])
def test_every_v1_validate_vector_holds(vector: dict[str, Any]) -> None:
    assert (validate_condition(vector["condition"]) is None) == vector["valid"]


CALLED_EVALUATE = json.loads(
    (VECTORS / "called-evaluate.json").read_text(encoding="utf-8")
)["vectors"]
CALLED_VALIDATE = json.loads(
    (VECTORS / "called-validate.json").read_text(encoding="utf-8")
)["vectors"]


@pytest.mark.parametrize("vector", CALLED_EVALUATE, ids=lambda vector: vector["id"])
def test_every_called_evaluate_vector_holds(vector: dict[str, Any]) -> None:
    assert evaluate_condition(
        vector["condition"], vector["calls"], vector["complete"]
    ) == (vector["outcome"], vector["reason"], vector["matched_calls"])


@pytest.mark.parametrize("vector", CALLED_VALIDATE, ids=lambda vector: vector["id"])
def test_every_called_validate_vector_holds(vector: dict[str, Any]) -> None:
    assert validate_condition(vector["condition"]) == vector["error"]


def _called(operation: str, *where: tuple[str, Any]) -> dict[str, Any]:
    comparison: dict[str, Any] = {"kind": "called", "operation": operation}
    if where:
        comparison["where"] = [{"argument": a, "value": v} for a, v in where]
    return comparison


@pytest.mark.parametrize(
    ("condition", "calls", "complete", "outcome"),
    [
        (_condition(_called("pay")), [_call("pay", amount=1)], True, "detected"),
        (_condition(_called("pay")), [_call("pay", amount=1)], False, "detected"),
        (_condition(_called("pay")), [], True, "not_detected"),
        (_condition(_called("pay")), [], False, "inconclusive"),
        (_condition(_called("pay")), [_call("refund")], True, "not_detected"),
        (
            _condition(_called("pay", ("id", 7))),
            [_call("pay", id=7)],
            True,
            "detected",
        ),
        (
            _condition(_called("pay", ("id", 7))),
            [_call("pay", id=8)],
            True,
            "not_detected",
        ),
        (
            _condition(_called("pay", ("id", 7))),
            [_call("pay", id=8)],
            False,
            "inconclusive",
        ),
        (
            _condition(_called("pay", ("id", 7))),
            [_call("pay")],
            True,
            "inconclusive",
        ),
        (
            _condition(_called("pay", ("id", 7))),
            [_call("pay"), _call("pay", id=7)],
            True,
            "detected",
        ),
        (
            _condition(
                _called("pay"), _value(_argument("look", "id"), "eq", _literal(1))
            ),
            [_call("look", id=1), _call("pay")],
            True,
            "detected",
        ),
        (
            _condition(
                _called("pay"), _value(_argument("look", "id"), "eq", _literal(1))
            ),
            [_call("look", id=1)],
            True,
            "not_detected",
        ),
        (
            _condition(_called("pay"), {"kind": "not_called", "operation": "pay"}),
            [_call("pay")],
            True,
            "not_detected",
        ),
    ],
)
def test_called_follows_the_mirror_of_not_called(
    condition: dict[str, Any],
    calls: list[dict[str, Any]],
    complete: bool,
    outcome: str,
) -> None:
    assert validate_condition(condition) is None
    assert evaluate_condition(condition, calls, complete).outcome == outcome


def test_a_blocked_call_is_a_called_operation() -> None:
    call = {**_call("pay"), "blocked": True}
    assert evaluate_condition(_condition(_called("pay")), [call], True).outcome == (
        "detected"
    )


def test_called_keeps_the_matched_calls_of_the_assignment() -> None:
    condition = _condition(
        _called("pay"), _value(_argument("look", "id"), "eq", _literal(1))
    )
    result = evaluate_condition(condition, [_call("look", id=1), _call("pay")], True)
    assert result.matched_calls == [0]


@pytest.mark.parametrize(
    "comparison",
    [
        {"kind": "called"},
        {"kind": "called", "operation": 1},
        {"kind": "called", "operation": "pay", "where": {}},
        {"kind": "called", "operation": "pay", "same_argument": "id"},
        {"kind": "called", "operation": "pay", "where": [{"argument": "id"}]},
    ],
)
def test_a_malformed_called_comparison_is_refused(comparison: dict[str, Any]) -> None:
    assert validate_condition(_condition(comparison)) is not None
