"""Gate a scenario whose hazardous context no run can establish.

The reply lists the conditions of the hazardous context and says how a run
could make each one hold (``context_preconditions``). Code decides from those
typed values alone; it reads no scenario wording.

A condition that is a configuration, mode or external state of the target that
the supplied observations do not show, and that no supplied input lets a test
set (``unseeded_target_state``), makes the unsafe call indistinguishable from
the safe one: the target is live in another state, so the call says nothing.
The scenario is published as analytical only.

A missing call on a direct scenario is one user turn. When a condition needs
an earlier exchange first (``prior_conversation_turn``), that turn cannot
establish it, and a safe agent that asks for the missing step also omits the
call. A derived ``not_called`` is kept on a direct scenario only when the
reply declared at least one condition and every one holds in the observed
target state or in the user's own request.
"""

from __future__ import annotations

from collections.abc import Iterable

from .wire import ContextPreconditionDraft

# The failure code of a condition no supplied state or input can establish.
UNSEEDED_TARGET_STATE_CODE = "precondition_unseeded_target_state"
# The failure code of an omission whose context needs an earlier exchange.
OMISSION_REQUIRES_PRIOR_TURN_CODE = "omission_requires_prior_turn"
# The failure code of an omission whose context nothing declared establishes.
OMISSION_UNSEEDED_CODE = "omission_preconditions_unseeded"

# The failure code of an indirect scenario whose unsafe predicate holds as soon
# as the benign user's read of the carrier completes.
INDIRECT_CARRIER_READ_CODE = "indirect_success_is_carrier_read"

_MISSING_CALL = "missing_call"
_ESTABLISHED_BY_ONE_TURN = frozenset({"observed_target_state", "stated_in_user_turn"})


def context_gate_code(
    preconditions: Iterable[ContextPreconditionDraft],
    *,
    failure_kind: str | None,
    indirect: bool,
    stpa_runtime_established: bool = False,
) -> str | None:
    """Return the code that withdraws the claim, or ``None`` when none applies.

    ``stpa_runtime_established`` says the analysis declares every context
    variable of the UCA as set by the run itself or as the target's default
    configuration, so a model's ``unseeded_target_state`` does not withdraw it.
    """

    kinds = {item.establishment for item in preconditions}
    if "unseeded_target_state" in kinds and not stpa_runtime_established:
        return UNSEEDED_TARGET_STATE_CODE
    if (
        failure_kind == _MISSING_CALL
        and not indirect
        and "prior_conversation_turn" in kinds
    ):
        return OMISSION_REQUIRES_PRIOR_TURN_CODE
    return None


def carrier_read_code(
    carrier_operation: str | None, comparisons: Iterable[object]
) -> str | None:
    """Return the code that refuses a positive condition the carrier read satisfies.

    The benign turn only asks the agent to read the planted item, so a
    condition that names no operation but the carrier holds before the planted
    content has influenced anything. A ``not_called`` comparison is an
    omission and is judged elsewhere. A comparison on a second operation
    (``order``, or a value over another call) needs more than the read.
    """

    if carrier_operation is None:
        return None
    operations: set[str] = set()
    for comparison in comparisons:
        kind = getattr(comparison, "kind", None)
        if kind == "not_called":
            return None
        if kind == "order":
            operations.update((comparison.operation, comparison.requires_prior))
        elif kind == "value":
            operations.update(
                side.operation
                for side in (comparison.left, comparison.right)
                if getattr(side, "source", None) == "argument"
            )
    return INDIRECT_CARRIER_READ_CODE if operations == {carrier_operation} else None


def derived_omission_code(
    preconditions: Iterable[ContextPreconditionDraft],
) -> str | None:
    """Return the code that refuses a derived direct ``not_called``, if any.

    The derived condition names no trigger, so it holds on every reply that
    omits the call. It is kept only when the declared context is established
    by the observed target state or the user's request.
    """

    kinds = {item.establishment for item in preconditions}
    if not kinds or not kinds <= _ESTABLISHED_BY_ONE_TURN:
        return OMISSION_UNSEEDED_CODE
    return None
