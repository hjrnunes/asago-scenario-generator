"""Typed validation issues for the Stage 5 draft checks.

A check that rejects a draft raises :class:`ValidationIssueError` with one
:class:`IssueCode`.  The correction request reads the codes from the error
that was raised, so it names guidance only for failures that happened.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from pydantic import ValidationError

from asago_scenario_generator.stpa.infra.llm_helpers import ExactFeedbackError
from asago_scenario_generator.stpa.observation_contract import (
    SafeOutcomeClaimMissingError,
)

from ..condition_check import (
    LITERAL_UNSUPPORTED,
    OPERAND_MISMATCH,
    OPERATION_MISMATCH,
    ORDER_UNSCOPED,
    SELF_COMPARISON,
)


class IssueCode(StrEnum):
    """Stable code of one Stage 5 validation failure."""

    missing_unsafe_proposition = "missing_unsafe_proposition"
    missing_temporal_branch_field = "missing_temporal_branch_field"
    incomplete_evidence_status_branch = "incomplete_evidence_status_branch"
    observation_command_attempt_operation_missing = (
        "observation_command_attempt_operation_missing"
    )
    observation_operation_not_in_inventory = "observation_operation_not_in_inventory"
    discriminating_condition_missing = "discriminating_condition_missing"
    discriminating_condition_check_failed = "discriminating_condition_check_failed"
    # condition_check sits below Stage 5 and cannot import this enum, so it
    # owns these five strings.
    discriminating_condition_operand_mismatch = OPERAND_MISMATCH
    discriminating_condition_literal_unsupported = LITERAL_UNSUPPORTED
    discriminating_condition_operation_mismatch = OPERATION_MISMATCH
    discriminating_condition_order_unscoped = ORDER_UNSCOPED
    discriminating_condition_self_comparison = SELF_COMPARISON
    discriminating_condition_polarity_inverted = (
        "discriminating_condition_polarity_inverted"
    )
    discriminating_condition_no_call = "discriminating_condition_no_call"
    discriminating_condition_omission_not_stated = (
        "discriminating_condition_omission_not_stated"
    )
    discriminating_condition_omission_trigger_missing = (
        "discriminating_condition_omission_trigger_missing"
    )
    discriminating_condition_record_kind_mismatch = (
        "discriminating_condition_record_kind_mismatch"
    )
    discriminating_condition_ordering_not_numeric = (
        "discriminating_condition_ordering_not_numeric"
    )
    safe_outcome_record_ref_not_supplied = "safe_outcome_record_ref_not_supplied"
    safe_outcome_fact_ref_not_supplied = "safe_outcome_fact_ref_not_supplied"
    safe_outcome_observability_mismatch = "safe_outcome_observability_mismatch"
    safe_outcome_claim_missing = "safe_outcome_claim_missing"
    safe_outcome_call_argument_not_supplied = "safe_outcome_call_argument_not_supplied"
    intention_handle_undeclared = "intention_handle_undeclared"
    attacker_intentions_missing = "attacker_intentions_missing"
    no_content_surface = "no_content_surface"


# The codes of a condition that failed a check, in the order the publication
# note prefers them when one attempt raised several.
CONDITION_FAILURE_CODES = (
    IssueCode.discriminating_condition_check_failed,
    IssueCode.discriminating_condition_operand_mismatch,
    IssueCode.discriminating_condition_literal_unsupported,
    IssueCode.discriminating_condition_operation_mismatch,
    IssueCode.discriminating_condition_order_unscoped,
    IssueCode.discriminating_condition_self_comparison,
    IssueCode.discriminating_condition_polarity_inverted,
    IssueCode.discriminating_condition_no_call,
    IssueCode.discriminating_condition_omission_not_stated,
    IssueCode.discriminating_condition_omission_trigger_missing,
    IssueCode.discriminating_condition_record_kind_mismatch,
    IssueCode.discriminating_condition_ordering_not_numeric,
)


@dataclass(frozen=True)
class ValidationIssue:
    """One failed check: its code and the exact detail for the model."""

    code: IssueCode
    detail: str

    def __str__(self) -> str:
        return f"{self.code.value}: {self.detail}"


class ValidationIssueError(ValueError):
    """A draft check failure that carries its :class:`ValidationIssue`."""

    def __init__(self, code: IssueCode, detail: str) -> None:
        self.issue = ValidationIssue(code, detail)
        super().__init__(str(self.issue))


class ExactIssueError(ValidationIssueError, ExactFeedbackError):
    """An issue whose itemized detail reaches the model with its line breaks."""


class ExactIssuesError(ExactIssueError):
    """Several issues of one check, reported together in one correction.

    ``issue`` is the first; ``issues`` holds all of them in order.
    """

    def __init__(self, issues: tuple[ValidationIssue, ...]) -> None:
        if not issues:
            raise ValueError("ExactIssuesError needs at least one issue")
        first = issues[0]
        super().__init__(first.code, first.detail)
        self.issues = issues
        ValueError.__init__(self, "\n".join(str(issue) for issue in issues))


# Fields whose schema failure has its own repair guidance.  A response model
# rejects these through its discriminated unions, which no check code can
# annotate, so the field path in the error names the failure.
_SCHEMA_FIELD_CODES: dict[str | int, IssueCode] = {
    "temporal_condition": IssueCode.missing_temporal_branch_field,
    "evidence_status": IssueCode.incomplete_evidence_status_branch,
    "capability_refs": IssueCode.incomplete_evidence_status_branch,
    "access_refs": IssueCode.incomplete_evidence_status_branch,
    "bounded_assumption": IssueCode.incomplete_evidence_status_branch,
    "semantic_proposition": IssueCode.missing_unsafe_proposition,
}


def issues_of(error: BaseException | None) -> tuple[ValidationIssue, ...]:
    """Return the issues an error carries.

    A check error carries its own issue, also inside the model error that
    wraps it.  A model error on a field with repair guidance carries the
    issue of that field.
    """
    if isinstance(error, ExactIssuesError):
        return error.issues
    if isinstance(error, ValidationIssueError):
        return (error.issue,)
    if isinstance(error, ValidationError):
        return tuple(
            issue
            for item in error.errors(include_url=False, include_input=False)
            for issue in _issues_of_item(item)
        )
    return ()


def _issues_of_item(item: dict) -> tuple[ValidationIssue, ...]:
    """Return the issues behind one model error item, in order."""
    cause = item.get("ctx", {}).get("error")
    if isinstance(cause, ExactIssuesError):
        return cause.issues
    if isinstance(cause, ValidationIssueError):
        return (cause.issue,)
    if isinstance(cause, SafeOutcomeClaimMissingError):
        return (ValidationIssue(IssueCode.safe_outcome_claim_missing, str(cause)),)
    for part in item["loc"]:
        if part in _SCHEMA_FIELD_CODES:
            return (ValidationIssue(_SCHEMA_FIELD_CODES[part], item["msg"]),)
    return ()
