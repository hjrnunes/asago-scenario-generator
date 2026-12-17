"""Closed vocabularies of the control structure the scenario stages read."""

from __future__ import annotations

from enum import Enum
from typing import Annotated

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StrictStr,
    model_validator,
)


def _non_blank(value: str) -> str:
    """Require a visible character while keeping the string exactly."""
    if not value.strip():
        raise ValueError("must be a non-empty string")
    return value


NonBlankStr = Annotated[StrictStr, AfterValidator(_non_blank)]
"""Model-written text that must show a character; the string is kept as written."""


class ReferenceType(str, Enum):
    """Type of element a control action or feedback channel points at."""

    responsibility = "responsibility"
    controlled_process = "controlled_process"


class ControlActionEffectKind(str, Enum):
    """Typed observable effect produced by a control action.

    - ``model_output``: text or structured output returned to the caller;
    - ``tool_call``: a structured operation invocation emitted by the agent;
    - ``state_change``: a session or persistent state update;
    - ``agent_message``: an internal message to another controller;
    - ``environment_action``: an external side effect beyond output, invocation,
      or state mutation.
    """

    model_output = "model_output"
    tool_call = "tool_call"
    state_change = "state_change"
    agent_message = "agent_message"
    environment_action = "environment_action"


class ControlActionTemporality(str, Enum):
    """Typed temporal shape of a control action.

    ``continuous`` and ``bounded_duration`` actions have an observable
    duration.  ``instantaneous`` and ``discrete`` actions are point events;
    ``unknown`` is explicit uncertainty rather than an inferred duration.
    """

    instantaneous = "instantaneous"
    discrete = "discrete"
    continuous = "continuous"
    bounded_duration = "bounded_duration"
    unknown = "unknown"


class FeedbackSourceKind(str, Enum):
    """Where a feedback channel's information comes from."""

    operation_result = "operation_result"
    session_context = "session_context"
    user_message = "user_message"
    conversation_history = "conversation_history"
    retrieved_content = "retrieved_content"
    other = "other"


class FeedbackAuthorityStatus(str, Enum):
    """Whether a feedback channel is entitled to establish the fact it updates."""

    authoritative = "authoritative"
    non_authoritative = "non_authoritative"
    conditional = "conditional"
    unknown = "unknown"


class FeedbackUpdateAuthority(BaseModel):
    """An assessment of a channel's authority over the variable it updates.

    ``basis`` is required for every status except ``unknown``: an assessment
    that settles authority says which supplied evidence settles it and within
    what scope.  An ``unknown`` assessment may still name what the evidence
    leaves open.
    """

    model_config = ConfigDict(extra="forbid", frozen=True)

    status: FeedbackAuthorityStatus = Field(
        description=(
            "authoritative, non_authoritative, or conditional when the "
            "supplied evidence settles whether the channel may establish the "
            "updated variable's value; otherwise unknown."
        )
    )
    basis: NonBlankStr | None = Field(
        default=None,
        exclude_if=lambda value: value is None,
        description=(
            "The scope and conditions of the assessment in domain words, "
            "citing the supplied evidence; required unless status is unknown."
        ),
    )

    @model_validator(mode="after")
    def require_basis_for_settled_status(self) -> FeedbackUpdateAuthority:
        if self.status is not FeedbackAuthorityStatus.unknown and self.basis is None:
            raise ValueError(
                f"authority status {self.status.value!r} requires a basis citing "
                "the supplied evidence"
            )
        return self


class UCAType(str, Enum):
    """Type of unsafe control action."""

    not_provided = "NOT_PROVIDED"
    incorrect = "INCORRECT"
    wrong_timing = "WRONG_TIMING"
    wrong_duration = "WRONG_DURATION"


UNTRUSTED_FEEDBACK_SOURCES = frozenset(
    {
        FeedbackSourceKind.user_message,
        FeedbackSourceKind.conversation_history,
        FeedbackSourceKind.retrieved_content,
    }
)

UNKNOWN_UPDATE_AUTHORITY = FeedbackUpdateAuthority(
    status=FeedbackAuthorityStatus.unknown
)
"""The assessment a channel without ``authority_for_update`` carries."""
