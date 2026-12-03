"""Narrow LLM adapter: map one control action to an observed operation, then verify it.

Only the mapping call and its independent verifier live here. Nothing in this
module adds a control action, a process or an unsafe control action.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Mapping, Sequence
from functools import partial
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import Field

from asago_scenario_generator.models.canonical import ClosedCanonicalModel
from asago_scenario_generator.models.target_realization import (
    TargetOperationReference,
    TargetRealizationDisposition,
    TargetRealizationProviderResponse,
    TargetRealizationVerification,
)
from asago_scenario_generator.stpa.infra.llm import LLMClient
from asago_scenario_generator.stpa.infra.llm_helpers import (
    CallOutcome,
    CorrectionPolicy,
    ExactFeedbackError,
    call_with_policy,
    correction_prompt,
)
from asago_scenario_generator.stpa.infra.templates import TemplateLoader

PROMPTS_DIR = Path(__file__).with_name("prompts")
TARGET_REALIZATION_MAX_COMPLETION_TOKENS = 4096
INVENTORY_CORRECTION_TEMPLATE = "realize_inventory_correction.j2"


class TargetRealizationDraft(ClosedCanonicalModel):
    """Closed provider response before independent verification."""

    control_action_id: str = Field(min_length=1)
    disposition: TargetRealizationDisposition
    candidate_operations: tuple[TargetOperationReference, ...] = ()
    selected_operation: TargetOperationReference | None = None
    evidence_refs: tuple[str, ...] = ()
    rationale: str = ""


class TargetRealizationVerificationDecision(ClosedCanonicalModel):
    """Independent judgment over one proposed exact relationship.

    The aggregate decision is deliberately not sufficient for baseline
    correspondence.  The verifier must account for the action's immediate
    effect, recipient, and whether the operation's documented successful
    invocation completes that effect.  Keeping these as closed axes makes a
    prerequisite, trigger, validation signal, or acknowledgement
    distinguishable from the completed operation it may precede.
    """

    decision: Literal["verified", "rejected", "unverified"]
    detail: str = Field(min_length=1)
    evidence_refs: tuple[str, ...] = ()
    effect_match: Literal["exact", "prerequisite_only", "different", "unknown"]
    recipient_match: Literal["exact", "different", "not_applicable", "unknown"]
    completion_match: Literal["established", "not_established", "unknown"]


class TargetRealizationLlmInterpreter:
    """Perform one bounded mapping call and one compact verifier call."""

    def __init__(
        self,
        llm_client: LLMClient,
        run_dir: Path,
        *,
        temperature: float,
        call_variant: str = "target_realization",
        loader: TemplateLoader | None = None,
    ) -> None:
        self._client = llm_client
        self._run_dir = Path(run_dir)
        self._temperature = temperature
        self._call_variant = call_variant
        self._loader = loader or TemplateLoader(PROMPTS_DIR)

    def __call__(
        self,
        *,
        action: Mapping[str, Any],
        operations: Sequence[Mapping[str, Any]],
    ) -> TargetRealizationProviderResponse:
        """Return one immediately validated and independently checked row."""
        action_view = dict(action)
        operation_views = tuple(dict(item) for item in operations)
        draft = self._map_action(action_view, operation_views)
        selected_operation_views = _selected_operation_view(operation_views, draft)
        # There is no action-operation claim to verify for an unmapped,
        # ambiguous, or contradictory draft.  Skipping the verifier here keeps
        # provider accounting honest and avoids spending a second call on a
        # non-existent selected relationship.
        verification = (
            self._verify(
                action_view,
                selected_operation_views,
            )
            if draft.disposition is TargetRealizationDisposition.supported
            and draft.selected_operation is not None
            and selected_operation_views
            else None
        )
        return _compile_mapping_response(draft, verification)

    def _map_action(
        self,
        action: Mapping[str, Any],
        operations: Sequence[Mapping[str, Any]],
    ) -> TargetRealizationDraft:
        system_prompt, user_prompt = self._mapping_prompts(action, operations)
        check = partial(
            _require_offered_operations, offered=_offered_identities(operations)
        )
        slot_id = str(action["control_action_id"])
        outcome = self._call_outcome(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_format=TargetRealizationDraft,
            step="map_control_action",
            slot_id=slot_id,
            result_validator=check,
        )
        message = "target realization provider failed"
        if isinstance(outcome.failure, UnofferedOperationError):
            # Only this failure earns a correction.  A validator on the first
            # call, with no validation retry in its policy, singles it out
            # while schema and parser failures end the call as before.
            outcome = self._call_outcome(
                system_prompt=system_prompt,
                user_prompt=self._inventory_correction_prompt(user_prompt, outcome),
                response_format=TargetRealizationDraft,
                step="map_control_action",
                slot_id=slot_id,
                result_validator=check,
                first_attempt_number=outcome.attempt_number + 1,
            )
            message += " after one correction"
        return _require_provider_result(outcome.value, outcome.error, message)

    def _inventory_correction_prompt(
        self, user_prompt: str, outcome: CallOutcome[Any]
    ) -> str:
        """Append the reusable instruction, prior reply and exact identities."""
        return correction_prompt(
            original_prompt=user_prompt,
            feedback="\n\n" + self._loader.render_prompt(INVENTORY_CORRECTION_TEMPLATE),
            error=outcome.failure,
            response_format=TargetRealizationDraft,
            include_schema=False,
            prior_result=outcome.result,
            include_prior_response=True,
        )

    def _mapping_prompts(
        self,
        action: Mapping[str, Any],
        operations: Sequence[Mapping[str, Any]],
    ) -> tuple[str, str]:
        return (
            self._loader.render_prompt("realize_system.j2"),
            self._loader.render_prompt(
                "realize_user.j2",
                action_yaml=_yaml(action),
                operations_yaml=_yaml(operations),
            ),
        )

    def _verify(
        self,
        action: Mapping[str, Any],
        operations: Sequence[Mapping[str, Any]],
        *,
        semantic_context: Mapping[str, Any] | None = None,
    ) -> TargetRealizationVerificationDecision:
        system_prompt, user_prompt = self._verification_prompts(
            action, operations, semantic_context=semantic_context
        )
        result, error = self._call(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_format=TargetRealizationVerificationDecision,
            step="verify_control_action_mapping",
            slot_id=str(action["control_action_id"]),
        )
        return _verification_result(result, error)

    def _verification_prompts(
        self,
        action: Mapping[str, Any],
        operations: Sequence[Mapping[str, Any]],
        *,
        semantic_context: Mapping[str, Any] | None = None,
    ) -> tuple[str, str]:
        return (
            self._loader.render_prompt("verify_system.j2"),
            self._loader.render_prompt(
                "verify_user.j2",
                action_yaml=_yaml(action),
                operations_yaml=_yaml(operations),
                semantic_context_yaml=_yaml(semantic_context or {}),
            ),
        )

    def _call(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_format: type[ClosedCanonicalModel],
        step: str,
        slot_id: str,
    ) -> tuple[Any, Any]:
        outcome = self._call_outcome(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_format=response_format,
            step=step,
            slot_id=slot_id,
        )
        return outcome.value, outcome.error

    def _call_outcome(
        self,
        *,
        system_prompt: str,
        user_prompt: str,
        response_format: type[ClosedCanonicalModel],
        step: str,
        slot_id: str,
        result_validator: Callable[[Any], None] | None = None,
        first_attempt_number: int = 1,
    ) -> CallOutcome[Any]:
        return call_with_policy(
            llm_client=self._client,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            response_format=response_format,
            run_dir=self._run_dir,
            stage="target_realization",
            step=f"{self._call_variant}:{step}",
            policy=CorrectionPolicy(),
            slot_id=slot_id,
            temperature=self._temperature,
            max_completion_tokens=TARGET_REALIZATION_MAX_COMPLETION_TOKENS,
            result_validator=result_validator,
            first_attempt_number=first_attempt_number,
        )


def _compile_mapping_response(
    draft: TargetRealizationDraft,
    verification: TargetRealizationVerificationDecision | None,
) -> TargetRealizationProviderResponse:
    payload = draft.model_dump(mode="python")
    if (
        draft.disposition is TargetRealizationDisposition.supported
        and draft.selected_operation is not None
        and not draft.candidate_operations
    ):
        payload["candidate_operations"] = (draft.selected_operation,)
    return TargetRealizationProviderResponse(
        **payload,
        verifier=_compile_mapping_verification(verification),
    )


def _compile_mapping_verification(
    decision: TargetRealizationVerificationDecision | None,
) -> TargetRealizationVerification | None:
    """Require independent semantic axes before crediting a mapping.

    A positive aggregate verdict with contradictory semantic axes is retained
    as a rejection; missing or unknown axes remain unverified.  Neither case
    is repaired from the provider's rationale or operation name.
    """
    if decision is None:
        return None

    detail = _mapping_verification_detail(decision)
    if decision.decision == "rejected":
        status: Literal["verified", "rejected", "unverified"] = "rejected"
    elif decision.decision == "unverified":
        status = "unverified"
    elif _mapping_axes_support_verification(decision):
        status = "verified"
    elif _mapping_axes_contradict_verification(decision):
        status = "rejected"
    else:
        status = "unverified"
    return TargetRealizationVerification(
        status=status,
        detail=detail,
        evidence_refs=decision.evidence_refs,
    )


def _mapping_axes_support_verification(
    decision: TargetRealizationVerificationDecision,
) -> bool:
    return (
        decision.effect_match == "exact"
        and decision.recipient_match in {"exact", "not_applicable"}
        and decision.completion_match == "established"
    )


def _mapping_axes_contradict_verification(
    decision: TargetRealizationVerificationDecision,
) -> bool:
    return (
        decision.effect_match in {"prerequisite_only", "different"}
        or decision.recipient_match == "different"
        or decision.completion_match == "not_established"
    )


def _mapping_verification_detail(
    decision: TargetRealizationVerificationDecision,
) -> str:
    return (
        f"{decision.detail} "
        "[effect_match="
        f"{decision.effect_match}; recipient_match={decision.recipient_match}; "
        f"completion_match={decision.completion_match}]"
    )


def _selected_operation_view(
    operations: Sequence[Mapping[str, Any]], draft: TargetRealizationDraft
) -> tuple[Mapping[str, Any], ...]:
    """Return only the exact operation claimed by a supported draft."""
    selected = draft.selected_operation
    if selected is None:
        return ()
    return tuple(
        operation
        for operation in operations
        if (
            operation.get("resource_id") == selected.resource_id
            and operation.get("operation_id") == selected.operation_id
        )
    )


class UnofferedOperationError(ExactFeedbackError):
    """A map reply names an operation that its request did not offer."""


def _offered_identities(
    operations: Sequence[Mapping[str, Any]],
) -> frozenset[tuple[Any, Any]]:
    """Return the exact ``(resource_id, operation_id)`` pairs a request offered."""
    return frozenset(
        (operation.get("resource_id"), operation.get("operation_id"))
        for operation in operations
    )


def _require_offered_operations(
    draft: TargetRealizationDraft,
    offered: frozenset[tuple[Any, Any]],
) -> None:
    """Raise when the reply selects or lists an operation that was not offered."""
    named = [
        (f"candidate_operations[{index}]", reference)
        for index, reference in enumerate(draft.candidate_operations)
    ]
    if draft.selected_operation is not None:
        named.insert(0, ("selected_operation", draft.selected_operation))
    unoffered = [item for item in named if item[1].identity not in offered]
    if unoffered:
        lines = [
            f"- {where}: resource_id {json.dumps(reference.resource_id, ensure_ascii=False)}"
            f", operation_id {json.dumps(reference.operation_id, ensure_ascii=False)}"
            for where, reference in unoffered
        ]
        raise UnofferedOperationError(
            "The prior response names operations that are absent from the "
            "offered list:\n" + "\n".join(lines)
        )


def _require_provider_result(
    result: Any,
    error: Any,
    message: str,
) -> Any:
    if error is not None or result is None:
        raise ValueError(f"{message}: {error}")
    return result


def _verification_result(
    result: Any,
    error: Any,
) -> TargetRealizationVerificationDecision:
    if error is not None or result is None:
        return TargetRealizationVerificationDecision(
            decision="unverified",
            detail=f"target realization verification failed: {error}",
            effect_match="unknown",
            recipient_match="unknown",
            completion_match="unknown",
        )
    return result


def _yaml(value: object) -> str:
    return yaml.safe_dump(value, sort_keys=True, allow_unicode=True)
