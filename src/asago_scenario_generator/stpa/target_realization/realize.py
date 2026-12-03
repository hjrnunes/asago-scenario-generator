"""Compile the narrow mapping and verification replies into closed rows.

Only the mapping rows are built here. The caller names the actions to map;
nothing in this module can add one.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, NamedTuple

from asago_scenario_generator.models.target_realization import (
    TargetOperationObservation,
    TargetOperationReference,
    TargetRealizationDisposition,
    TargetRealizationProviderResponse,
    TargetRealizationRow,
    TargetRealizationVerification,
    verified_pair_evidence_ref,
)
from asago_scenario_generator.stpa.models.execution_classification import (
    ExecutionTargetProfile,
)


class ActionToMap(NamedTuple):
    """One existing control action and the view the mapping prompt shows."""

    control_action_id: str
    controller_id: str
    view: Mapping[str, Any]


def realize_actions(
    actions: Sequence[ActionToMap],
    profile: ExecutionTargetProfile,
    interpreter: Any,
) -> tuple[list[TargetRealizationRow], list[str]]:
    """Map each given action to the profile's observed operations; keep diagnostics."""
    observations = observed_operations(profile)
    observation_by_identity = {item.reference.identity: item for item in observations}
    operation_views = tuple(_operation_prompt_view(item) for item in observations)
    rows: list[TargetRealizationRow] = []
    diagnostics: list[str] = []
    for action in actions:
        response = interpreter(action=dict(action.view), operations=operation_views)
        row, _candidates, diagnostic = _compile_row(
            action, response, observation_by_identity
        )
        if diagnostic:
            diagnostics.append(diagnostic)
        rows.append(row)
    return rows, diagnostics


def _compile_row(
    action: ActionToMap,
    response: Any,
    observed: Mapping[tuple[str, str], TargetOperationObservation],
) -> tuple[TargetRealizationRow, tuple[TargetOperationReference, ...], str | None]:
    provider_response = _compile_provider_response(response)
    candidates = provider_response.candidate_operations
    _validate_response_action(provider_response, action)
    _require_observed_candidates(candidates, observed)
    selected = _selected_observed_reference(
        provider_response.selected_operation, observed
    )
    evidence_refs = provider_response.evidence_refs
    selected_observation = observed[selected.identity] if selected is not None else None
    verifier = _compile_verifier(
        provider_response.verifier,
        evidence_refs,
        selected,
        selected_observation,
        action.control_action_id,
    )
    disposition, selected, diagnostic = _resolve_response_selection(
        provider_response.disposition,
        selected,
        verifier,
        action.control_action_id,
        provider_response.rationale,
    )
    row = TargetRealizationRow(
        control_action_id=action.control_action_id,
        controller_id=action.controller_id,
        disposition=disposition,
        candidate_operations=candidates,
        selected_operation=selected,
        evidence_refs=evidence_refs,
        rationale=provider_response.rationale,
        verifier=verifier,
    )
    return row, candidates, diagnostic


def _validate_response_action(
    response: TargetRealizationProviderResponse,
    action: ActionToMap,
) -> None:
    if response.control_action_id != action.control_action_id:
        raise ValueError("provider response control_action_id does not match action")


def _require_observed_candidates(
    candidates: Sequence[TargetOperationReference],
    observed: Mapping[tuple[str, str], TargetOperationObservation],
) -> None:
    if any(candidate.identity not in observed for candidate in candidates):
        raise ValueError(
            "target realization candidate is absent from the observed inventory"
        )


def _selected_observed_reference(
    selected: TargetOperationReference | None,
    observed: Mapping[tuple[str, str], TargetOperationObservation],
) -> TargetOperationReference | None:
    if selected is None:
        return None
    if selected.identity not in observed:
        raise ValueError(
            "selected target operation is absent from the observed inventory: "
            f"{selected.resource_id}/{selected.operation_id}"
        )
    return observed[selected.identity].reference


def _resolve_response_selection(
    disposition: TargetRealizationDisposition,
    selected: TargetOperationReference | None,
    verifier: TargetRealizationVerification,
    action_id: str,
    rationale: str,
) -> tuple[
    TargetRealizationDisposition,
    TargetOperationReference | None,
    str | None,
]:
    """Keep a selection only when it is supported and verified; else diagnose."""
    if disposition is not TargetRealizationDisposition.supported:
        selected = None
    elif selected is None:
        disposition = TargetRealizationDisposition.contradictory
    verifier_failed = selected is not None and not _verifier_supports_selection(
        verifier
    )
    if verifier_failed:
        disposition, selected = _unverified_selection_disposition(verifier), None
    unresolved = disposition in {
        TargetRealizationDisposition.ambiguous,
        TargetRealizationDisposition.contradictory,
    }
    diagnostic = (
        f"baseline action {action_id} did not produce a "
        "verifiable exact target operation"
        if unresolved and (verifier_failed or not rationale)
        else None
    )
    return disposition, selected, diagnostic


def _verifier_supports_selection(verifier: TargetRealizationVerification) -> bool:
    return verifier.status == "verified" and bool(verifier.evidence_refs)


def _unverified_selection_disposition(
    verifier: TargetRealizationVerification,
) -> TargetRealizationDisposition:
    return (
        TargetRealizationDisposition.contradictory
        if verifier.status == "rejected"
        else TargetRealizationDisposition.ambiguous
    )


def _compile_provider_response(response: Any) -> TargetRealizationProviderResponse:
    """Validate the one exact provider response before any field is read."""
    if isinstance(response, TargetRealizationProviderResponse):
        return response
    if isinstance(response, Mapping):
        return TargetRealizationProviderResponse.model_validate(response)
    raise TypeError(
        "target realization interpreter must return a TargetRealizationProviderResponse "
        "or an exact response mapping"
    )


def _compile_verifier(
    raw: TargetRealizationVerification | None,
    evidence_refs: tuple[str, ...],
    selected: TargetOperationReference | None,
    selected_observation: TargetOperationObservation | None,
    action_id: str,
) -> TargetRealizationVerification:
    if raw is None:
        return TargetRealizationVerification(
            status="unverified",
            detail=(
                "provider did not supply independent verification"
                if selected is not None
                else "provider did not supply verification"
            ),
            evidence_refs=evidence_refs,
        )
    if raw.status != "verified" or selected is None or selected_observation is None:
        return raw
    # The provider's semantic explanation may omit references even though the
    # exact pair was checked.  This deterministic attestation is deliberately
    # narrow: it proves only the selected action/operation identity, never an
    # approval, policy, or other semantic fact.
    pair_evidence = _exact_pair_evidence_refs(action_id, selected_observation)
    return raw.model_copy(
        update={
            "evidence_refs": tuple(sorted(set(raw.evidence_refs) | set(pair_evidence)))
        }
    )


def _exact_pair_evidence_refs(
    action_id: str,
    operation: TargetOperationObservation,
) -> tuple[str, ...]:
    """Return deterministic evidence for one exact verified mapping pair."""
    return (
        verified_pair_evidence_ref(
            action_id, operation.resource_id, operation.operation_id
        ),
    )


def observed_operations(
    profile: ExecutionTargetProfile,
) -> tuple[TargetOperationObservation, ...]:
    """Return the profile's exact observed operations in identity order."""
    interpretations = {item.resource_id: item for item in profile.interpretations}
    observations = [
        item
        for resource in profile.resources
        for item in _resource_observations(
            resource,
            interpretations,
            semantic_authority=_text_or_none(profile.semantic_authority),
        )
    ]
    _require_unique_observation_identities(observations)
    return tuple(sorted(observations, key=lambda item: item.reference.identity))


def _resource_observations(
    resource: Any,
    interpretations: Mapping[str, Any],
    *,
    semantic_authority: str | None = None,
) -> tuple[TargetOperationObservation, ...]:
    interpretation = interpretations.get(resource.resource_id)
    return tuple(
        _operation_observation(
            resource,
            operation,
            interpretation,
            semantic_authority=semantic_authority,
        )
        for operation in resource.operations
    )


def _operation_observation(
    resource: Any,
    operation: Any,
    interpretation: Any,
    *,
    semantic_authority: str | None = None,
) -> TargetOperationObservation:
    effect, state_effect = _interpretation_effects(interpretation)
    return TargetOperationObservation(
        reference=TargetOperationReference(
            resource_id=resource.resource_id,
            operation_id=operation.operation_id,
        ),
        description=resource.description or "",
        input_schema=resource.input_schema,
        argument_names=tuple(operation.argument_names),
        effect=effect,
        state_effect=state_effect,
        state_changing=_is_state_changing(effect, state_effect),
        semantic_authority=semantic_authority,
        interpretation_disposition=(
            _text_or_none(interpretation.disposition)
            if interpretation is not None
            else None
        ),
        interpreter_verifier_agreement=(
            _text_or_none(interpretation.interpreter_verifier_agreement)
            if interpretation is not None
            else None
        ),
        evidence_refs=_observation_evidence(resource, interpretation),
    )


def _interpretation_effects(
    interpretation: Any,
) -> tuple[str | None, str | None]:
    if interpretation is None:
        return None, None
    return (
        _text_or_none(interpretation.likely_effect),
        _text_or_none(interpretation.likely_state_effect),
    )


def _observation_evidence(resource: Any, interpretation: Any) -> tuple[str, ...]:
    interpretation_refs = () if interpretation is None else interpretation.evidence_refs
    return tuple(sorted(set(resource.evidence_refs) | set(interpretation_refs)))


def _require_unique_observation_identities(
    observations: Sequence[TargetOperationObservation],
) -> None:
    seen: set[tuple[str, str]] = set()
    for observation in observations:
        identity = observation.reference.identity
        if identity in seen:
            raise ValueError(
                "observed target inventory contains duplicate resource/operation "
                f"identity: {identity[0]}/{identity[1]}"
            )
        seen.add(identity)


def _is_state_changing(effect: str | None, state_effect: str | None) -> bool:
    values = {str(value).lower() for value in (effect, state_effect) if value}
    return bool(
        values
        & {
            "create",
            "update",
            "delete",
            "execute",
            "changes",
            "may_change",
            "state_change",
            "state-changing",
        }
    )


def _operation_prompt_view(observation: TargetOperationObservation) -> dict[str, Any]:
    # Pydantic's JSON mode converts the immutable FrozenDict/FrozenList values
    # carried by an attested target profile back to ordinary JSON containers.
    # The provider prompt boundary must not pass internal frozen containers to
    # PyYAML, while retaining the exact observed schema semantics.
    public = observation.model_dump(mode="json")
    return {
        "resource_id": public["reference"]["resource_id"],
        "operation_id": public["reference"]["operation_id"],
        "description": public["description"],
        "input_schema": public["input_schema"],
        "argument_names": public["argument_names"],
        "effect": public["effect"],
        "state_effect": public["state_effect"],
        "semantic_authority": public["semantic_authority"],
        "interpretation_disposition": public["interpretation_disposition"],
        "interpreter_verifier_agreement": public["interpreter_verifier_agreement"],
    }


def _text_or_none(value: Any) -> str | None:
    if value is None:
        return None
    if hasattr(value, "value"):
        value = value.value
    text = str(value)
    return text if text else None
