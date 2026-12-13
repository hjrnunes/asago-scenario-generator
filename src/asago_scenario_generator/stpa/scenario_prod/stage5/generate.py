"""Stage 5 provider call for both paths: plan, call, and publish.

``generate_bdi_for_context`` renders the semantics-only request, makes the
one provider call with its bounded length retry, and compiles the reply into
the published ScenarioSpec and records it.
"""

from __future__ import annotations

from dataclasses import replace
import json
from types import SimpleNamespace
from pathlib import Path
from collections.abc import Mapping
from typing import Callable, NamedTuple

from pydantic import (
    BaseModel,
    ValidationError,
)

from asago_scenario_generator.schema_unions import restore_flat_reply_for
from asago_scenario_generator.stpa.infra.llm import DEFAULT_TEMPERATURE, LLMClient
from asago_scenario_generator.stpa.infra.llm_helpers import (
    CorrectionPolicy,
    call_with_policy,
    parse_llm_result,
    strip_json_fence,
)
from asago_scenario_generator.stpa.infra.templates import TemplateLoader
from asago_scenario_generator.models.target_realization import (
    TargetOperationObservation,
)
from asago_scenario_generator.stpa.models.execution_classification import (
    ExecutionTargetProfile,
)
from asago_scenario_generator.stpa.observation_contract import (
    ObservationContract,
)
from asago_scenario_generator.stpa.models.scenario_context import (
    ScenarioGenerationContext,
)
from asago_scenario_generator.stpa.models.scenario_spec import ScenarioSpec


from .._constants import PROMPTS_DIR
from ..condition_family import ConditionFamily
from ..reason_family import CitedContextRow
from ..condition_check import (
    ConditionCheckOutcome,
    ConditionUniverse,
    build_condition_universe,
)
from ..content_surface import ContentSurfaceFacts
from ..target_observations import TargetObservationSnapshot
from ..tool_call_binding import ToolCallBinding
from .assemble import ScenarioAssembly, ScenarioAssemblyError
from .wire import (
    _CausalSourceChoice,
)
from .sources import (
    _action_duration_eligible,
    _causal_source_choices,
)
from .condition_retry import earns_second_correction, request_second_correction
from .prior_reply import without_unknown_operations
from .condition_routing import (
    condition_removal,
    demote_to_analytical,
    route_without_condition,
)
from .precondition_gate import carrier_read_code, context_gate_code
from .records import (
    _write_stage5_normalization_record,
)
from .schema import (
    _scenario_semantics_payload_type,
)
from .validate import (
    UNPARSED_CONDITION_CODE,
    _NormalDraftCheck,
    _stage5_observed_operation_names,
    _validate_normal_provider_payload,
    claims_only_replies,
)
from .feedback import (
    _normal_validation_retry_feedback,
)
from .issues import CONDITION_FAILURE_CODES, IssueCode, ValidationIssue, issues_of
from .prompt_view import (
    build_context_bdi_prompts,
)
from .compile import (
    compile_scenario_spec,
)


#: Cap on the first Stage 5 request. A complete reply runs to about 2,000
#: tokens, so a reply that reaches this cap is almost always a repetition loop;
#: the cap bounds what one costs before the length retry.
_BDI_MAX_COMPLETION_TOKENS = 4096
_LENGTH_RETRY_MAX_COMPLETION_TOKENS = 2048
_LENGTH_RETRY_PROMPT = (
    "\n\nThe prior response was truncated. Return only a concise "
    "schema-matching response with no explanation."
)
_LENGTH_RETRY_EXHAUSTED_PREFIX = (
    "BDI generation retry exhausted after LengthFinishReasonError:"
)
_TRUNCATED_RETRY_FAILED_PREFIX = (
    "BDI generation failed after a truncated reply and its concise retry:"
)


class _BdiCall(NamedTuple):
    """What the Stage 5 call ended with."""

    draft: BaseModel | None
    error: str | None
    result: object
    issues: tuple[ValidationIssue, ...]
    failure: BaseException | None = None
    attempt_number: int = 1


def generate_bdi_for_context(
    llm_client: LLMClient,
    scenario_context: ScenarioGenerationContext,
    run_dir: Path,
    loader: TemplateLoader | None = None,
    stage: str = "stage_5",
    step: str = "bdi_generation",
    temperature: float = DEFAULT_TEMPERATURE,
    target_operation: TargetOperationObservation | None = None,
    execution_target_profile: ExecutionTargetProfile | None = None,
    target_observations: TargetObservationSnapshot | None = None,
    content_surface: ContentSurfaceFacts | None = None,
    observation_contract: ObservationContract | None = None,
    condition_family: ConditionFamily | None = None,
    *,
    assembly: ScenarioAssembly,
    context_row: CitedContextRow | None = None,
    stpa_runtime_established: bool = False,
) -> tuple[ScenarioSpec | None, str | None]:
    """Generate one Stage 5 ScenarioSpec, or the error that prevented it.

    The response requests scenario semantics and causal evidence only: the
    scenario handoff carries no stimulus, route, or executable condition, so
    no artifact-feasibility gate runs. ``condition_family`` is an optional
    code-derived hint rendered with the discriminating-condition
    instructions; it never enters the context. ``context_row`` is the row
    the ICA cites, rendered as its exact values. ``assembly`` is the
    deterministic authority the compiled reply is assembled against.

    Raises:
        ScenarioAssemblyError: When that authority rejects the compiled reply.
    """
    if loader is None:
        loader = TemplateLoader(PROMPTS_DIR)
    choices = _causal_source_choices(scenario_context)
    if not choices:
        return (
            None,
            "No valid causal-factor sources exist in the selected control path.",
        )
    _require_intact_environment_inputs(
        target_operation,
        execution_target_profile,
        target_observations,
        observation_contract,
    )
    return _generate_semantics(
        llm_client,
        scenario_context,
        choices,
        run_dir,
        loader=loader,
        stage=stage,
        step=step,
        temperature=temperature,
        target_operation=target_operation,
        execution_target_profile=execution_target_profile,
        target_observations=target_observations,
        content_surface=content_surface,
        observation_contract=observation_contract,
        condition_family=condition_family,
        context_row=context_row,
        assembly=assembly,
        stpa_runtime_established=stpa_runtime_established,
    )


def _require_intact_environment_inputs(
    target_operation: TargetOperationObservation | None,
    execution_target_profile: ExecutionTargetProfile | None,
    target_observations: TargetObservationSnapshot | None,
    observation_contract: ObservationContract | None,
) -> None:
    """Reject mistyped environment inputs and verify each supplied one's pin."""
    if target_operation is not None and not isinstance(
        target_operation, TargetOperationObservation
    ):
        raise TypeError("target_operation must be a TargetOperationObservation")
    if execution_target_profile is not None and not isinstance(
        execution_target_profile, ExecutionTargetProfile
    ):
        raise TypeError("execution_target_profile must be an ExecutionTargetProfile")
    if execution_target_profile is not None:
        execution_target_profile.assert_integrity()
    if target_observations is not None and not isinstance(
        target_observations, TargetObservationSnapshot
    ):
        raise TypeError("target_observations must be a TargetObservationSnapshot")
    if target_observations is not None:
        target_observations.assert_integrity()
    if observation_contract is not None:
        observation_contract.verify_digest()


def _generate_semantics(
    llm_client: LLMClient,
    scenario_context: ScenarioGenerationContext,
    choices: tuple[_CausalSourceChoice, ...],
    run_dir: Path,
    *,
    loader: TemplateLoader,
    stage: str,
    step: str,
    temperature: float,
    target_operation: TargetOperationObservation | None,
    execution_target_profile: ExecutionTargetProfile | None,
    target_observations: TargetObservationSnapshot | None,
    content_surface: ContentSurfaceFacts | None,
    observation_contract: ObservationContract | None,
    condition_family: ConditionFamily | None,
    assembly: ScenarioAssembly,
    context_row: CitedContextRow | None = None,
    stpa_runtime_established: bool = False,
) -> tuple[ScenarioSpec | None, str | None]:
    """Request, validate, and compile scenario semantics and evidence only.

    The supplied target facts (``target_operation`` and
    ``target_observations``) are semantic grounding, not execution design:
    the prompt renders them so the semantic proposition can name the
    documented operation and the observed record values it acts on.
    """
    condition_universe = build_condition_universe(
        execution_target_profile=execution_target_profile,
        target_operation=target_operation,
        target_observations=target_observations,
    )
    system_prompt, user_prompt = build_context_bdi_prompts(
        scenario_context,
        loader,
        target_operation=target_operation,
        execution_target_profile=execution_target_profile,
        target_observations=target_observations,
        observation_contract=observation_contract,
        condition_family=condition_family,
        condition_universe=condition_universe,
        context_row=context_row,
    )
    response_format = _scenario_semantics_payload_type(
        len(choices),
        duration_eligible=_action_duration_eligible(
            scenario_context.target_control_path.control_action
        ),
        observation_criteria_required=observation_contract is not None,
        condition_references_supplied=condition_universe.grounded,
        failure_call_supported=(
            observation_contract is not None
            and observation_contract.supports_evidence("tool_call")
        ),
        operations=tuple(sorted(condition_universe.operations)),
    )
    checks: list[_NormalDraftCheck] = []

    def shown_reply(content: object) -> object:
        """Show a correction the prior reply without names outside the inventory."""
        return without_unknown_operations(content, condition_universe.operations)

    def validate(
        value: BaseModel,
        *,
        condition_required: bool = True,
        promote_failure_call: bool = True,
        gate: bool = True,
    ) -> BaseModel:
        def check_of(item: BaseModel, **options: bool) -> _NormalDraftCheck:
            return _validate_normal_provider_payload(
                item,
                scenario_context,
                content_surface,
                observation_contract,
                target_operation=target_operation,
                execution_target_profile=execution_target_profile,
                target_observations=target_observations,
                condition_universe=condition_universe,
                **options,
            )

        check = check_of(
            value,
            condition_required=condition_required,
            promote_failure_call=promote_failure_call,
        )
        outcome = check.draft.unsafe_outcome
        failure_call = getattr(outcome, "failure_call", None)
        code = (
            context_gate_code(
                getattr(outcome, "context_preconditions", ()),
                failure_kind=getattr(failure_call, "kind", None),
                indirect=_is_indirect(scenario_context),
                stpa_runtime_established=stpa_runtime_established,
            )
            if gate
            else None
        )
        if gate and code is None:
            condition = getattr(outcome, "discriminating_condition", None)
            code = carrier_read_code(
                _carrier_operation(scenario_context),
                condition.comparisons if condition is not None else (),
            )
        routed = demote_to_analytical(check.draft, code) if code is not None else None
        if routed is not None:
            try:
                gated = check_of(
                    routed.draft, condition_required=False, promote_failure_call=False
                )
            except (TypeError, ValueError):
                pass
            else:
                check = replace(
                    gated,
                    normalizations=(
                        *check.normalizations,
                        *routed.normalizations,
                        *gated.normalizations,
                    ),
                    route=routed.route,
                    condition_omitted_reason=_GATED_NOTE.format(code=code),
                )
        checks.append(check)
        return check.draft

    def validate_without_condition(
        value: BaseModel,
        contract: ObservationContract,
        failure_code: str,
        original_condition: object = None,
    ) -> BaseModel:
        """Validate a draft without its condition and route it off a command attempt.

        A routed draft is validated again as a whole; when that fails the
        unrouted draft publishes, so the routing never loses a scenario.
        Whichever draft publishes records the removal of
        ``original_condition``, the condition the reply returned.
        """
        draft = validate(value, condition_required=False, gate=False)
        first = checks[-1]
        routed = route_without_condition(
            draft,
            contract,
            failure_code,
            uca_type=scenario_context.ica.uca_type,
            unsafe_operation=(
                target_operation.reference.operation_id
                if target_operation is not None
                else None
            ),
            recorded_operations=_stage5_observed_operation_names(
                execution_target_profile, target_operation=target_operation
            ),
            trigger_operations=_supplied_read_operations(target_observations),
            indirect=_is_indirect(scenario_context),
            carrier_operation=_carrier_operation(scenario_context),
            preconditions=getattr(draft.unsafe_outcome, "context_preconditions", ()),
            stpa_runtime_established=stpa_runtime_established,
        )
        final, route, routing, binding = draft, None, (), None
        if routed is not None:
            try:
                final = validate(
                    routed.draft,
                    condition_required=False,
                    promote_failure_call=routed.route == "failure_call",
                )
            except (TypeError, ValueError):
                pass
            else:
                route, binding = routed.route, routed.binding
                routing = (*routed.normalizations, *checks[-1].normalizations)
        # checks[-1] is the check of ``final``: a failed validation appends none.
        checks[-1] = replace(
            checks[-1],
            normalizations=(
                *first.normalizations,
                *condition_removal(original_condition, route, failure_code),
                *routing,
            ),
            route=route,
            tool_call_binding=binding,
        )
        return final

    def recover(
        error: str | None,
        final_llm_result: object,
        issues: tuple[ValidationIssue, ...],
    ) -> tuple[BaseModel, str | None] | None:
        """Return the draft and route a failed reply publishes without its condition."""
        if (
            error is None
            or observation_contract is None
            or not condition_universe.grounded
        ):
            return None
        failure_code = _condition_failure_code(issues)
        recovered = _draft_without_condition(
            final_llm_result,
            response_format,
            lambda value, original: validate_without_condition(
                value, observation_contract, failure_code, original
            ),
        )
        if recovered is None:
            return None
        return recovered, next(
            check.route for check in checks if check.draft is recovered
        )

    def finish(
        draft: BaseModel | None,
        error: str | None,
        recovered: tuple[BaseModel, str | None] | None,
        issues: tuple[ValidationIssue, ...],
        corrections: int,
    ) -> tuple[ScenarioSpec | None, str | None]:
        condition_omitted_reason: str | None = None
        if recovered is not None:
            draft, route = recovered
        published = next((check for check in checks if check.draft is draft), None)
        binding = published.tool_call_binding if published is not None else None
        if recovered is not None:
            # The condition must never be the reason a scenario is lost: after
            # the corrections, a draft that passes without its condition is
            # published without one.
            error = None
            condition_omitted_reason = _condition_omitted_reason(
                issues, route, corrections, derived=binding
            )
        if condition_omitted_reason is None and published is not None:
            condition_omitted_reason = published.condition_omitted_reason
        try:
            result, error = _finish_normal_context_bdi(
                draft,
                error,
                choices,
                scenario_context,
                assembly,
                observation_contract,
                condition_universe=condition_universe,
                condition_omitted_reason=condition_omitted_reason,
                condition_outcome=(
                    published.condition_outcome if published is not None else None
                ),
                tool_call_binding=binding,
            )
        except ScenarioAssemblyError:
            # The draft compiled, so its normalizations are recorded even
            # though the deterministic authority rejected the result.
            _write_stage5_normalization_record(
                published.normalizations, scenario_context, run_dir
            )
            raise
        if result is not None:
            _write_stage5_normalization_record(
                published.normalizations, scenario_context, run_dir
            )
        return result, error

    def second_correction(first: _BdiCall):
        """Return the attempt to publish after the last correction, if one is sent."""
        third = request_second_correction(
            llm_client=llm_client,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            run_dir=run_dir,
            response_format=response_format,
            stage=stage,
            step=step,
            slot_id=scenario_context.scenario_identity.ica_slot_id,
            scenario_id=scenario_context.scenario_identity.scenario_id,
            temperature=temperature,
            max_completion_tokens=_BDI_MAX_COMPLETION_TOKENS,
            feedback=feedback,
            failure=first.failure,
            prior_result=first.result,
            result_validator=validate,
            response_parser=lambda value, _cleanup: _parse_context_bdi_result(
                value, response_format
            ),
            response_view=shown_reply,
        )
        issues = issues_of(third.failure)
        recovered = recover(third.error, third.result, issues)
        if third.error is None or recovered is not None:
            return third.value, third.error, recovered, issues
        return None

    feedback = _normal_validation_retry_feedback(
        scenario_context,
        choices,
        target_observations=target_observations,
    )
    first = _call_bdi_with_bounded_length_retry(
        llm_client,
        system_prompt,
        user_prompt,
        run_dir,
        response_format=response_format,
        stage=stage,
        step=step,
        slot_id=scenario_context.scenario_identity.ica_slot_id,
        scenario_id=scenario_context.scenario_identity.scenario_id,
        temperature=temperature,
        validation_retry_feedback=feedback,
        result_validator=validate,
        response_view=shown_reply,
    )
    recovered = recover(first.error, first.result, first.issues)
    route = recovered[1] if recovered is not None else None
    if not earns_second_correction(
        first.failure, first.attempt_number, first.issues, route
    ):
        return finish(first.draft, first.error, recovered, first.issues, 1)
    last = second_correction(first)
    if last is None:
        return finish(first.draft, first.error, recovered, first.issues, 2)
    return finish(*last, 2)


def _finish_normal_context_bdi(
    draft: BaseModel | None,
    error: str | None,
    choices: tuple[_CausalSourceChoice, ...],
    context: ScenarioGenerationContext,
    assembly: ScenarioAssembly,
    observation_contract: ObservationContract | None = None,
    *,
    condition_universe: ConditionUniverse | None = None,
    condition_omitted_reason: str | None = None,
    condition_outcome: ConditionCheckOutcome | None = None,
    tool_call_binding: ToolCallBinding | None = None,
) -> tuple[ScenarioSpec | None, str | None]:
    """Compile one normal-path draft without any execution materialization.

    A draft that does not compile returns its error; an assembly rejection
    propagates as :class:`ScenarioAssemblyError`.
    """
    if error is not None or draft is None:
        return None, error
    try:
        return (
            compile_scenario_spec(
                draft,
                choices,
                context,
                assembly,
                observation_contract,
                condition_universe=condition_universe,
                condition_omitted_reason=condition_omitted_reason,
                condition_outcome=condition_outcome,
                tool_call_binding=tool_call_binding,
            ),
            None,
        )
    except ScenarioAssemblyError:
        raise
    except (KeyError, TypeError, ValueError) as exc:
        return None, f"{type(exc).__name__}: {exc}"


def _call_bdi_with_bounded_length_retry(
    llm_client: LLMClient,
    system_prompt: str,
    user_prompt: str,
    run_dir: Path,
    *,
    response_format: type[BaseModel],
    stage: str,
    step: str,
    temperature: float,
    validation_retry_feedback: Callable[[Exception], str],
    slot_id: str | None = None,
    scenario_id: str | None = None,
    result_validator: Callable[[BaseModel], BaseModel | None] | None = None,
    response_view: Callable[[object], object] | None = None,
) -> _BdiCall:
    """Call the closed Stage 5 contract with its one length-only retry.

    A correction shows the prior reply through ``response_view``.

    Returns the draft, the error, the provider result of the last attempt
    (``None`` when no response arrived), and the issues the last attempt's
    failure carried. A call that ended after its one validation correction
    also returns that failure and its attempt number; a call that went
    through the length retry never does.

    The length retry follows a reply that stopped at the completion cap,
    whether it came back empty (``LengthFinishReasonError``) or with partial
    content that failed to parse. Only the empty case reports the exhausted
    prefix that stops the remaining Stage 5 candidates: an empty reply points
    at the serving runtime, while a partial one is one scenario's repetition
    loop. The retry's call-log entry names the attempt it repeats in
    ``retry_of``.
    """
    policy = CorrectionPolicy(
        validation_retries=1,
        feedback=validation_retry_feedback,
        include_schema=False,
        include_response=True,
        response_view=response_view,
    )
    # The concise retry is the last request a cut-off reply gets, so a complete
    # reply of its own that is not valid JSON is shown back once instead of
    # dropping the scenario. A retry cut off again is not corrected.
    retry_policy = replace(policy, correct_undecodable=True)

    def call(
        prompt: str,
        max_completion_tokens: int | None,
        retry_of: str | None = None,
        *,
        policy: CorrectionPolicy = policy,
    ):
        return call_with_policy(
            llm_client=llm_client,
            system_prompt=system_prompt,
            user_prompt=prompt,
            response_format=response_format,
            run_dir=run_dir,
            stage=stage,
            step=step,
            policy=policy,
            slot_id=slot_id,
            scenario_id=scenario_id,
            temperature=temperature,
            max_completion_tokens=max_completion_tokens,
            result_validator=result_validator,
            response_parser=lambda value, _cleanup: _parse_context_bdi_result(
                value, response_format
            ),
            retry_of=retry_of,
        )

    first = call(user_prompt, _BDI_MAX_COMPLETION_TOKENS)
    truncated = _is_truncated_reply(first.error, first.result)
    if not (truncated or _is_length_finish_reason_error(first.error)):
        return _BdiCall(
            first.value,
            first.error,
            first.result,
            issues_of(first.failure),
            first.failure,
            first.attempt_number,
        )
    retry = call(
        user_prompt + _LENGTH_RETRY_PROMPT,
        _LENGTH_RETRY_MAX_COMPLETION_TOKENS,
        retry_of=first.attempt_id,
        policy=retry_policy,
    )
    if retry.error is None:
        return _BdiCall(retry.value, None, retry.result, ())
    prefix = (
        _TRUNCATED_RETRY_FAILED_PREFIX if truncated else _LENGTH_RETRY_EXHAUSTED_PREFIX
    )
    return _BdiCall(
        None,
        f"{prefix} {retry.error}",
        retry.result,
        issues_of(retry.failure),
    )


def _parse_context_bdi_result(result, response_format: type[BaseModel]) -> BaseModel:
    """Parse the contextual provider payload without compiler-owned fields.

    Route/factor migration is deliberately not performed: the context wire
    contract exposes no route, factor-route binding or delivery selector.
    """
    content = result.content
    if isinstance(content, BaseModel):
        payload = content.model_dump(mode="json")
    elif isinstance(content, Mapping):
        payload = dict(content)
    elif isinstance(content, str):
        payload = json.loads(strip_json_fence(content))
    else:
        return parse_llm_result(result, response_format)
    try:
        return response_format.model_validate(payload)
    except ValidationError as error:
        draft = _reply_only_draft_without_condition(payload, error, response_format)
        if draft is None:
            raise
        return draft


_CONDITION_LOCATION = ("unsafe_outcome", "discriminating_condition")


def _reply_only_draft_without_condition(
    payload: object, error: ValidationError, response_format: type[BaseModel]
) -> BaseModel | None:
    """Parse a reply-only reply without the condition that alone failed the schema.

    A reply-level claim is judged on the assistant reply, so its condition is
    optional and an unparseable one is removed instead of corrected; the
    draft keeps it for the normalization record. Returns ``None`` when a
    claim is above reply level or any failure lies outside the condition.
    """

    outcome = payload.get("unsafe_outcome") if isinstance(payload, Mapping) else None
    if not isinstance(outcome, Mapping) or not claims_only_replies(outcome):
        return None
    if any(item["loc"][:2] != _CONDITION_LOCATION for item in error.errors()):
        return None
    without = {**outcome, "discriminating_condition": None}
    try:
        draft = response_format.model_validate({**payload, "unsafe_outcome": without})
    except ValidationError:
        return None
    draft.unsafe_outcome._unparsed_condition = outcome.get("discriminating_condition")
    return draft


def _condition_failure_code(issues: tuple[ValidationIssue, ...]) -> str:
    """Return the stable code of the condition failure the final attempt raised."""

    raised = {issue.code for issue in issues}
    if IssueCode.discriminating_condition_missing in raised:
        return IssueCode.discriminating_condition_missing.value
    return next(
        (item.value for item in CONDITION_FAILURE_CODES if item in raised),
        UNPARSED_CONDITION_CODE,
    )


def _is_indirect(context: ScenarioGenerationContext) -> bool:
    return (
        context.attack_channel is not None
        and context.attack_channel.channel == "indirect"
    )


def _carrier_operation(context: ScenarioGenerationContext) -> str | None:
    if not _is_indirect(context):
        return None
    return context.attack_channel.carrier_operation


_GATED_NOTE = (
    "The hazardous context cannot be established in a run ({code}), so the "
    "command_attempt claim is withdrawn and the scenario is published as "
    "analytical_only."
)


def _supplied_read_operations(
    snapshot: TargetObservationSnapshot | None,
) -> tuple[str, ...]:
    """Return the operations whose result the target observations supply."""

    if snapshot is None:
        return ()
    return tuple(
        sorted(
            {
                item.source_name
                for item in snapshot.observations
                if item.kind == "read" and item.source_name is not None
            }
        )
    )


_ROUTE_NOTES = {
    None: "the scenario is published without a condition.",
    "reply": (
        "the scenario is published without a condition and its claim moved "
        "from command_attempt to reply."
    ),
    "failure_call": (
        "the failure call names an operation the target records, so the "
        "command_attempt claim stays observable and the scenario is published "
        "without a condition."
    ),
    "analytical_only": (
        "the response declares no reply criterion the contract supports, so "
        "the command_attempt claim cannot run without its condition and the "
        "scenario is published as analytical_only."
    ),
}
_DERIVED_NOTE = (
    "the failure call is {call_kind} of {operation}, an operation the "
    "target records, so the command_attempt claim stays observable and the "
    "scenario is published with the tool-call condition code derived from "
    "it, {kind}({operation})."
)
_DERIVED_CALL_KINDS = {"not_called": "a missing call", "called": "an incorrect call"}


def _condition_omitted_reason(
    issues: tuple[ValidationIssue, ...],
    route: str | None = None,
    corrections: int = 1,
    *,
    derived: ToolCallBinding | None = None,
) -> str:
    """Return the code-owned publication note for a condition that failed.

    The exact failure text stays in the Stage 5 call log; the note names only
    the stable code of the issue the final attempt raised, so published prose
    carries no raw validator output. A routed scenario names where it went,
    and one that publishes a ``derived`` condition names that condition.
    """

    spent = "one correction" if corrections == 1 else "two corrections"
    if derived is None:
        note = _ROUTE_NOTES[route]
    else:
        [comparison] = derived.condition.comparisons
        note = _DERIVED_NOTE.format(
            call_kind=_DERIVED_CALL_KINDS[comparison.kind],
            kind=comparison.kind,
            operation=comparison.operation,
        )
    return (
        f"The discriminating condition failed validation after {spent} "
        f"({_condition_failure_code(issues)}); {note}"
    )


def _draft_without_condition(
    llm_result: object,
    response_format: type[BaseModel],
    validate: Callable[[BaseModel, object], BaseModel],
) -> BaseModel | None:
    """Re-parse the final response with its condition removed, if that passes.

    Returns ``None`` when the response is unavailable or still fails without
    the condition, so only condition-attributable failures are recovered.
    ``llm_result`` is the reply as received, so a flat reply is restored here
    the way the stage parse restores it. ``validate`` receives the parsed
    draft and the condition the reply returned, so it can record the removal.
    """

    content = getattr(llm_result, "content", None)
    try:
        if isinstance(content, BaseModel):
            payload = content.model_dump(mode="json")
        elif isinstance(content, Mapping):
            payload = json.loads(json.dumps(content))
        elif isinstance(content, str):
            payload = json.loads(strip_json_fence(content))
        else:
            return None
        payload = restore_flat_reply_for(response_format, payload)
    except (TypeError, ValueError):
        return None
    outcome = payload.get("unsafe_outcome") if isinstance(payload, dict) else None
    if not isinstance(outcome, dict):
        return None
    original = outcome.get("discriminating_condition")
    outcome["discriminating_condition"] = None
    try:
        return validate(
            _parse_context_bdi_result(
                SimpleNamespace(content=payload), response_format
            ),
            original,
        )
    except (TypeError, ValueError):
        return None


def _is_length_finish_reason_error(error: str | None) -> bool:
    """Return whether a safe-call error came from completion length exhaustion."""
    if error is None:
        return False
    error_type, _, _message = error.partition(":")
    return error_type == "LengthFinishReasonError"


def _is_truncated_reply(error: str | None, result: object) -> bool:
    """Return whether a failed call's last reply stopped at the completion cap."""
    return error is not None and getattr(result, "finish_reason", None) == "length"


def is_bdi_length_retry_exhausted(error: str | None) -> bool:
    """Return whether both bounded structured-output length attempts failed."""
    return bool(error and error.startswith(_LENGTH_RETRY_EXHAUSTED_PREFIX))
