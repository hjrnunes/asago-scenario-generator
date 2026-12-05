"""Stage 5 of an SP3 run: one model-written scenario spec per candidate.

The shell around the decisions in ``run_decisions``: it asks the model for each
candidate's spec, isolates a failure to its candidate, records the outcome on
the candidate's builder, and stops sending requests once the bounded
length-failure circuit breaker trips.
"""

from __future__ import annotations

from dataclasses import dataclass

from asago_scenario_generator.analysis_intake.run_input import CandidateInput
from asago_scenario_generator.stpa.models.scenario_context import (
    ScenarioGenerationContext,
)
from asago_scenario_generator.stpa.models.scenario_spec import ScenarioSpec

from .condition_check import build_condition_universe
from .condition_family import CandidateFamilyPlan
from .run_decisions import (
    context_for_candidate,
    routed_after,
    stage5_abort_error,
    stage5_spec_errors,
)
from .run_inputs import SP3Inputs
from .run_outcomes import (
    CandidateOutcomeBuilder,
    builder_at,
    scenario_id_at,
    skip_after,
)
from .stage5.assemble import (
    ScenarioAssembly,
    ScenarioAssemblyError,
    parse_ica_slot_id,
)
from .stage5.condition_claims import ConditionClaim
from .stage5.condition_contradictions import undecidable_diagnostics
from .stage5.defender import populate_defender_bdi
from .stage5.generate import generate_bdi_for_context, is_bdi_length_retry_exhausted

__all__ = ["collect_stage5_specs"]


@dataclass(frozen=True)
class _Stage5Result:
    """One candidate's outcome plus whether provider failures open the circuit."""

    scenario_spec: ScenarioSpec | None
    abort_remaining: bool = False
    # The undecidable cases of the spec's tool-call condition, reported only.
    condition_diagnostics: tuple[str, ...] = ()


def collect_stage5_specs(
    inputs: SP3Inputs,
    stage_errors: list[str],
    builders: list[CandidateOutcomeBuilder],
) -> list[ScenarioSpec]:
    """Generate and retain the valid Stage 5 specs in candidate order.

    Each candidate routed before Stage 5 is closed as not applicable before
    any request is sent, so a circuit break never marks it skipped.
    """
    plans = inputs.condition_families
    specs: list[ScenarioSpec] = []
    for index, plan in enumerate(plans or ()):
        if plan.not_applicable is not None:
            builder = builder_at(builders, index)
            if builder is not None:
                builder.route_not_applicable(plan.not_applicable)
    for index, candidate in enumerate(inputs.candidates):
        plan = plans[index] if plans is not None else None
        if plan is not None and plan.not_applicable is not None:
            continue
        result = _run_candidate(inputs, candidate, index, plan, stage_errors, builders)
        if result.scenario_spec is not None:
            specs.append(result.scenario_spec)
        if result.abort_remaining:
            # A routed candidate is already closed; only the rest are aborted.
            remaining = len(inputs.candidates) - index - 1 - routed_after(plans, index)
            error = stage5_abort_error(remaining)
            if error is not None:
                stage_errors.append(error)
            skip_after(builders, index)
            break
    return specs


def _run_candidate(
    inputs: SP3Inputs,
    candidate: CandidateInput,
    index: int,
    plan: CandidateFamilyPlan | None,
    stage_errors: list[str],
    builders: list[CandidateOutcomeBuilder],
) -> _Stage5Result:
    """Run one isolated Stage 5 candidate and record its outcome evidence."""
    prior_error_count = len(stage_errors)
    try:
        result = _run_for_candidate(inputs, candidate, index, plan, stage_errors)
    except Exception as exc:  # noqa: BLE001 - isolate one candidate
        stage_errors.append(
            f"Stage 5 candidate failed for {scenario_id_at(index)}: {exc}"
        )
        result = _Stage5Result(None)
    builder = builder_at(builders, index)
    if builder is not None:
        builder.record_stage5(
            has_spec=result.scenario_spec is not None,
            errors=stage_errors[prior_error_count:],
            condition_diagnostics=result.condition_diagnostics,
        )
    return result


def _run_for_candidate(
    inputs: SP3Inputs,
    candidate: CandidateInput,
    index: int,
    plan: CandidateFamilyPlan | None,
    stage_errors: list[str],
) -> _Stage5Result:
    """Run Stage 5 BDI generation for a single candidate."""
    control_structure = inputs.control_structure
    target_resp_id = parse_ica_slot_id(candidate.ica_slot_id)["controller"]
    try:
        context = context_for_candidate(
            candidate,
            control_structure,
            inputs.loss_analysis,
            index,
            inputs.scenario_contexts,
        )
    except ValueError as exc:
        stage_errors.append(f"Stage 5 context: {exc}")
        return _Stage5Result(None)
    try:
        defender_bdi = populate_defender_bdi(
            control_structure, target_resp_id, context.constraints
        )
    except ValueError as exc:
        stage_errors.append(f"Stage 5: {exc}")
        return _Stage5Result(None)

    spec, failure = _generate_spec(
        inputs,
        context,
        ScenarioAssembly(defender_bdi, candidate, control_structure, index),
        plan,
        stage_errors,
    )
    if failure is not None:
        return failure
    errors = stage5_spec_errors(spec, control_structure)
    if errors:
        stage_errors.extend(errors)
        return _Stage5Result(None)
    return _Stage5Result(
        spec,
        condition_diagnostics=undecidable_diagnostics(
            spec.discriminating_condition,
            spec.tool_call_condition,
            build_condition_universe(
                execution_target_profile=inputs.execution_target_profile,
                target_operation=None,
                target_observations=inputs.target_observations,
            ),
            claim=ConditionClaim(
                uca_type=context.ica.uca_type,
                unsafe_operation=None,
                safe_outcome=spec.safe_observable_outcome,
                failure_call=spec.unsafe_outcome_failure_call,
            ),
        ),
    )


def _generate_spec(
    inputs: SP3Inputs,
    context: ScenarioGenerationContext,
    assembly: ScenarioAssembly,
    plan: CandidateFamilyPlan | None,
    stage_errors: list[str],
) -> tuple[ScenarioSpec | None, _Stage5Result | None]:
    """Generate one assembled ScenarioSpec or one typed local failure."""
    try:
        spec, error = generate_bdi_for_context(
            inputs.llm_client,
            context,
            inputs.run_dir,
            loader=inputs.loader,
            temperature=inputs.temperature,
            execution_target_profile=inputs.execution_target_profile,
            target_observations=inputs.target_observations,
            observation_contract=inputs.observation_contract,
            content_surface=inputs.content_surface,
            condition_family=plan.family if plan is not None else None,
            context_row=plan.context_row if plan is not None else None,
            assembly=assembly,
        )
    except ScenarioAssemblyError as exc:
        stage_errors.append(f"Stage 5: {exc}")
        return None, _Stage5Result(None)
    if error is None and spec is not None:
        return spec, None
    stage_errors.append(f"Stage 5 BDI generation failed: {error}")
    return None, _Stage5Result(
        None, abort_remaining=is_bdi_length_retry_exhausted(error)
    )
