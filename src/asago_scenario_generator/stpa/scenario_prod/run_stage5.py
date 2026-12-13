"""Stage 5 of an SP3 run: one model-written scenario spec per candidate.

The shell around the decisions in ``run_decisions``: it asks the model for each
candidate's spec, isolates a failure to its candidate, records the outcome on
the candidate's builder, and stops sending requests once the bounded
length-failure circuit breaker trips.
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from contextvars import copy_context
from dataclasses import dataclass
import threading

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

    With ``inputs.max_workers`` above 1 the candidates run concurrently. A
    worker only returns its candidate's result and errors; the calling thread
    merges them in candidate order, so the specs, errors and outcomes match a
    serial run whatever order the workers finish in.
    """
    plans = inputs.condition_families
    specs: list[ScenarioSpec] = []
    for index, plan in enumerate(plans or ()):
        if plan.not_applicable is not None:
            builder = builder_at(builders, index)
            if builder is not None:
                builder.route_not_applicable(plan.not_applicable)
    runnable = [
        index
        for index in range(len(inputs.candidates))
        if plans is None or plans[index].not_applicable is None
    ]
    for index, run in _outcomes(inputs, runnable):
        result, errors = run if run is not None else (_Stage5Result(None), [])
        stage_errors.extend(errors)
        builder = builder_at(builders, index)
        if builder is not None:
            builder.record_stage5(
                has_spec=result.scenario_spec is not None,
                errors=errors,
                condition_diagnostics=result.condition_diagnostics,
            )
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


_Run = tuple[_Stage5Result, list[str]]


def _outcomes(
    inputs: SP3Inputs, runnable: Sequence[int]
) -> Iterator[tuple[int, _Run | None]]:
    """Yield each runnable candidate's outcome in index order.

    Serial runs are lazy, so a circuit break stops further requests. A
    concurrent run skips every candidate after the lowest index that opened the
    circuit; the caller never reads those, so its merge is the serial one.
    """
    plans = inputs.condition_families
    candidates = inputs.candidates

    def run(index: int) -> _Run:
        plan = plans[index] if plans is not None else None
        return _run_candidate(inputs, candidates[index], index, plan)

    if inputs.max_workers <= 1 or len(runnable) <= 1:
        for index in runnable:
            yield index, run(index)
        return

    abort_event = threading.Event()
    guard = threading.Lock()
    abort_index: list[int] = []

    def worker(index: int) -> _Run | None:
        if abort_event.is_set() and index > abort_index[0]:
            return None
        outcome = run(index)
        if outcome[0].abort_remaining:
            with guard:
                if not abort_index or index < abort_index[0]:
                    abort_index[:1] = [index]
                abort_event.set()
        return outcome

    with ThreadPoolExecutor(max_workers=inputs.max_workers) as pool:
        futures = {
            index: pool.submit(copy_context().run, worker, index) for index in runnable
        }
        try:
            for index in runnable:
                outcome = futures[index].result()
                yield index, outcome
                if outcome is not None and outcome[0].abort_remaining:
                    return
        finally:
            for future in futures.values():
                future.cancel()


def _run_candidate(
    inputs: SP3Inputs,
    candidate: CandidateInput,
    index: int,
    plan: CandidateFamilyPlan | None,
) -> _Run:
    """Run one isolated Stage 5 candidate; return its result and its errors."""
    errors: list[str] = []
    try:
        result = _run_for_candidate(inputs, candidate, index, plan, errors)
    except Exception as exc:  # noqa: BLE001 - isolate one candidate
        errors.append(f"Stage 5 candidate failed for {scenario_id_at(index)}: {exc}")
        result = _Stage5Result(None)
    return result, errors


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
            stpa_runtime_established=bool(
                (inputs.stpa_runtime_established or {}).get(context.ica.ica_id, False)
            ),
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
