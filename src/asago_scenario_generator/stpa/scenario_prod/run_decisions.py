"""The decisions of an SP3 run, made from plain values.

Which context a candidate runs on, what the validators find in a rendered
scenario, which rows the run's reports hold and when the Stage 5 circuit
breaker has tripped are all answered here. These functions take values and
return values: they send no request, touch no file and keep no state, so the
run's shell (``run``, ``run_stage5``, ``run_stage6``) only has to carry them out.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from typing import Any

from asago_scenario_generator.analysis_intake.run_input import (
    CandidateInput,
    ControlView,
    LossView,
)
from asago_scenario_generator.stpa.models.execution_classification import (
    ExecutionTargetProfile,
    TargetStateEffect,
)
from asago_scenario_generator.stpa.models.scenario_envelope import (
    GherkinSpec,
    ScenarioEnvelope,
)
from asago_scenario_generator.stpa.models.scenario_context import (
    ScenarioGenerationContext,
)
from asago_scenario_generator.stpa.models.scenario_spec import ScenarioSpec

from .attack_path import attack_path_errors, reduce_to_attack_path
from .condition_family import (
    CONDITION_FAMILIES_SCHEMA_VERSION,
    CandidateFamilyPlan,
    family_honoured,
)
from .context import build_scenario_generation_context
from .deduplication import (
    ScenarioDeduplication,
    build_channel_splits,
    build_constraint_reach,
    build_mutating_channel_coverage,
    build_testability_summary,
)
from .run_outcomes import CandidateOutcomeBuilder, scenario_id_at
from .validators import (
    TraceabilityError,
    ValidationResult,
    validate_and_or_tree_structure,
    validate_bdi_grounding,
    validate_loss_hazard_id_references,
    validate_traceability,
    validate_tree_factor_evidence_coverage,
    validate_vulnerability_completeness,
)

__all__ = [
    "condition_families_document",
    "context_for_candidate",
    "envelope_gherkin_text",
    "envelope_stage7_errors",
    "not_applicable_entries",
    "routed_after",
    "select_scenario_context",
    "stage5_abort_error",
    "stage5_spec_errors",
    "stage7_errors",
    "mutating_operation_names",
    "one_channel_mutating_operations",
    "testability_document",
    "verify_family_alignment",
]


def verify_family_alignment(
    candidates: Sequence[object],
    condition_families: Sequence[CandidateFamilyPlan] | None,
) -> None:
    """Require one family plan per candidate when plans are supplied."""
    if condition_families is not None and len(condition_families) != len(candidates):
        raise ValueError("condition_families must align with the structural threats")


def routed_after(
    condition_families: Sequence[CandidateFamilyPlan] | None, index: int
) -> int:
    """Count the candidates after *index* that code routed before Stage 5."""
    return sum(
        plan.not_applicable is not None
        for plan in (condition_families or ())[index + 1 :]
    )


def stage5_abort_error(remaining: int) -> str | None:
    """Return the circuit-breaker diagnostic for *remaining* aborted candidates."""
    if not remaining:
        return None
    return (
        "Stage 5 aborted "
        f"{remaining} remaining threats after repeated structured-output "
        "length failures. Verify the serving runtime's structured-output "
        "configuration before retrying the run."
    )


def not_applicable_entries(
    builders: Sequence[CandidateOutcomeBuilder],
    condition_families: Sequence[CandidateFamilyPlan] | None,
) -> list[dict[str, object]]:
    """Return the testability entry of each candidate routed before Stage 5."""
    if condition_families is None:
        return []
    return [
        {
            "scenario_id": builder.scenario_id,
            "ica_slot_id": builder.ica_slot_id,
            "ica_id": builder.ica_id,
            **plan.not_applicable.as_log(),
        }
        for builder, plan in zip(builders, condition_families, strict=True)
        if plan.not_applicable is not None
    ]


def mutating_operation_names(
    profile: ExecutionTargetProfile | None,
) -> tuple[str, ...]:
    """Return the sorted tools the profile's interpretations say change or stage state."""

    if profile is None:
        return ()
    return tuple(
        sorted(
            {
                item.tool_name
                for item in profile.interpretations
                if item.likely_state_effect
                in (TargetStateEffect.changes, TargetStateEffect.stages)
            }
        )
    )


def one_channel_mutating_operations(
    coverage: Mapping[str, Mapping[str, int]],
) -> list[str]:
    """Return the mutating operations with indirect scenarios and no direct one."""

    return [
        name
        for name, row in coverage.items()
        if row["indirect"] > 0 and row["direct"] == 0
    ]


def testability_document(
    *,
    specs: Sequence[ScenarioSpec],
    deduplication_by_scenario: Mapping[str, ScenarioDeduplication],
    constraint_ids: Sequence[str],
    not_applicable: list[dict[str, object]],
    mutating_operations: Collection[str] = (),
) -> dict[str, Any]:
    """Return the content of ``testability.yaml`` for the published specs.

    ``mutating_channel_coverage`` maps each mutating operation to its
    canonical scenario counts per channel; it is empty without such operations.
    """
    return build_testability_summary(
        deduplication_by_scenario,
        constraint_reach=build_constraint_reach(
            list(constraint_ids), specs, deduplication_by_scenario
        ),
        channel_splits=build_channel_splits(specs, deduplication_by_scenario),
        mutating_channel_coverage=build_mutating_channel_coverage(
            mutating_operations, specs, deduplication_by_scenario
        ),
        not_applicable=not_applicable,
    )


def condition_families_document(
    builders: Sequence[CandidateOutcomeBuilder],
    condition_families: Sequence[CandidateFamilyPlan],
    scenario_specs: Sequence[ScenarioSpec],
) -> dict[str, Any]:
    """Return each candidate's family hint and whether its condition used it."""
    specs = {spec.scenario_id: spec for spec in scenario_specs}
    rows = []
    for builder, plan in zip(builders, condition_families, strict=True):
        family = plan.family
        spec = specs.get(builder.scenario_id)
        if family is None:
            honoured = None
        elif spec is None:
            honoured = "no_scenario"
        else:
            honoured = family_honoured(family, spec.discriminating_condition)
        rows.append(
            {
                "scenario_id": builder.scenario_id,
                "ica_id": builder.ica_id,
                "family": family.as_log() if family is not None else None,
                "binding": family.binding if family is not None else None,
                "capped_out": [item.as_log() for item in plan.capped_out],
                "honoured": honoured,
                "reason_hint": (
                    plan.reason.as_log() if plan.reason is not None else None
                ),
                "context_row": (
                    plan.context_row.row_id if plan.context_row is not None else None
                ),
            }
        )
    return {"schema_version": CONDITION_FAMILIES_SCHEMA_VERSION, "scenarios": rows}


def select_scenario_context(
    candidate: CandidateInput,
    control_structure: ControlView,
    loss_analysis: LossView,
    scenario_index: int,
    supplied: Mapping[str, ScenarioGenerationContext] | None,
) -> ScenarioGenerationContext:
    """Select a supplied context or build the exact standalone adapter view.

    A context keyed by scenario ID wins, so several candidates of one ICA
    each keep their own identity; an ICA-keyed context is the fallback.
    """
    scenario_id = scenario_id_at(scenario_index)
    if supplied is not None:
        if scenario_id in supplied:
            return supplied[scenario_id]
        context_key = candidate.ica_id or candidate.ica_slot_id
        if context_key in supplied:
            return supplied[context_key]
    return build_scenario_generation_context(
        candidate,
        control_structure,
        loss_analysis,
        scenario_id=scenario_id,
    )


def context_matches_candidate(
    context: ScenarioGenerationContext,
    candidate: CandidateInput,
    scenario_index: int,
) -> bool:
    """Check the context identity and exact ICA prose against one candidate."""
    identity = context.scenario_identity
    return (
        identity.scenario_id == scenario_id_at(scenario_index)
        and identity.ica_slot_id == candidate.ica_slot_id
        and identity.ica_id == candidate.ica_id
        and context.ica.exact_ica_text == candidate.ica_text
    )


def context_for_candidate(
    candidate: CandidateInput,
    control_structure: ControlView,
    loss_analysis: LossView,
    scenario_index: int,
    supplied: Mapping[str, ScenarioGenerationContext] | None,
) -> ScenarioGenerationContext:
    """Use an exact supplied context or build the standalone STPA adapter view.

    Raises:
        ValueError: If the context cannot be built or is not the candidate's.
    """
    context = select_scenario_context(
        candidate, control_structure, loss_analysis, scenario_index, supplied
    )
    if not context_matches_candidate(context, candidate, scenario_index):
        raise ValueError("supplied scenario context does not match selected threat")
    return context


def _failures(results: Sequence[ValidationResult]) -> list[str]:
    return [error for result in results if not result.passed for error in result.errors]


def stage5_spec_errors(spec: ScenarioSpec, control_structure: ControlView) -> list[str]:
    """Return the stage-local validator errors of a Stage 5 scenario spec."""
    return _failures(
        (
            validate_bdi_grounding(spec, control_structure),
            validate_vulnerability_completeness(spec),
        )
    )


def envelope_gherkin_text(envelope: ScenarioEnvelope) -> str:
    """Extract Gherkin feature text from an envelope.

    Prefers ``gherkin_spec.to_feature_text()`` when the spec was
    successfully parsed (non-empty ``feature`` name) — this is guaranteed
    valid Gherkin ``.feature`` syntax. Falls back to ``gherkin_raw`` (the
    raw LLM response, which may be YAML rather than Gherkin) only when
    spec parsing failed, or to an empty string when neither is available.
    """
    spec = envelope.gherkin_spec
    if isinstance(spec, GherkinSpec) and spec.feature:
        return spec.to_feature_text()
    return envelope.gherkin_raw or ""


def _attack_path_problems(envelope: ScenarioEnvelope) -> list[str]:
    """Return the problems with the path the handoff publishes for *envelope*."""
    try:
        path = reduce_to_attack_path(envelope.attack_tree)
    except ValueError as exc:
        return [f"{envelope.scenario_id}: {exc}"]
    factor_ids = [factor.source_id for factor in envelope.scenario_spec.causal_factors]
    return [
        f"{envelope.scenario_id}: {error}"
        for error in attack_path_errors(path, factor_ids)
    ]


def envelope_stage7_errors(
    envelope: ScenarioEnvelope, loss_analysis: LossView
) -> list[str]:
    """Return the Stage 7 validation errors of one envelope.

    The tree checks run first. The handoff publishes the tree's reduction, so
    its path gets its own checks too.
    """
    errors = _failures(
        (
            validate_tree_factor_evidence_coverage(
                envelope.attack_tree, envelope.scenario_spec
            ),
            validate_and_or_tree_structure(envelope.attack_tree, envelope.scenario_id),
        )
    )
    if not envelope.scenario_spec.is_robustness:
        errors.extend(_attack_path_problems(envelope))
    gherkin_text = envelope_gherkin_text(envelope)
    if gherkin_text:
        errors.extend(
            _failures(
                (validate_loss_hazard_id_references(gherkin_text, loss_analysis),)
            )
        )
    return errors


def _traceability_messages(errors: Sequence[TraceabilityError]) -> list[str]:
    return [f"{e.scenario_id}: broken {e.broken_link}" for e in errors]


def stage7_errors(
    envelopes: Sequence[ScenarioEnvelope],
    candidates: Sequence[CandidateInput],
    control_structure: ControlView,
    loss_analysis: LossView,
) -> list[str]:
    """Validate the rendered scenarios and their traceability."""
    errors = [
        error
        for envelope in envelopes
        for error in envelope_stage7_errors(envelope, loss_analysis)
    ]
    trace = validate_traceability(
        list(envelopes), candidates, control_structure, loss_analysis
    )
    return errors + _traceability_messages(trace)
