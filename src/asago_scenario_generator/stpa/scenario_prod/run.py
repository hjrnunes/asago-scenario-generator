"""SP3 run orchestration — Stage 5 → Stage 6 → Stage 7.

Orchestrates the full SP3 pipeline:
  Stage 5: BDI generation (1 LLM call per scenario), then one stated-belief
    request per Stage 5 spec
  Stage 6: Deterministic narrative, AND/OR attack tree and Gherkin summary;
    one narrate request per scenario and one Gherkin request per published
    scenario, each with at most one correction; then the scenario-handoff-v1
    handoff
  Stage 7: Validators + eval metrics + coverage gap analysis (0 LLM calls)

All LLM calls are logged to ``calls.jsonl``. A run manifest is written
at run end with stage summary, validation results, eval scorecard,
coverage gaps, input hashes, and prompt hashes.
"""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from asago_scenario_generator.analysis_intake.run_input import (
    CandidateInput,
    ControlView,
    LossView,
)
from asago_scenario_generator.stpa.infra.llm import (
    DEFAULT_TEMPERATURE as LLM_DEFAULT_TEMPERATURE,
    LLMClient,
    effective_model_config,
    effective_temperature,
)
from asago_scenario_generator.stpa.infra.manifest_helpers import (
    count_calls_by_stage,
)
from asago_scenario_generator.stpa.infra.templates import (
    TemplateLoader,
    hash_prompt_templates,
)
from asago_scenario_generator.stpa.infra.yaml_io import write_yaml
from asago_scenario_generator.stpa.models.execution_classification import (
    ExecutionTargetProfile,
)
from asago_scenario_generator.stpa.models.run_identity import ExecutionRunIdentity
from asago_scenario_generator.stpa.models.scenario_context import (
    ScenarioGenerationContext,
)
from asago_scenario_generator.stpa.models.scenario_envelope import ScenarioEnvelope
from asago_scenario_generator.stpa.models.scenario_spec import ScenarioSpec
from asago_scenario_generator.stpa.observation_contract import (
    ObservationContract,
    default_observation_contract,
)

from . import run_manifest
from ._constants import PROMPTS_DIR
from .condition_family import (
    CONDITION_FAMILIES_FILENAME,
    CandidateFamilyPlan,
)
from .content_surface import ContentSurfaceFacts
from .deduplication import deduplicate_scenario_specs
from .handoff import HandoffTaxonomyInputs, Stage1aSource
from .narration import (
    PublishedNarrative,
    narrate_scenarios,
    narratives_payload,
    write_fallback,
    write_narratives,
)
from .presentation import render_scenario_presentation
from .run_decisions import (
    condition_families_document,
    mutating_operation_names,
    not_applicable_entries,
    one_channel_mutating_operations,
    stage7_errors,
    testability_document,
    verify_family_alignment,
)
from .run_inputs import BeliefProjector, SP3Inputs
from .run_outcomes import (
    CandidateOutcomeBuilder,
    SP3CandidateOutcome,
    SP3CandidateStatus,
    SP3RunResult,
    candidate_outcome_builders,
    fail_candidate,
    freeze,
    record_fallback_omissions,
)
from .run_stage5 import collect_stage5_specs
from .run_stage6 import (
    Presentation,
    Publication,
    collect_stage6_artifacts,
    model_gherkins,
    persist_functional_test_candidates,
)
from .and_or_tree import build_sibling_index
from .stage5.cross_scenario import (
    CrossScenarioCheck,
    check_cross_scenario_conflicts,
    publishable_specs,
    write_cross_scenario_check,
)
from .stage5.shape_step import (
    ShapeLock,
    apply_locked_shapes,
    observed_operation_names,
)
from .target_observations import (
    TARGET_OBSERVATIONS_FILENAME,
    TargetObservationSnapshot,
)

logger = logging.getLogger(__name__)

DEFAULT_TEMPERATURE = LLM_DEFAULT_TEMPERATURE
TESTABILITY_FILENAME = "testability.yaml"

__all__ = [
    "SP3CandidateOutcome",
    "SP3CandidateStatus",
    "SP3RunResult",
    "run_sp3",
]


def run_sp3(
    *,
    llm_client: LLMClient,
    candidates: Sequence[CandidateInput],
    control_structure: ControlView,
    loss_analysis: LossView,
    run_dir: Path,
    max_workers: int = 1,
    temperature: float | None = None,
    scenario_contexts: Mapping[str, ScenarioGenerationContext] | None = None,
    execution_target_profile: ExecutionTargetProfile | None = None,
    target_observations: TargetObservationSnapshot | None = None,
    observation_contract: ObservationContract | None = None,
    enriched_operations: Mapping[str, str] | None = None,
    stage_1a_source: Stage1aSource | None = None,
    condition_families: Sequence[CandidateFamilyPlan] | None = None,
    handoff_taxonomy: HandoffTaxonomyInputs | None = None,
    ica_process_model_contexts: Mapping[str, Mapping[str, str]] | None = None,
    belief_projector: BeliefProjector | None = None,
    shape_locks: Mapping[str, ShapeLock] | None = None,
    content_surface: ContentSurfaceFacts | None = None,
    stpa_runtime_established: Mapping[str, bool] | None = None,
) -> SP3RunResult:
    """Run the full SP3 pipeline: Stage 5 → Stage 6 → Stage 7.

    After Stage 5, one belief request per Stage 5 spec states each causal
    factor's flawed belief and process-model variable and writes
    ``beliefs.json``; a spec whose every factor is a faulty decision rule
    sends none. Stage 6 renders each scenario's ``and-or-tree-v1``
    attack tree, sends one narrate request per scenario (writing
    ``narratives.json``) and one Gherkin request per publishable scenario
    (writing ``gherkins.json``), and publishes ``scenario-handoff-v1``: the
    accepted paragraph as its narrative, the accepted Gherkin, and the
    scenario's attack path reduced from its tree. A scenario whose request
    fails keeps the code-rendered text.

    Args:
        llm_client: LLM client for making completion calls.
        candidates: One candidate per realised unsafe control action.
        control_structure: SP1 control structure.
        loss_analysis: SP1 loss analysis.
        run_dir: Directory for output artifacts.
        max_workers: Worker count recorded in the run manifest.
        temperature: Explicit LLM temperature override. When omitted, use the
            resolved client temperature (default 0.4).
        scenario_contexts: Optional exact contexts keyed by scenario ID
            (``SCN-NNN``) or, for callers with one candidate per ICA, by ICA
            ID. This is the inward synthesis adapter for routed obligations
            and proven reachable capabilities; ordinary standalone runs build
            the same closed context from their SP1/SP2 authority.
        execution_target_profile: Optional typed target or simulation inventory
            used only for deterministic producer classification. Runtime
            bindings and endpoints remain consumer-owned.
        target_observations: Optional target-only state/read observations
            paired with ``execution_target_profile``. They supplement Stage 5
            comparison grounding without changing the systemic context.
        observation_contract: Optional gold-free, target-agnostic capture
            contract. Normal handoff synthesis uses the frozen live
            qualification contract when this is omitted; historical
            execution-design callers may omit it to preserve legacy metadata
            behavior.
        enriched_operations: Verified operation view assembled from the run's
            ``control-action-enrichment.yaml`` sidecar and independently
            verified target-realization baseline rows. It maps each eligible
            control-action id to its exact documented operation identity.
            Only these verified mappings name an operation in the published
            handoff's ``documented_operations``; absent rows leave the list
            unchanged.
        stage_1a_source: The run's Stage 1a acceptance record (``pinned``
            when the loss-analysis graph was supplied, ``derived`` when it
            was generated).  The published handoff's constraint authorities
            derive from it and from the actual loss-analysis constraint
            records, so a derived/proposed constraint never publishes as
            reviewed.  ``None`` leaves the derivation to the constraint
            records alone.
        condition_families: Optional family plans aligned with
            ``candidates``. Each plan's family is
            rendered as a Stage 5 condition hint and its cited context row
            as the request's row section, and the run writes
            ``condition-families.yaml`` with the hint, the capped-out
            families, whether the published condition honoured the hint,
            the reason rule that chose it, and the cited row's ID.
        handoff_taxonomy: The run's ATLAS release and each loss's OWASP
            references. Every published handoff then carries the ``taxonomy``
            block for its lineage losses; ``None`` publishes none.
        ica_process_model_contexts: Each ICA's process-model context, keyed
            by ICA ID. Before publication, a scenario whose tool-call
            condition holds on the safe call of a scenario on the same control
            action and context is withdrawn (``stage5.cross_scenario``), and
            the run writes ``cross-scenario-conflicts.yaml``. ``None`` gives
            no ICA a context, so nothing is withdrawn.

        stpa_runtime_established: Per ICA ID, whether the analysis declares
            every context variable of the UCA as set by the run or as the
            target's default configuration; such an ICA is not withdrawn for
            an ``unseeded_target_state`` precondition. Absent ICAs are ``False``.

    Returns:
        An :class:`SP3RunResult` with artifacts and diagnostics.
    """
    run_dir.mkdir(parents=True, exist_ok=True)
    effective_observation_contract = (
        observation_contract or default_observation_contract()
    )
    effective_observation_contract.verify_digest()
    run_started = datetime.now(timezone.utc)
    run_identity = ExecutionRunIdentity(
        run_id=f"synthesis-{run_started.strftime('%Y%m%dT%H%M%S.%fZ')}"
    )
    scenarios_dir = run_dir / "scenarios"
    scenarios_dir.mkdir(parents=True, exist_ok=True)
    loader = TemplateLoader(PROMPTS_DIR)
    temperature = effective_temperature(llm_client, temperature)

    stage_errors: list[str] = []
    builders = candidate_outcome_builders(candidates)
    _verify_sp3_target_inputs(
        run_dir=run_dir,
        structural_threats=candidates,
        condition_families=condition_families,
        execution_target_profile=execution_target_profile,
        target_observations=target_observations,
    )
    inputs = SP3Inputs(
        llm_client=llm_client,
        candidates=candidates,
        control_structure=control_structure,
        loss_analysis=loss_analysis,
        run_dir=run_dir,
        scenarios_dir=scenarios_dir,
        loader=loader,
        temperature=temperature,
        scenario_contexts=scenario_contexts,
        execution_target_profile=execution_target_profile,
        target_observations=target_observations,
        observation_contract=effective_observation_contract,
        enriched_operations=enriched_operations,
        stage_1a_source=stage_1a_source,
        condition_families=condition_families,
        handoff_taxonomy=handoff_taxonomy,
        ica_process_model_contexts=ica_process_model_contexts,
        belief_projector=belief_projector,
        shape_locks=shape_locks,
        content_surface=content_surface,
        stpa_runtime_established=stpa_runtime_established,
        max_workers=max_workers,
    )
    (
        scenario_specs,
        scenario_envelopes,
        functional_test_specs,
        functional_handoffs,
        published_scenario_envelopes,
    ) = _run_stages_5_and_6(inputs, stage_errors, builders)
    validation_errors = stage7_errors(
        scenario_envelopes, candidates, control_structure, loss_analysis
    )

    _write_manifest(
        run_dir=run_dir,
        llm_client=llm_client,
        candidates=candidates,
        control_structure=control_structure,
        loss_analysis=loss_analysis,
        scenario_envelopes=published_scenario_envelopes,
        functional_test_count=len(functional_handoffs),
        validation_errors=validation_errors,
        max_workers=max_workers,
        temperature=temperature,
        stage_errors=stage_errors,
        run_identity=run_identity,
        run_started=run_started,
        target_observations=target_observations,
    )

    return SP3RunResult(
        scenario_specs=scenario_specs,
        scenario_envelopes=scenario_envelopes,
        stage_errors=stage_errors,
        validation_errors=validation_errors,
        candidate_outcomes=freeze(builders),
        functional_test_specs=functional_test_specs,
    )


def _verify_sp3_target_inputs(
    *,
    run_dir: Path,
    structural_threats: Sequence[CandidateInput],
    condition_families: Sequence[CandidateFamilyPlan] | None,
    execution_target_profile: ExecutionTargetProfile | None,
    target_observations: TargetObservationSnapshot | None,
) -> None:
    """Check the supplied target inputs.

    Accepted target observations are written to the run directory.
    """
    verify_family_alignment(structural_threats, condition_families)
    if execution_target_profile is not None:
        if not isinstance(execution_target_profile, ExecutionTargetProfile):
            raise TypeError(
                "execution_target_profile must be an ExecutionTargetProfile"
            )
        execution_target_profile.assert_integrity()
    if target_observations is not None:
        _verify_target_observations(target_observations, execution_target_profile)
        write_yaml(
            target_observations,
            run_dir / TARGET_OBSERVATIONS_FILENAME,
        )


def _verify_target_observations(
    target_observations: TargetObservationSnapshot,
    execution_target_profile: ExecutionTargetProfile | None,
) -> None:
    """Require intact observations pinned to the supplied target profile."""
    if not isinstance(target_observations, TargetObservationSnapshot):
        raise TypeError("target_observations must be a TargetObservationSnapshot")
    target_observations.assert_integrity()
    if execution_target_profile is None:
        raise ValueError("target_observations requires execution_target_profile")
    if (
        target_observations.target_profile_digest
        != execution_target_profile.semantic_digest
    ):
        raise ValueError(
            "target_observations profile pin does not match target profile"
        )


def _narrate(
    inputs: SP3Inputs, specs: list[ScenarioSpec]
) -> dict[str, PublishedNarrative]:
    """Run the narrate step, write ``narratives.json``; return the narratives.

    The result holds the accepted paragraph of each scenario whose reply code
    accepted, without the framing, title, steps or misuse-case fields of the
    write-up. A scenario that fell back gets the plain paragraph code writes
    from its facts, marked as a fallback; its deterministic narrative, written
    for analysts, stays in ``narratives.json`` only.
    """
    narrated = narrate_scenarios(
        specs,
        llm_client=inputs.llm_client,
        run_dir=inputs.run_dir,
        loader=inputs.loader,
        temperature=inputs.temperature,
        max_workers=inputs.max_workers,
    )
    deterministic = {
        spec.scenario_id: render_scenario_presentation(spec)[0] for spec in specs
    }
    fallbacks = {
        spec.scenario_id: write_fallback(spec)
        for spec in specs
        if spec.scenario_id in narrated and not narrated[spec.scenario_id][1].accepted
    }
    write_narratives(
        inputs.run_dir,
        narratives_payload(
            specs, narrated, deterministic=deterministic, fallbacks=fallbacks
        ),
    )
    return {
        scenario_id: (
            PublishedNarrative(narration.paragraph)
            if narration.accepted
            else PublishedNarrative(
                fallbacks[scenario_id].text,
                fallback=True,
                omitted=fallbacks[scenario_id].omitted,
            )
        )
        for scenario_id, (_, narration) in narrated.items()
    }


def _warn_one_channel_mutating_operations(
    coverage: Mapping[str, Mapping[str, int]],
) -> None:
    """Warn, without failing the run, of mutating operations only indirect reaches."""
    for name in one_channel_mutating_operations(coverage):
        logger.warning(
            "mutating operation %s has %d indirect and no direct scenario",
            name,
            coverage[name]["indirect"],
        )


def _write_report(path: Path, document: Mapping[str, Any]) -> None:
    path.write_text(
        yaml.safe_dump(dict(document), sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )


def _write_condition_families(
    run_dir: Path,
    builders: list[CandidateOutcomeBuilder],
    condition_families: Sequence[CandidateFamilyPlan],
    scenario_specs: Sequence[ScenarioSpec],
) -> None:
    """Write each candidate's family hint and whether its condition used it."""
    _write_report(
        run_dir / CONDITION_FAMILIES_FILENAME,
        condition_families_document(builders, condition_families, scenario_specs),
    )


def _withdraw_conflicting_candidates(
    check: CrossScenarioCheck,
    builders: list[CandidateOutcomeBuilder],
) -> None:
    """Close each withdrawn scenario as unpublished, with the conflict as reason."""
    for scenario_id in check.withdrawn:
        fail_candidate(
            builders,
            scenario_id,
            SP3CandidateStatus.publication_failed,
            check.diagnostics_for(scenario_id),
        )


def _run_stages_5_and_6(
    inputs: SP3Inputs,
    stage_errors: list[str],
    builders: list[CandidateOutcomeBuilder],
) -> tuple[
    list[ScenarioSpec],
    list[ScenarioEnvelope],
    list[ScenarioSpec],
    list[ScenarioEnvelope],
    list[ScenarioEnvelope],
]:
    """Generate Stage 5 specs, persist functional tests, and build envelopes.

    The cross-scenario check runs on every spec, functional tests included,
    before any is published. Returns the published non-functional scenario
    specs, their Stage 6 envelopes, the published functional-test specs, the
    functional handoffs the run wrote, and the adversarial envelopes whose
    publication completed; no list holds a spec the check withdraws, and a
    handoff appears only once written.
    """
    run_dir = inputs.run_dir
    observed_operations = observed_operation_names(inputs.execution_target_profile)
    scenario_specs = collect_stage5_specs(inputs, stage_errors, builders)
    if inputs.belief_projector is not None:
        scenario_specs = inputs.belief_projector(scenario_specs, run_dir)
    functional_test_specs = [spec for spec in scenario_specs if spec.is_functional_test]
    shaped_specs = apply_locked_shapes(
        [spec for spec in scenario_specs if not spec.is_functional_test],
        inputs.shape_locks or {},
    )
    # Deduplication follows the shape step: a duplicate group keeps the
    # scenario whose shape the model proposed.
    shaped_by_id = {spec.scenario_id: spec for spec in shaped_specs}
    deduplicated_specs = [
        shaped_by_id.get(spec.scenario_id, spec) for spec in scenario_specs
    ]
    deduplication_by_scenario = deduplicate_scenario_specs(deduplicated_specs)
    testability = testability_document(
        specs=deduplicated_specs,
        deduplication_by_scenario=deduplication_by_scenario,
        constraint_ids=[
            constraint.constraint_id
            for constraint in inputs.loss_analysis.security_constraints
        ],
        not_applicable=not_applicable_entries(builders, inputs.condition_families),
        mutating_operations=mutating_operation_names(inputs.execution_target_profile),
    )
    _write_report(run_dir / TESTABILITY_FILENAME, testability)
    _warn_one_channel_mutating_operations(testability["mutating_channel_coverage"])
    if inputs.condition_families is not None:
        _write_condition_families(
            run_dir, builders, inputs.condition_families, scenario_specs
        )
    narratives = _narrate(inputs, deduplicated_specs)
    record_fallback_omissions(narratives, builders)
    tree_siblings = build_sibling_index(deduplicated_specs)
    publication = Publication.of(inputs, observed_operations, deduplication_by_scenario)
    gherkins = model_gherkins(
        inputs,
        publication,
        deduplicated_specs,
        narratives=narratives,
        tree_siblings=tree_siblings,
    )
    presentation = Presentation(narratives, tree_siblings, gherkins)
    # Every spec as published: functional tests pass the shape step unchanged.
    cross_check = check_cross_scenario_conflicts(
        deduplicated_specs, inputs.ica_process_model_contexts
    )
    write_cross_scenario_check(run_dir, cross_check)
    _withdraw_conflicting_candidates(cross_check, builders)
    functional_test_specs = publishable_specs(functional_test_specs, cross_check)
    functional_handoffs = persist_functional_test_candidates(
        functional_test_specs, publication, presentation, stage_errors, builders
    )
    published_specs = publishable_specs(shaped_specs, cross_check)
    scenario_envelopes, published_scenario_envelopes = collect_stage6_artifacts(
        published_specs, publication, presentation, stage_errors, builders
    )
    return (
        published_specs,
        scenario_envelopes,
        functional_test_specs,
        functional_handoffs,
        published_scenario_envelopes,
    )


def _load_yaml_mapping(path: Path) -> dict | None:
    """Return the mapping in ``path``, or None if it is absent, malformed, or not one."""
    if not path.is_file():
        return None
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError:
        return None
    return data if isinstance(data, dict) else None


def _stage_1a_gate_statuses(run_dir: Path) -> dict[str, object]:
    return run_manifest.gate_statuses(
        _load_yaml_mapping(run_dir / "loss-analysis-gates.yaml")
    )


def _preserved_stage_keys(run_dir: Path) -> run_manifest.PreservedStageKeys:
    return run_manifest.preserved_stage_keys(
        _load_yaml_mapping(run_dir / "run-manifest.yaml")
    )


def _write_manifest(
    run_dir: Path,
    llm_client: LLMClient,
    candidates: Sequence[CandidateInput],
    control_structure: ControlView,
    loss_analysis: LossView,
    scenario_envelopes: list[ScenarioEnvelope],
    validation_errors: list[str],
    max_workers: int,
    temperature: float,
    stage_errors: list[str],
    run_identity: ExecutionRunIdentity,
    run_started: datetime,
    target_observations: TargetObservationSnapshot | None = None,
    functional_test_count: int = 0,
) -> None:
    """Write the run manifest YAML.

    ``scenario_envelopes`` holds the handoffs whose publication completed.
    """
    preserved = _preserved_stage_keys(run_dir)
    document = run_manifest.manifest_document(
        run_id=run_identity.run_id,
        run_dir=str(run_dir),
        created_at=run_started.isoformat(),
        model_config=effective_model_config(llm_client, temperature=temperature),
        input_hashes=run_manifest.input_hashes(
            candidates,
            control_structure,
            loss_analysis,
            preserved,
            target_observations.content_digest
            if target_observations is not None
            else None,
        ),
        prompt_hashes=hash_prompt_templates(PROMPTS_DIR),
        stage_summary=run_manifest.stage_summary(
            count_calls_by_stage(run_dir), preserved, _stage_1a_gate_statuses(run_dir)
        ),
        adversarial_scenario_count=len(scenario_envelopes),
        functional_test_count=functional_test_count,
        validation_errors=validation_errors,
        max_workers=max_workers,
        stage_errors=stage_errors,
    )
    (run_dir / "run-manifest.yaml").write_text(
        yaml.dump(
            document, default_flow_style=False, sort_keys=False, allow_unicode=True
        ),
        encoding="utf-8",
    )
