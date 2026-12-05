"""Stage 6 of an SP3 run: render each scenario and publish its handoff.

Rendering a scenario's envelope from its spec is deterministic
(:func:`render_envelope`). The shell around it asks the model for the Gherkin
of each publishable scenario, writes the versioned handoff files, isolates a
failure to its candidate, and records the outcome on the candidate's builder.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from asago_contracts_core import validate_handoff

from asago_scenario_generator.analysis_intake.run_input import LossView
from asago_scenario_generator.stpa.models.scenario_envelope import (
    GherkinSpec,
    ScenarioEnvelope,
)
from asago_scenario_generator.stpa.models.scenario_spec import ScenarioSpec

from .and_or_tree import SiblingIndex, build_sibling_index, render_and_or_tree
from .assembly import assemble_envelope
from .deduplication import ScenarioDeduplication
from .handoff import (
    HandoffTaxonomyInputs,
    ScenarioHandoff,
    Stage1aSource,
    build_scenario_handoff,
    handoff_document,
    write_scenario_handoff,
)
from .model_gherkin import gherkins_payload, write_gherkins, write_gherkins_file
from .narration import PublishedNarrative
from .presentation import render_scenario_presentation
from .run_inputs import SP3Inputs
from .run_outcomes import (
    CandidateOutcomeBuilder,
    SP3CandidateStatus,
    builder_for,
    close_unresolved,
    fail_candidate,
)

__all__ = [
    "Presentation",
    "Publication",
    "collect_stage6_artifacts",
    "model_gherkins",
    "persist_functional_test_candidates",
    "render_envelope",
]


@dataclass(frozen=True)
class Publication:
    """What every handoff of this run is built from; fixed for the run."""

    loss_analysis: LossView
    scenarios_dir: Path
    environment_bound: bool
    enriched_operations: Mapping[str, str] | None
    observed_operations: tuple[str, ...] | None
    stage_1a_source: Stage1aSource | None
    taxonomy: HandoffTaxonomyInputs | None
    deduplication_by_scenario: Mapping[str, ScenarioDeduplication]

    @classmethod
    def of(
        cls,
        inputs: SP3Inputs,
        observed_operations: tuple[str, ...] | None,
        deduplication_by_scenario: Mapping[str, ScenarioDeduplication],
    ) -> Publication:
        return cls(
            loss_analysis=inputs.loss_analysis,
            scenarios_dir=inputs.scenarios_dir,
            environment_bound=inputs.execution_target_profile is not None,
            enriched_operations=inputs.enriched_operations,
            observed_operations=observed_operations,
            stage_1a_source=inputs.stage_1a_source,
            taxonomy=inputs.handoff_taxonomy,
            deduplication_by_scenario=deduplication_by_scenario,
        )


@dataclass(frozen=True)
class Presentation:
    """The accepted model text of the run's scenarios, by scenario ID.

    A scenario with no entry publishes the code-rendered text.
    ``tree_siblings`` names the run's scenarios by hazard for the tree.
    """

    narratives: Mapping[str, PublishedNarrative]
    tree_siblings: SiblingIndex
    gherkins: Mapping[str, GherkinSpec]


def render_envelope(
    spec: ScenarioSpec,
    narrative_override: PublishedNarrative | None = None,
    tree_siblings: SiblingIndex | None = None,
    gherkin_override: GherkinSpec | None = None,
) -> ScenarioEnvelope:
    """Render one scenario's deterministic summary into its envelope.

    No execution projection is prepared: the scenario handoff does not carry
    one, so a scenario whose failure criterion has no downstream-compilable
    detector is still rendered and published, with the limitation reported
    downstream. ``narrative_override`` replaces the rendered narrative only,
    and the envelope records whether it is a code-written fallback.
    The tree is ``and-or-tree-v1``; ``tree_siblings`` names the run's
    scenarios by hazard, and without it the tree names this scenario alone.
    ``gherkin_override`` replaces the rendered Gherkin.
    """
    narrative, tree, gherkin = render_scenario_presentation(spec)
    narrative_fallback = False
    narrative_omitted: tuple[str, ...] = ()
    if narrative_override is not None:
        narrative = narrative_override.text
        narrative_fallback = narrative_override.fallback
        narrative_omitted = narrative_override.omitted
    if gherkin_override is not None:
        gherkin = gherkin_override
    if tree_siblings is None:
        tree_siblings = build_sibling_index([spec])
    tree = render_and_or_tree(spec, tree, tree_siblings)
    return assemble_envelope(
        scenario_id=spec.scenario_id,
        scenario_spec=spec,
        narrative=narrative,
        attack_tree=tree,
        gherkin_spec=gherkin,
        gherkin_raw=gherkin.to_feature_text(),
        narrative_fallback=narrative_fallback,
        narrative_omitted=narrative_omitted,
    )


def _render_with(spec: ScenarioSpec, presentation: Presentation) -> ScenarioEnvelope:
    return render_envelope(
        spec,
        presentation.narratives.get(spec.scenario_id),
        presentation.tree_siblings,
        presentation.gherkins.get(spec.scenario_id),
    )


def _checked_scenario_handoff(
    envelope: ScenarioEnvelope, publication: Publication
) -> ScenarioHandoff:
    """Build one scenario's handoff and check the published contract."""
    handoff = build_scenario_handoff(
        envelope,
        loss_analysis=publication.loss_analysis,
        environment_bound=publication.environment_bound,
        enriched_operations=publication.enriched_operations,
        observed_operations=publication.observed_operations,
        stage_1a_source=publication.stage_1a_source,
        deduplication=publication.deduplication_by_scenario.get(envelope.scenario_id),
        taxonomy=publication.taxonomy,
    )
    violations = [
        violation.code for violation in validate_handoff(handoff_document(handoff))
    ]
    if violations:
        raise ValueError(
            f"scenario handoff violates the {handoff.schema_version} contract: "
            + "; ".join(violations)
        )
    return handoff


def _write_scenario_handoff_artifacts(
    envelope: ScenarioEnvelope, publication: Publication
) -> ScenarioHandoff:
    """Write the versioned scenario handoff for one published scenario.

    The normal product run publishes scenario meaning only: narrative, attack
    tree, Gherkin and necessary metadata, with the semantic failure criterion
    and the safe alternative retained. No execution projection, prepared text,
    delivery route, oracle selection, detector expression or judge prompt is
    written.
    """
    handoff = _checked_scenario_handoff(envelope, publication)
    write_scenario_handoff(handoff, publication.scenarios_dir)
    return handoff


def model_gherkins(
    inputs: SP3Inputs,
    publication: Publication,
    specs: list[ScenarioSpec],
    *,
    narratives: Mapping[str, PublishedNarrative],
    tree_siblings: SiblingIndex,
) -> dict[str, GherkinSpec]:
    """Request the model Gherkin of each publishable scenario; return the accepted.

    A scenario is publishable when its code-rendered handoff builds; its
    request carries that handoff's ``safe_alternative``. An accepted Gherkin
    whose handoff does not build falls back too. Writes ``gherkins.json``.
    """

    def handoff_for(spec: ScenarioSpec, gherkin: GherkinSpec | None) -> Any:
        envelope = render_envelope(
            spec, narratives.get(spec.scenario_id), tree_siblings, gherkin
        )
        return _checked_scenario_handoff(envelope, publication)

    publishable: list[tuple[ScenarioSpec, str]] = []
    for spec in specs:
        try:
            handoff = handoff_for(spec, None)
        except Exception:  # noqa: BLE001 - publication reports this failure
            continue
        publishable.append((spec, handoff.safe_alternative))
    outcomes = write_gherkins(
        publishable,
        llm_client=inputs.llm_client,
        run_dir=inputs.run_dir,
        loader=inputs.loader,
        temperature=inputs.temperature,
    )
    accepted: dict[str, GherkinSpec] = {}
    for spec, _ in publishable:
        outcome = outcomes[spec.scenario_id]
        if outcome.gherkin is None:
            continue
        try:
            handoff_for(spec, outcome.gherkin)
        except Exception as exc:  # noqa: BLE001 - keep the code-rendered Gherkin
            outcome.fall_back(f"the handoff with the model Gherkin failed: {exc}")
            continue
        accepted[spec.scenario_id] = outcome.gherkin
    write_gherkins_file(inputs.run_dir, gherkins_payload(list(outcomes.values())))
    return accepted


def persist_functional_test_candidates(
    specs: list[ScenarioSpec],
    publication: Publication,
    presentation: Presentation,
    stage_errors: list[str],
    builders: list[CandidateOutcomeBuilder],
) -> list[ScenarioEnvelope]:
    """Persist ``kind: none`` candidates without any execution projection.

    A functional test is retained in the run for the owner's information.
    It renders deterministically (no provider calls), never prepares an
    execution projection, and never enters the bundle index.  A functional
    scenario is *not* rejected for lacking an attacker.  Returns the handoffs
    written, so a failed write is not counted as one.
    """
    handoffs: list[ScenarioEnvelope] = []
    for spec in specs:
        prior_error_count = len(stage_errors)
        try:
            envelope = _render_with(spec, presentation)
            _write_scenario_handoff_artifacts(envelope, publication)
        except Exception as exc:  # noqa: BLE001 - isolate publication failure
            stage_errors.append(
                f"Functional-test publication failed for {spec.scenario_id}: {exc}"
            )
            fail_candidate(
                builders,
                spec.scenario_id,
                SP3CandidateStatus.publication_failed,
                stage_errors[prior_error_count:],
            )
            continue
        handoffs.append(envelope)
        builder = builder_for(builders, spec.scenario_id)
        if builder is not None:
            builder.close_functional_test(spec.adversary.gain)
    return handoffs


def _publish(
    envelope: ScenarioEnvelope,
    publication: Publication,
    stage_errors: list[str],
    prior_error_count: int,
    builder: CandidateOutcomeBuilder | None,
) -> bool:
    """Write one scenario companion set and assign its publication status.

    Returns True when the companion set was written, so a caller counts a
    handoff only after its .feature and YAML were both published.
    """
    try:
        _write_scenario_handoff_artifacts(envelope, publication)
    except Exception as exc:  # noqa: BLE001 - isolate publication failure
        stage_errors.append(
            f"Stage 6 artifact publication failed for {envelope.scenario_id}: {exc}"
        )
        if builder is not None:
            builder.fail(
                SP3CandidateStatus.publication_failed,
                stage_errors[prior_error_count:],
            )
        return False
    if builder is not None:
        builder.publish(stage_errors[prior_error_count:])
    return True


def _render_and_publish(
    spec: ScenarioSpec,
    publication: Publication,
    presentation: Presentation,
    stage_errors: list[str],
    builders: list[CandidateOutcomeBuilder],
) -> tuple[ScenarioEnvelope | None, bool]:
    """Render and persist one Stage 6 candidate, isolating all failure kinds.

    Returns the envelope and whether its publication completed. The envelope
    stays available to Stage 7 even when publication failed.
    """
    prior_error_count = len(stage_errors)
    try:
        envelope = _render_with(spec, presentation)
    except Exception as exc:  # noqa: BLE001 - isolate one candidate
        stage_errors.append(f"Stage 6 rendering failed for {spec.scenario_id}: {exc}")
        fail_candidate(
            builders,
            spec.scenario_id,
            SP3CandidateStatus.rendering_failed,
            stage_errors[prior_error_count:],
        )
        return None, False
    published = _publish(
        envelope,
        publication,
        stage_errors,
        prior_error_count,
        builder_for(builders, spec.scenario_id),
    )
    return envelope, published


def collect_stage6_artifacts(
    scenario_specs: list[ScenarioSpec],
    publication: Publication,
    presentation: Presentation,
    stage_errors: list[str],
    builders: list[CandidateOutcomeBuilder],
) -> tuple[list[ScenarioEnvelope], list[ScenarioEnvelope]]:
    """Concretize specs and write each accepted scenario companion set.

    Returns every rendered envelope for Stage 7 and the subset whose
    publication completed, so a failed write is not counted as a handoff.
    """
    envelopes: list[ScenarioEnvelope] = []
    published_envelopes: list[ScenarioEnvelope] = []
    for spec in scenario_specs:
        envelope, published = _render_and_publish(
            spec, publication, presentation, stage_errors, builders
        )
        if envelope is not None:
            envelopes.append(envelope)
            if published:
                published_envelopes.append(envelope)
    close_unresolved(builders)
    return envelopes, published_envelopes
