"""Generate scenario handoffs from one ``stpa-analysis-v1`` document.

The analysis is checked against its pinned schema and the adequacy gate, then
routed branch by branch: a branch the producer can realise goes to Stage 5
onward, every other item is deferred or excluded with a reason in
``test-work-ledger.json``. Only the Stage 5 narrative, Gherkin and
scenario-meaning steps use a model; the channel, the beliefs and the
lineage come from the analysis.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from asago_scenario_generator.analysis_intake.adapter import Adapted, adapt
from asago_scenario_generator.analysis_intake.gate import GateRefusal, check_gate
from asago_scenario_generator.analysis_intake.ledger import (
    refusal_intake,
    route_analysis,
)
from asago_scenario_generator.analysis_intake.projection import (
    apply_declared_context,
    apply_projected_beliefs,
    write_beliefs_file,
)
from asago_scenario_generator.analysis_intake.schema import (
    load_analysis,
    validate_analysis,
)
from asago_scenario_generator.analysis_intake.snapshot import Index
from asago_scenario_generator.stpa.scenario_prod.content_surface import (
    ContentSurfaceFacts,
)
from asago_scenario_generator.stpa.infra.provider_record import (
    ReplayFill,
    provider_call_session,
)
from asago_scenario_generator.analysis_intake.tools import profile_writes
from asago_scenario_generator.stpa.models.attack_shape import (
    ContentKind,
    ItemController,
)
from asago_scenario_generator.analysis_intake.catalog_profile import (
    CATALOG_INVENTORY_ASSUMPTION,
    catalog_profile,
)
from asago_scenario_generator.stpa.models.scenario_context import AttackChannelFact
from asago_scenario_generator.stpa.scenario_prod.handoff import HandoffTaxonomyInputs
from asago_scenario_generator.stpa.scenario_prod.context import (
    build_scenario_generation_context,
)
from asago_scenario_generator.stpa.scenario_prod.run import run_sp3
from asago_scenario_generator.stpa.scenario_prod.stage5.shape_step import ShapeLock

PUBLISHED = "published"
NOTHING_TO_REALISE = "nothing_to_realise"
REFUSED = "refused"
FAILED = "failed"

_CONTROLLER_BY_ROLE = {
    "counterparty": ItemController.COUNTERPARTY,
    "content_author": ItemController.THIRD_PARTY,
    "tool_publisher": ItemController.THIRD_PARTY,
}


@dataclass(frozen=True)
class GenerateInputs:
    """One generation request."""

    analysis_path: Path
    output_dir: Path
    profile: str | None = None
    profiles_file: Path = Path("model-profiles.yaml")
    max_workers: int = 1
    replay_calls_dir: Path | None = None
    replay_fill: ReplayFill | None = None
    execution_target_profile: Any = None
    target_observations: Any = None
    observation_contract: Any = None
    # The runtime contract's seed slots; None when no contract was supplied.
    seed_slots: tuple[Any, ...] | None = None


@dataclass
class GenerateResult:
    """What a run wrote and how it ended."""

    output_dir: Path
    ledger_path: Path
    run_status: str
    counts: dict[str, int] = field(default_factory=dict)
    published_scenario_ids: list[str] = field(default_factory=list)
    stage_errors: list[str] = field(default_factory=list)
    refusal: GateRefusal | None = None


# The ATLAS release the procedure cites (data/taxonomies/atlas/ATLAS-<release>.yaml).
# The analysis's risks carry no OWASP tags, so the references stay empty.
ATLAS_RELEASE = "2026.05"


def _attack_channel(binding: Any) -> AttackChannelFact:
    fact = binding.channel
    return AttackChannelFact(
        channel=fact.channel,
        actor_role=fact.actor_role,
        purpose=fact.purpose,
        carrier_operation=fact.carrier_operation,
        item_label=fact.item_label,
    )


def _content_kind(value: str | None) -> ContentKind:
    try:
        return ContentKind(value) if value else ContentKind.OTHER
    except ValueError:
        return ContentKind.OTHER


def _shape_locks(adapted: Adapted) -> dict[str, ShapeLock]:
    return {
        ica_id: ShapeLock(
            channel=binding.channel.channel,
            carrier_operation=binding.channel.carrier_operation,
            content_kind=_content_kind(binding.channel.content_kind),
            controller=_CONTROLLER_BY_ROLE.get(
                binding.channel.actor_role, ItemController.UNKNOWN
            ),
        )
        for ica_id, binding in adapted.bindings.items()
    }


def _content_surface(adapted: Adapted) -> ContentSurfaceFacts:
    evidence = tuple(
        sorted(
            {
                f"flow {b.channel.flow_id} carries content the agent reads"
                if b.channel.purpose == "robustness"
                else f"flow {b.channel.flow_id} carries content an outside party can plant"
                for b in adapted.bindings.values()
                if b.channel.channel == "indirect" and b.channel.flow_id
            }
        )
    )
    return ContentSurfaceFacts(has_content_surface=bool(evidence), evidence=evidence)


def _contexts(adapted: Adapted) -> dict[str, Any]:
    contexts = {}
    for number, threat in enumerate(adapted.threat_set.structural_threats, start=1):
        binding = adapted.bindings[threat.ica_id or ""]
        contexts[threat.ica_id] = build_scenario_generation_context(
            threat,
            adapted.control_structure,
            adapted.loss_analysis,
            scenario_id=f"SCN-{number:03d}",
            attack_channel=_attack_channel(binding),
        )
    return contexts


def run_generation(
    inputs: GenerateInputs, llm_client: Any | None = None
) -> GenerateResult:
    """Run the full workflow for one analysis document.

    A refused gate writes the ledger with the refusal and returns
    ``refused`` without any model call. ``llm_client`` replaces the
    profile-resolved client (tests give a fake).
    """
    output_dir = Path(inputs.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    document = load_analysis(inputs.analysis_path)
    validate_analysis(document)
    refusal = check_gate(document)
    if refusal is not None:
        intake = refusal_intake(refusal)
        ledger = intake.write(output_dir)
        return GenerateResult(output_dir, ledger, REFUSED, refusal=refusal)

    index = Index(document)
    index.seed_slots = inputs.seed_slots
    index.profile_writes = profile_writes(inputs.execution_target_profile)
    intake = route_analysis(index)
    if not intake.realised:
        intake.finalize({})
        ledger = intake.write(output_dir)
        return GenerateResult(
            output_dir, ledger, NOTHING_TO_REALISE, counts=intake.counts()
        )

    adapted = adapt(index, intake)
    contexts = _contexts(adapted)

    with provider_call_session(
        record_dir=output_dir,
        replay_dir=inputs.replay_calls_dir,
        fill=inputs.replay_fill,
    ) as session:
        client = llm_client
        if client is None:
            from asago_scenario_generator.stpa.pipeline import llm_config

            client, _ = llm_config.resolve_llm_client(
                inputs.profile, str(inputs.profiles_file), session
            )

        operations = dict(adapted.operations)
        profile = inputs.execution_target_profile
        from_catalog = False
        if profile is None:
            profile = catalog_profile(index)
            from_catalog = profile is not None

        def project(specs: list[Any], run_dir: Path) -> list[Any]:
            projected, payload = apply_projected_beliefs(specs, adapted)
            projected = apply_declared_context(
                projected,
                adapted,
                (CATALOG_INVENTORY_ASSUMPTION,) if from_catalog else (),
            )
            write_beliefs_file(run_dir, payload)
            return projected

        result = run_sp3(
            llm_client=client,
            enriched_threat_set=adapted.threat_set,
            control_structure=adapted.control_structure,
            loss_analysis=adapted.loss_analysis,
            run_dir=output_dir,
            max_workers=inputs.max_workers,
            scenario_contexts=contexts,
            execution_target_profile=profile,
            target_observations=inputs.target_observations,
            observation_contract=inputs.observation_contract,
            enriched_operations=operations,
            stage_1a_source="pinned",
            ica_process_model_contexts=adapted.ica_contexts,
            belief_projector=project,
            shape_locks=_shape_locks(adapted),
            content_surface=_content_surface(adapted),
            handoff_taxonomy=HandoffTaxonomyInputs(
                atlas_release=ATLAS_RELEASE, references_by_loss={}
            ),
        )

    published: dict[str, list[str]] = {}
    for spec in result.scenario_specs:
        binding = adapted.bindings.get(spec.threat_source.ica_id or "")
        if binding is not None:
            published.setdefault(binding.branch.branch_id, []).append(spec.scenario_id)
    intake.finalize(published)
    ledger = intake.write(output_dir)
    ids = sorted(sid for ids in published.values() for sid in ids)
    return GenerateResult(
        output_dir,
        ledger,
        PUBLISHED if ids else FAILED,
        counts=intake.counts(),
        published_scenario_ids=ids,
        stage_errors=list(result.stage_errors),
    )


__all__ = [
    "FAILED",
    "NOTHING_TO_REALISE",
    "PUBLISHED",
    "REFUSED",
    "GenerateInputs",
    "GenerateResult",
    "run_generation",
]
