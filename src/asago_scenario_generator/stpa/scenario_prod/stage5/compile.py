"""Compilation of validated Stage 5 drafts into the ScenarioSpec."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pydantic import (
    BaseModel,
)
from asago_scenario_generator.stpa.models.causal_factor import (
    CausalEvidenceStatus,
    CausalFactorKind,
)
from asago_scenario_generator.stpa.models.control_vocabulary import UCAType
from asago_scenario_generator.stpa.models.semantic_conditions import (
    SemanticCondition,
)
from asago_scenario_generator.stpa.observation_contract import (
    FailureCall,
    ObservationAssessment,
    ObservationContract,
    ObservationCriterion,
    assess_observation_criteria,
    default_observation_contract,
)
from asago_scenario_generator.stpa.models.scenario_context import (
    ScenarioGenerationContext,
)
from asago_scenario_generator.stpa.models.scenario_spec import (
    Adversary,
    AdversaryKind,
    AdversaryReach,
    AttackerBDI,
    ScenarioSpec,
)
from asago_scenario_generator.stpa.discriminating_condition import (
    ConditionCheck,
    DiscriminatingCondition,
)
from ..condition_check import (
    ConditionCheckOutcome,
    ConditionUniverse,
)
from ..tool_call_binding import ToolCallBinding, bind_tool_call_condition
from .assemble import ScenarioAssembly, assemble_scenario_spec
from .wire import (
    CausalFactorDeclaration,
    _CausalSourceChoice,
)
from .conditions import (
    _resolve_temporal_condition,
)
from .validate import (
    FUNCTIONAL_TEST_GAIN,
    _normalize_provider_semantic_proposition,
    _validate_intention_factor_handles,
)


_UNSELECTED_PROCESS_MODEL_MARKER = "Not selected as a causal factor in this scenario."


_CONDITION_DISCARDED_ANALYTICAL = (
    "The scenario is analytical-only, so the returned discriminating "
    "condition was discarded."
)


_CONDITION_DISCARDED_UNGROUNDED = (
    "No target operations or observations were supplied, so the returned "
    "discriminating condition was discarded."
)


def _discriminating_condition_result(
    condition: DiscriminatingCondition | None,
    universe: ConditionUniverse | None,
    assessment: ObservationAssessment | None,
    checked: ConditionCheckOutcome | None,
) -> tuple[DiscriminatingCondition | None, ConditionCheck | None, str | None]:
    """Return the accepted condition, its code-owned check, and any omission.

    ``checked`` is the passing check validation already ran on ``condition``;
    validation checks every condition this function would keep.
    """

    if condition is None or universe is None:
        return None, None, None
    if assessment is not None and assessment.disposition == "analytical_only":
        return None, None, _CONDITION_DISCARDED_ANALYTICAL
    if not universe.grounded:
        return None, None, _CONDITION_DISCARDED_UNGROUNDED
    if checked is None:
        raise ValueError("discriminating_condition reached compilation unchecked")
    return checked.condition, checked.check, None


def declared_failure_operation(
    safe_outcome: BaseModel | None,
    failure_call: FailureCall | None,
    *,
    uca_type: UCAType,
    observation_criteria: Sequence[BaseModel],
) -> str | None:
    """Return the operation whose call the scenario declares as its whole failure.

    The unsafe control action must be ``INCORRECT`` (provided with an unsafe
    value): a timing, duration, or omission category concerns when or
    whether the action happens, which no set of records states. The safe
    outcome must be a command attempt on one operation, every observation
    criterion that declares a claim level must be a command attempt on that
    same operation, and a failure call, when the draft has one, must be an
    incorrect call of it. A reply-level claim, a claim on another operation,
    a missing call, or a failure call of another operation declares none,
    so the binder keeps the selection the model wrote.
    """

    if uca_type is not UCAType.incorrect or safe_outcome is None:
        return None
    if getattr(safe_outcome, "claim_level", None) != "command_attempt":
        return None
    operation = getattr(safe_outcome, "operation_name", None)
    for criterion in observation_criteria:
        level = getattr(criterion, "claim_level", None)
        if level is not None and (
            level != "command_attempt"
            or getattr(criterion, "operation_name", None) != operation
        ):
            return None
    if failure_call is not None and (
        failure_call.kind != "incorrect_call"
        or failure_call.operation_name != operation
    ):
        return None
    return operation


def _materialize_adversary(draft: BaseModel) -> Adversary:
    """Derive the compiler-owned adversary fields.

    A ``kind: none`` record ignores the provider's gain text and carries the
    fixed functional-test marker. The wire carries no stimulus, so the reach
    stays null unless the adversary kind itself asserts content reach; the
    producer makes no delivery claim the handoff could publish.
    """
    if draft.kind is AdversaryKind.third_party_via_content:
        reach = AdversaryReach.retrieved_content
    else:
        reach = None
    if draft.kind is AdversaryKind.none:
        gain = FUNCTIONAL_TEST_GAIN
    else:
        gain = getattr(draft, "gain", None)
        if gain is None:
            raise ValueError("adversarial response omitted its required gain")
    return Adversary(kind=draft.kind, gain=gain, reaches_target_via=reach)


def compile_scenario_spec(
    draft: BaseModel,
    choices: tuple[_CausalSourceChoice, ...],
    context: ScenarioGenerationContext,
    assembly: ScenarioAssembly,
    observation_contract: ObservationContract | None = None,
    *,
    condition_universe: ConditionUniverse | None = None,
    condition_omitted_reason: str | None = None,
    condition_outcome: ConditionCheckOutcome | None = None,
    tool_call_binding: ToolCallBinding | None = None,
) -> ScenarioSpec:
    """Compile a normal-path draft into the published ScenarioSpec.

    The spec carries no execution contract and no executable unsafe-outcome
    condition; nothing is generated and later stripped.  Lineage stays
    compiler-owned: the exact hazard/constraint IDs derive from the immutable
    context. ``tool_call_binding`` is a condition code derived for a draft
    that publishes no discriminating condition; it is published in place of
    the ``no_condition`` binding.

    Raises:
        ScenarioAssemblyError: When the deterministic authority rejects the
            compiled draft. Any other ``KeyError``, ``TypeError`` or
            ``ValueError`` means the draft itself did not compile.
    """
    choices_by_handle = {choice.handle: choice for choice in choices}
    attacker_bdi = _materialize_context_attacker_bdi(draft, choices_by_handle)
    factors = _materialize_context_factors(draft, choices, choices_by_handle, context)
    outcome = draft.unsafe_outcome
    _normalize_provider_semantic_proposition(outcome, context)
    adversary = _materialize_adversary(draft.adversary)
    criteria, contract, assessment = _normal_observation_assessment(
        outcome, observation_contract
    )
    condition, condition_check, discarded_reason = _discriminating_condition_result(
        getattr(outcome, "discriminating_condition", None),
        condition_universe,
        assessment,
        condition_outcome,
    )
    omitted_reason = condition_omitted_reason or discarded_reason
    if tool_call_binding is None or condition is not None:
        tool_call_binding = bind_tool_call_condition(
            condition,
            condition_universe.fact_values if condition_universe is not None else {},
            condition_omitted_reason=omitted_reason,
            failure_operation=declared_failure_operation(
                outcome.safe_observable_outcome,
                getattr(outcome, "failure_call", None),
                uca_type=context.ica.uca_type,
                observation_criteria=outcome.observation_criteria,
            ),
            read_arguments=(
                condition_universe.read_arguments
                if condition_universe is not None
                else None
            ),
        )
    return assemble_scenario_spec(
        assembly,
        context,
        defender_vulnerabilities=_materialize_context_vulnerabilities(
            factors,
            context,
        ),
        causal_factors=factors,
        attacker_bdi=attacker_bdi,
        unsafe_outcome_semantic_proposition=outcome.semantic_proposition,
        unsafe_outcome_failure_call=getattr(outcome, "failure_call", None),
        adversary=adversary,
        observation_criteria=criteria,
        observation_assessment=assessment,
        observation_contract_id=contract.contract_id if contract is not None else None,
        observation_contract_digest=(
            contract.content_digest if contract is not None else None
        ),
        safe_observable_outcome=outcome.safe_observable_outcome,
        discriminating_condition=condition,
        condition_check=condition_check,
        condition_omitted_reason=omitted_reason,
        tool_call_condition_status=tool_call_binding.status,
        tool_call_condition=tool_call_binding.condition,
    )


def _normal_observation_assessment(
    outcome: BaseModel, observation_contract: ObservationContract | None
) -> tuple[
    list[ObservationCriterion],
    ObservationContract | None,
    ObservationAssessment | None,
]:
    criteria = [
        ObservationCriterion.model_validate(item.model_dump(mode="json"))
        for item in outcome.observation_criteria
    ]
    contract = observation_contract or (
        default_observation_contract() if criteria else None
    )
    assessment = (
        assess_observation_criteria(criteria, contract)
        if contract is not None
        else None
    )
    return criteria, contract, assessment


def _materialize_context_attacker_bdi(
    draft: BaseModel,
    choices_by_handle: Mapping[str, _CausalSourceChoice],
) -> AttackerBDI:
    """Compile provider attacker prose and local intention handles."""
    attacker_draft = draft.attacker_bdi
    _validate_intention_factor_handles(attacker_draft, draft.causal_factors)
    return AttackerBDI(
        beliefs=list(attacker_draft.beliefs),
        desires=list(attacker_draft.desires),
        intentions=[
            _materialize_intention(item, choices_by_handle)
            for item in attacker_draft.intentions
        ],
    )


def _materialize_context_factors(
    draft: BaseModel,
    choices: tuple[_CausalSourceChoice, ...],
    choices_by_handle: Mapping[str, _CausalSourceChoice],
    context: ScenarioGenerationContext,
) -> list[CausalFactorDeclaration]:
    """Compile causal factors and close their temporal references."""
    factor_order = {
        factor.source_handle: index
        for index, factor in enumerate(draft.causal_factors, start=1)
    }
    return [
        _materialize_causal_factor(
            item,
            choices_by_handle,
            temporal_condition=_resolve_temporal_condition(
                item.temporal_condition,
                item.source_handle,
                choices,
                context,
                factor_order=factor_order,
                binding_scope=f"factor-{factor_order[item.source_handle]}",
            ),
        )
        for item in draft.causal_factors
    ]


def _materialize_context_vulnerabilities(
    factors: Sequence[CausalFactorDeclaration],
    context: ScenarioGenerationContext,
) -> dict[str, str]:
    """Derive public PM annotations from one causal story.

    Contextual providers explain a process-model flaw only through the exact
    causal-factor source and evidence.  Every supplied PM still appears in
    the legacy public map; a PM without a selected factor receives a
    scenario-scoped marker rather than an assertion that its evidence is
    absent.
    """
    vulnerabilities = {
        belief.element_id: _UNSELECTED_PROCESS_MODEL_MARKER
        for belief in context.target_control_path.process_model_parts
    }
    for factor in factors:
        if factor.kind is CausalFactorKind.process_model_flaw:
            if factor.source_id in vulnerabilities:
                vulnerabilities[factor.source_id] = factor.evidence
    return vulnerabilities


def _materialize_intention(
    draft: BaseModel,
    choices: dict[str, _CausalSourceChoice],
) -> str:
    """Attach exact structural identities to one model-authored intention."""
    source_ids = tuple(
        dict.fromkeys(choices[handle].source_id for handle in draft.source_handles)
    )
    return f"{draft.description.strip()} [structural sources: {', '.join(source_ids)}]"


def _materialize_causal_factor(
    draft: BaseModel,
    choices: dict[str, _CausalSourceChoice],
    *,
    temporal_condition: SemanticCondition | None = None,
) -> CausalFactorDeclaration:
    """Compile one local causal-source handle into the closed domain record."""
    choice = choices[draft.source_handle]
    evidence_status = draft.evidence_status
    bounded_assumption = getattr(draft, "bounded_assumption", None)
    capability_refs = tuple(getattr(draft, "capability_refs", ()))
    access_refs = tuple(getattr(draft, "access_refs", ()))
    if (
        bounded_assumption is not None
        and evidence_status is CausalEvidenceStatus.structural_failure
        and not capability_refs
        and not access_refs
    ):
        evidence_status = CausalEvidenceStatus.bounded_assumption
    return CausalFactorDeclaration(
        kind=choice.kind,
        source_id=choice.source_id,
        evidence=draft.evidence,
        temporal_condition=(
            temporal_condition
            if temporal_condition is not None
            else getattr(draft, "temporal_condition", None)
        ),
        evidence_status=evidence_status,
        capability_refs=capability_refs,
        access_refs=access_refs,
        bounded_assumption=bounded_assumption,
    )
