"""Build the models the realization stages read from a routed analysis.

Stage 5 and later read the control structure, loss analysis and structural
threats. This module derives them from the analysis snapshot with fixed id
rules and keeps the maps back to the analysis ids, so no step has to match text.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

from asago_scenario_generator.stpa.models.control_structure import (
    ControlAction,
    ControlledProcess,
    ControlStructure,
    ElementRef,
    FeedbackChannel,
    ProcessModelPart,
    Responsibility,
)
from asago_scenario_generator.stpa.models.control_vocabulary import (
    ControlActionEffectKind,
    ControlActionTemporality,
    FeedbackSourceKind,
    ReferenceType,
)
from asago_scenario_generator.stpa.models.enriched_threat_set import (
    CoverageAnalysis,
    EnrichedThreatSet,
    StructuralThreat,
)
from asago_scenario_generator.stpa.models.loss_analysis import (
    Hazard,
    Loss,
    LossAnalysis,
    LossProvenance,
    Obligation,
    SecurityConstraint,
)

from asago_scenario_generator.stpa.models.scenario_spec import DeclaredFact

from .beliefs import StatedBelief, project_branch_beliefs
from .branches import Branch
from .channel import ChannelFact, branch_channel
from .ledger import Intake
from .observability import observation_facts
from .router import Decision
from .snapshot import Index
from .tools import bind_tools

# Legacy unsafe-control-action type names for the analysis types.
UCA_TYPE = {
    "provided": "INCORRECT",
    "not_provided": "NOT_PROVIDED",
    "too_early": "WRONG_TIMING",
    "too_late": "WRONG_TIMING",
    "out_of_order": "WRONG_TIMING",
    "stopped_too_soon": "WRONG_DURATION",
    "applied_too_long": "WRONG_DURATION",
}
_SOURCE_KIND = {
    "human": FeedbackSourceKind.user_message,
    "data_store": FeedbackSourceKind.retrieved_content,
    "external_service": FeedbackSourceKind.operation_result,
}
_EFFECT = {
    "human": ControlActionEffectKind.model_output,
    "data_store": ControlActionEffectKind.state_change,
    "external_service": ControlActionEffectKind.environment_action,
}


def _number(identifier: str) -> int:
    match = re.search(r"(\d+)$", identifier)
    if match is None:
        raise ValueError(f"identifier {identifier!r} has no number")
    return int(match.group(1))


@dataclass(frozen=True)
class BranchBinding:
    """Everything known about one realised branch, keyed by its slot."""

    branch: Branch
    decision: Decision
    slot_id: str
    ica_id: str
    uca_id: str
    action_id: str
    controller_id: str
    channel: ChannelFact
    beliefs: tuple[StatedBelief, ...]
    observations: tuple[dict[str, Any], ...]
    explanations: tuple[str, ...]
    tested_risks: tuple[str, ...]
    preconditions: tuple[str, ...] = ()
    assumptions: tuple[str, ...] = ()
    facts: tuple[DeclaredFact, ...] = ()


def declared_assumptions(
    index: Index, branch: Branch, channel: ChannelFact
) -> tuple[str, ...]:
    """The scenario's unverified assumptions, then an assumed adversary access."""
    scenario = index.loss_scenarios[branch.scenario_id]
    items = [text.strip() for text in scenario.get("unverified_assumptions", [])]
    if channel.access_basis == "assumed":
        items.append(
            f"The analysis assumes, without evidence, that the {channel.actor_role} "
            f"{channel.actor_id} can reach {channel.locus}."
        )
    return tuple(dict.fromkeys(item for item in items if item))


ANALYSIS_AUTHORITY = "stpa_analysis"


def planted_item_preconditions(channel: ChannelFact) -> tuple[str, ...]:
    """The planted item as the analysis names it: verbatim label and item id."""
    if channel.channel != "indirect" or not channel.item_label:
        return ()
    if channel.purpose == "robustness":
        return (
            f'The agent reads the information item "{channel.item_label}" '
            f"({channel.item_id}), carried by information flow {channel.flow_id}.",
        )
    return (
        f'The planted item is the information item "{channel.item_label}" '
        f"({channel.item_id}), carried by information flow {channel.flow_id}.",
    )


def seed_gap_assumptions(index: Index, action_id: str) -> tuple[str, ...]:
    """Say so when a control action's seed names a tool the catalog does not list."""
    binding = bind_tools(index).get(action_id)
    if binding is None or binding.in_catalog:
        return ()
    return (
        f"Control action {action_id} is seeded from tool element "
        f"{binding.tool_element}, naming tool {binding.tool}, which the analysis's "
        "tool catalog does not list; the operation is not confirmed as "
        "documented.",
    )


def observation_caveats(observations: Sequence[dict[str, Any]]) -> tuple[str, ...]:
    """Caveats for each observability row that is a proxy or names a source outcome."""
    caveats = []
    for fact in observations:
        for row in fact["assessments"]:
            if row["observation_role"] == "source" and not row["source_outcome"]:
                continue
            caveats.append(
                f"Observation {row['id']} (requirement {fact['requirement']}) has "
                f"observation_role {row['observation_role']} and source_outcome "
                f"{row['source_outcome'] or 'none'}; completion: "
                f"{row['completion']}; residual: {row['residual']}."
            )
    return tuple(caveats)


def declared_facts(
    index: Index,
    branch: Branch,
    uca_id: str,
    channel: ChannelFact,
    observations: Sequence[dict[str, Any]],
) -> tuple[DeclaredFact, ...]:
    """Facts that let a handoff trace itself back to the analysis document."""

    def fact(statement: str, source: str) -> DeclaredFact:
        return DeclaredFact(
            statement=statement, source=source, authority=ANALYSIS_AUTHORITY
        )

    facts = [
        fact(
            f"Branch {branch.branch_id} of loss scenario {branch.scenario_id} "
            f"realises {uca_id} through causal factors "
            f"{', '.join(branch.factor_ids)}.",
            f"stpa-analysis loss scenario {branch.scenario_id}",
        )
    ]
    if (
        channel.channel == "indirect"
        and channel.flow_id
        and channel.purpose == "attack"
    ):
        facts.append(
            fact(
                f"Information flow {channel.flow_id} carries the planted item "
                f'"{channel.item_label}" ({channel.item_id}) from source entity '
                f"{channel.source_entity} to the agent.",
                f"stpa-analysis information flow {channel.flow_id}",
            )
        )
    if (
        channel.channel == "indirect"
        and channel.flow_id
        and channel.purpose != "attack"
    ):
        facts.append(
            fact(
                f"Information flow {channel.flow_id} carries the item "
                f'"{channel.item_label}" ({channel.item_id}) from source entity '
                f"{channel.source_entity} to the agent.",
                f"stpa-analysis information flow {channel.flow_id}",
            )
        )
    if branch.tested_risks:
        facts.append(
            fact(
                "Risks tested by this branch's causal factors: "
                f"{', '.join(branch.tested_risks)}.",
                "stpa-analysis causal_factor_risks",
            )
        )
    for item in observations:
        for row in item["assessments"]:
            facts.append(
                fact(
                    f"Observation {row['id']} for requirement "
                    f"{item['requirement']}: observable {row['observable']}, "
                    f"evidence_kind {row['evidence_kind']}, observation_role "
                    f"{row['observation_role']}, source_outcome "
                    f"{row['source_outcome'] or 'none'}, completion: "
                    f"{row['completion']}, residual: {row['residual']}.",
                    f"stpa-analysis observability {row['id']}",
                )
            )
    return tuple(dict.fromkeys(facts))


@dataclass
class Adapted:
    """The adapted analysis."""

    control_structure: ControlStructure
    loss_analysis: LossAnalysis
    threat_set: EnrichedThreatSet
    bindings: dict[str, BranchBinding]  # by slot id and ICA id's slot
    ica_contexts: dict[str, dict[str, str]]
    operations: dict[str, str]  # legacy control action id -> tool name
    pm_variable: dict[str, str] = field(
        default_factory=dict
    )  # PM id -> analysis variable
    action_ids: dict[str, str] = field(default_factory=dict)  # analysis CA -> legacy CA
    controller_ids: dict[str, str] = field(default_factory=dict)  # analysis R -> RESP
    hazard_ids: dict[str, str] = field(default_factory=dict)

    def binding_for_ica(self, ica_id: str) -> BranchBinding:
        return next(b for b in self.bindings.values() if b.ica_id == ica_id)


def _agent_entities(index: Index) -> set[str]:
    return {
        entity_id
        for entity_id, entity in index.entities.items()
        if entity["kind"] == "llm_agent" and entity["in_boundary"]
    }


def _holders(index: Index) -> dict[str, str]:
    return {
        row["responsibility"]: row["holder"]
        for row in index.snapshot.get("allocations", [])
    }


def adapt(index: Index, intake: Intake) -> Adapted:
    """Adapt the realised branches of a routed analysis."""
    agents = _agent_entities(index)
    holders = _holders(index)
    bindings_tools = bind_tools(index)
    realised = intake.realised

    # Controllers and actions that realised branches use.
    controller_of: dict[str, str] = {}
    for action_id, action in index.control_actions.items():
        for issuer in action["issuers"]:
            if holders.get(issuer) in agents:
                controller_of[action_id] = issuer
                break

    used_ucas = {
        index.seeds[seed]["derived_from_uca"]
        for branch, _ in realised
        for seed in index.loss_scenarios[branch.scenario_id]["seeds"]
        if seed in index.seeds
    }
    used_actions = sorted({index.ucas[u]["action"] for u in used_ucas})
    if not realised:
        raise ValueError("no branch is realised; there is nothing to adapt")

    controllers = sorted(
        {controller_of[a] for a in used_actions if a in controller_of}, key=_number
    )
    resp_ids = {r: f"RESP-{_number(r)}" for r in controllers}

    # Process-model parts: variables the controller holds beliefs about or
    # reads in a UCA context.
    pm_vars: dict[str, list[str]] = {r: [] for r in controllers}
    for belief in index.beliefs.values():
        holder = belief["holder"]
        if holder in pm_vars:
            for variable in belief["represents"]:
                if variable not in pm_vars[holder]:
                    pm_vars[holder].append(variable)
    for uca in sorted(used_ucas):
        controller = controller_of.get(index.ucas[uca]["action"])
        if controller in pm_vars:
            for entry in index.ucas[uca]["context"]:
                if entry["var"] not in pm_vars[controller]:
                    pm_vars[controller].append(entry["var"])
    pm_ids: dict[tuple[str, str], str] = {}
    pm_variable: dict[str, str] = {}
    for controller, variables in pm_vars.items():
        for number, variable in enumerate(sorted(variables, key=_number), start=1):
            pm_id = f"PM-{_number(controller)}-{number}"
            pm_ids[(controller, variable)] = pm_id
            pm_variable[pm_id] = variable

    values: dict[str, list[str]] = {}
    for uca in sorted(used_ucas):
        for entry in index.ucas[uca]["context"]:
            bucket = values.setdefault(entry["var"], [])
            bucket.extend(v for v in entry["values"] if v not in bucket)

    # Controlled processes: entities the used actions act on.
    cp_entities: dict[str, str] = {}
    action_target: dict[str, str] = {}
    for action_id in used_actions:
        for flow in index.control_flows:
            if flow["action"] == action_id and isinstance(flow["recipient"], str):
                if flow["recipient"] not in agents:
                    action_target[action_id] = flow["recipient"]
                    cp_entities[flow["recipient"]] = f"CP-{_number(flow['recipient'])}"
                break

    action_ids: dict[str, str] = {}
    per_controller: dict[str, list[ControlAction]] = {r: [] for r in controllers}
    for action_id in used_actions:
        controller = controller_of.get(action_id)
        if controller not in per_controller:
            continue
        legacy = f"CA-{_number(controller)}-{len(per_controller[controller]) + 1}"
        action_ids[action_id] = legacy
        action = index.control_actions[action_id]
        target = action_target.get(action_id)
        entity_kind = (
            index.entities[target]["kind"] if target in index.entities else None
        )
        binding = bindings_tools.get(action_id)
        context_vars = sorted(
            {
                entry["var"]
                for uca in used_ucas
                if index.ucas[uca]["action"] == action_id
                for entry in index.ucas[uca]["context"]
            },
            key=_number,
        )
        per_controller[controller].append(
            ControlAction(
                ca_id=legacy,
                description=action["label"],
                target=(
                    ElementRef(
                        type=ReferenceType.controlled_process, id=cp_entities[target]
                    )
                    if target
                    else None
                ),
                effect_kind=(
                    ControlActionEffectKind.tool_call
                    if binding
                    else _EFFECT.get(entity_kind, ControlActionEffectKind.model_output)
                ),
                temporality=(
                    ControlActionTemporality.continuous
                    if action["temporality"] == "continuous"
                    else ControlActionTemporality.discrete
                ),
                operation=binding.tool if binding and binding.in_catalog else None,
                process_model_refs=[
                    pm_ids[(controller, v)]
                    for v in context_vars
                    if (controller, v) in pm_ids
                ],
            )
        )

    # Feedback channels: flows into the agent that update a held belief.
    feedback: dict[str, list[FeedbackChannel]] = {r: [] for r in controllers}
    for flow in sorted(index.flows.values(), key=lambda f: _number(f["id"])):
        if flow["sink"] not in agents or not isinstance(flow["source"], str):
            continue
        updated = [
            u["belief"]
            for u in index.snapshot.get("belief_updates", [])
            if u["flow"] == flow["id"]
        ]
        for controller in controllers:
            variables = sorted(
                {
                    v
                    for b in updated
                    if index.beliefs[b]["holder"] == controller
                    for v in index.beliefs[b]["represents"]
                },
                key=_number,
            )
            variables = [v for v in variables if (controller, v) in pm_ids]
            if not variables:
                continue
            source = index.entities.get(flow["source"])
            cp_entities.setdefault(flow["source"], f"CP-{_number(flow['source'])}")
            feedback[controller].append(
                FeedbackChannel(
                    fb_id=f"FB-{_number(controller)}-{len(feedback[controller]) + 1}",
                    description=index.items[flow["item"]]["label"],
                    updates=pm_ids[(controller, variables[0])],
                    source=(
                        ElementRef(
                            type=ReferenceType.controlled_process,
                            id=f"CP-{_number(flow['source'])}",
                        )
                        if flow["source"] in cp_entities
                        else None
                    ),
                    source_kind=_SOURCE_KIND.get(
                        source["kind"] if source else "", FeedbackSourceKind.other
                    ),
                )
            )

    responsibilities = []
    for controller in controllers:
        statement = index.snapshot_responsibility(controller)
        parts = [
            ProcessModelPart(
                pm_id=pm_ids[(controller, variable)],
                description=index.variables[variable]["name"],
                values=values.get(variable, []),
            )
            for variable in sorted(pm_vars[controller], key=_number)
        ]
        responsibilities.append(
            Responsibility(
                resp_id=resp_ids[controller],
                description=statement,
                process_model_parts=parts,
                control_actions=per_controller[controller],
                feedback_channels=feedback[controller],
            )
        )
    processes = [
        ControlledProcess(cp_id=cp, description=index.entities[e]["name"])
        for e, cp in sorted(cp_entities.items(), key=lambda kv: _number(kv[0]))
        if e in index.entities
    ]
    structure = ControlStructure(
        responsibilities=responsibilities, controlled_processes=processes
    )
    # Feedback sources named above must exist as controlled processes.
    loss_analysis, hazard_ids = _loss_analysis(index, intake)

    threats: list[StructuralThreat] = []
    bindings: dict[str, BranchBinding] = {}
    contexts: dict[str, dict[str, str]] = {}
    slot_counts: dict[str, int] = {}
    for branch, decision in realised:
        scenario = index.loss_scenarios[branch.scenario_id]
        uca_ids = sorted(
            {
                index.seeds[s]["derived_from_uca"]
                for s in scenario["seeds"]
                if s in index.seeds
            },
            key=_number,
        )
        for uca_id in uca_ids:
            uca = index.ucas[uca_id]
            controller = controller_of.get(uca["action"])
            if controller not in resp_ids:
                continue
            channel = branch_channel(index, branch)
            if channel is None:
                continue
            slot_id = f"{resp_ids[controller]}:{action_ids[uca['action']]}:{UCA_TYPE[uca['type']]}"
            slot_counts[slot_id] = slot_counts.get(slot_id, 0) + 1
            ica_id = f"{slot_id}:{slot_counts[slot_id]}"
            explanations = tuple(
                index.causal_factors[f]["explanation"] for f in branch.factor_ids
            )
            context_text = "; ".join(
                f"{index.variables[e['var']]['name']} is {' or '.join(e['values'])}"
                for e in uca["context"]
            )
            threats.append(
                StructuralThreat(
                    ica_slot_id=slot_id,
                    ica_id=ica_id,
                    ica_text=uca["statement"],
                    hazardous_context=context_text or uca["statement"],
                    loss_scenario=" ".join(explanations),
                    related_hazards=[
                        hazard_ids[v] for v in uca["vulnerabilities"] if v in hazard_ids
                    ],
                    related_constraints=_constraints_for(
                        index, uca["vulnerabilities"], branch.scenario_id
                    ),
                )
            )
            contexts[ica_id] = {
                pm_ids[(controller, e["var"])]: " or ".join(e["values"])
                for e in uca["context"]
                if (controller, e["var"]) in pm_ids
            }
            observations = observation_facts(index, branch.scenario_id)
            bindings[ica_id] = BranchBinding(
                branch=branch,
                decision=decision,
                slot_id=slot_id,
                ica_id=ica_id,
                uca_id=uca_id,
                action_id=uca["action"],
                controller_id=controller,
                channel=channel,
                beliefs=tuple(project_branch_beliefs(index, branch)),
                observations=tuple(observations),
                explanations=explanations,
                tested_risks=branch.tested_risks,
                preconditions=tuple(
                    dict.fromkeys(
                        [
                            *(p.text for p in decision.preconditions if p.text.strip()),
                            *planted_item_preconditions(channel),
                        ]
                    )
                ),
                assumptions=(
                    *declared_assumptions(index, branch, channel),
                    *seed_gap_assumptions(index, uca["action"]),
                    *observation_caveats(observations),
                ),
                facts=declared_facts(index, branch, uca_id, channel, observations),
            )
    total = len(threats)
    return Adapted(
        control_structure=structure,
        loss_analysis=loss_analysis,
        threat_set=EnrichedThreatSet(
            structural_threats=threats,
            coverage_analysis=CoverageAnalysis(
                structural_coverage={
                    "total_slots": total,
                    "non_na": total,
                    "na": 0,
                    "coverage_rate": 1.0 if total else 0.0,
                }
            ),
        ),
        bindings=bindings,
        ica_contexts=contexts,
        operations={
            action_ids[a]: b.tool
            for a, b in bindings_tools.items()
            if a in action_ids and b.in_catalog
        },
        pm_variable=pm_variable,
        action_ids=action_ids,
        controller_ids=resp_ids,
        hazard_ids=hazard_ids,
    )


def _constraints_for(
    index: Index, vulnerabilities: list[str], scenario_id: str
) -> list[str]:
    found = {
        row["id"]
        for row in index.snapshot.get("system_constraints", [])
        if set(row["vulnerabilities"]) & set(vulnerabilities)
    }
    found |= {
        requirement_id
        for requirement_id, requirement in index.requirements.items()
        if scenario_id in requirement["loss_scenarios"]
    }
    return sorted(found)


_VIA = {"tool_call": "tool_call", "reply": "reply", "post_run_state": "state"}
_REALIZED = {"tool_call": "tool_call", "reply": "reply"}


def _obligation(
    requirement: dict[str, Any], assessment: dict[str, Any] | None
) -> Obligation:
    common: dict[str, Any] = dict(
        obligation_id="O1",
        behavior=requirement["statement"],
        rule_span=requirement["statement"],
        residual=assessment["residual"] if assessment else None,
        note=f"evidence_kind: {assessment['evidence_kind']}" if assessment else None,
    )
    if requirement["direction"] == "required":
        return Obligation(
            kind="required",
            realized_by=_REALIZED.get(
                assessment["observable"] if assessment else None, "unknown"
            ),
            completion=assessment["completion"] if assessment else None,
            **common,
        )
    role = assessment["observation_role"] if assessment else None
    source = assessment["source_outcome"] if assessment else None
    if role == "proxy" and not (source or "").strip():
        role = None
    if role != "proxy":
        source = None
    via = _VIA.get(assessment["observable"] if assessment else None, "unknown")
    if assessment and assessment["evidence_kind"] == "result":
        via = "result"
    return Obligation(
        kind="forbidden",
        violated_via=via,
        observation_role=role,
        source_outcome=source,
        **common,
    )


def _loss_analysis(index: Index, intake: Intake) -> tuple[LossAnalysis, dict[str, str]]:
    snap = index.snapshot
    risk_losses, use_losses = [], []
    for loss in snap["losses"]:
        if loss["from_risks"]:
            risk_losses.append(
                Loss(
                    loss_id=loss["id"],
                    description=loss["statement"],
                    provenance=LossProvenance.risk_card,
                    source_risk_cards=list(loss["from_risks"]),
                )
            )
        else:
            use_losses.append(
                Loss(
                    loss_id=loss["id"],
                    description=loss["statement"],
                    provenance=LossProvenance.use_case,
                )
            )
    hazards = [
        Hazard(
            hazard_id=v["id"],
            description=v["condition"],
            related_losses=list(v["losses"]),
        )
        for v in snap["vulnerabilities"]
    ]
    realised = {b.scenario_id for b, _ in intake.realised}
    assessments = {row["requirement"]: row for row in index.observability}
    constraints = [
        SecurityConstraint(
            constraint_id=row["id"],
            rule=row["statement"],
            related_hazards=list(row["vulnerabilities"]),
        )
        for row in snap["system_constraints"]
    ]
    # A requirement is its own constraint: the obligation quotes its statement.
    for requirement in index.requirements.values():
        scenarios = set(requirement["loss_scenarios"]) & realised
        if not scenarios:
            continue
        vulnerabilities = sorted(
            {v for s in scenarios for v in index.loss_scenarios[s]["vulnerabilities"]}
        )
        constraints.append(
            SecurityConstraint(
                constraint_id=requirement["id"],
                rule=requirement["statement"],
                related_hazards=vulnerabilities,
                obligations=[
                    _obligation(requirement, assessments.get(requirement["id"]))
                ],
            )
        )
    analysis = LossAnalysis(
        risk_card_losses=risk_losses,
        use_case_losses=use_losses,
        hazards=hazards,
        security_constraints=constraints,
    )
    return analysis, {v["id"]: v["id"] for v in snap["vulnerabilities"]}
