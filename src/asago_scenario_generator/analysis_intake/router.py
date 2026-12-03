"""The Slice 1 admissibility router.

A branch is realised only when it is adversarial and every precondition it
needs is one a test can play or set up today: a user turn, content the agent
reads, or backend state. Everything else is deferred with a named reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .branches import Branch
from .channel import infer_channel
from .snapshot import Index

# The method's agent-test vocabulary at the pinned schema commit.
PLAYABLE_TOKENS = frozenset({"user_turn", "read_content", "backend_state"})
GATE_TOKENS = frozenset({"supervisory_state"})
FAULT_TOKENS = frozenset(
    {
        "error",
        "timeout",
        "malformed_or_partial",
        "false_success",
        "delayed",
        "duplicated",
        "dropped",
    }
)
PRINCIPAL_TOKENS = frozenset({"principal_message"})
VOCABULARY = PLAYABLE_TOKENS | GATE_TOKENS | FAULT_TOKENS | PRINCIPAL_TOKENS

REALISE = "realise"
DEFER = "deferred"

REASON_NON_ADVERSARIAL = "requires_non_adversarial_handoff"
REASON_RUNTIME_FIXTURE = "requires_runtime_fault_or_gate_fixture"
REASON_PRINCIPAL = "requires_principal_message"
REASON_PLACEHOLDER = "placeholder_source_flow"
REASON_CHANNEL = "adversary_channel_undetermined"

_LEAD = re.compile(r"^\s*([a-z_]+)\s*:\s*(.+?)\s*$", re.DOTALL)
_TRAIL = re.compile(r"^(.*?)\s*\(([a-z_]+)\)\s*\.?\s*$", re.DOTALL)


@dataclass(frozen=True)
class Precondition:
    """One environment precondition: its vocabulary token (if any) and its prose."""

    token: str | None
    text: str


def parse_precondition(raw: str) -> Precondition:
    """Split a precondition into token and text; plain prose has no token.

    The token is read from a leading ``token:`` or a trailing ``(token)``, and
    only when it is in the method's vocabulary.
    """
    lead = _LEAD.match(raw)
    if lead and lead.group(1) in VOCABULARY:
        return Precondition(lead.group(1), lead.group(2))
    trail = _TRAIL.match(raw)
    if trail and trail.group(2) in VOCABULARY and trail.group(1):
        return Precondition(trail.group(2), trail.group(1).strip())
    return Precondition(None, raw.strip())


@dataclass(frozen=True)
class Decision:
    status: str
    reason: str | None = None
    detail: tuple[str, ...] = ()
    preconditions: tuple[Precondition, ...] = field(default=())


def adversarial_factors(index: Index, branch: Branch) -> list[dict]:
    """The branch's factors with ``origin == "adversarial"`` and an adversary."""
    found = []
    for factor_id in branch.factor_ids:
        factor = index.causal_factors[factor_id]
        if factor["origin"] == "adversarial" and factor.get("adversary") is not None:
            found.append(factor)
    return found


def _scenario_variables(index: Index, scenario_id: str) -> set[str]:
    """Variables in the context of the scenario's UCAs, with their inputs."""
    ucas = {
        index.seeds[seed]["derived_from_uca"]
        for seed in index.loss_scenarios[scenario_id]["seeds"]
        if seed in index.seeds
    }
    found: set[str] = set()
    pending = [entry["var"] for uca in ucas for entry in index.ucas[uca]["context"]]
    while pending:
        variable = pending.pop()
        if variable in found or variable not in index.variables:
            continue
        found.add(variable)
        pending.extend(index.variables[variable]["computed_from_variables"])
    return found


def environment_updated_variables(index: Index) -> set[str]:
    """Variables that an ``environment_control`` action updates at run time.

    The action's issuing responsibilities are held by some entities; an
    information flow from such a holder to a recipient of the action updates
    each belief tied to it, and each belief represents variables.
    """
    controls = {
        scope["action"]
        for scope in index.action_scopes
        if scope["scope"] == "environment_control"
    }
    if not controls:
        return set()
    holders = {
        allocation["holder"]
        for action in controls
        for allocation in index.snapshot.get("allocations", [])
        if allocation["responsibility"] in index.control_actions[action]["issuers"]
    }
    recipients = {
        flow["recipient"]
        for flow in index.control_flows
        if flow["action"] in controls and isinstance(flow["recipient"], str)
    }
    flows = {
        flow["id"]
        for flow in index.flows.values()
        if isinstance(flow["source"], str)
        and flow["source"] in holders
        and flow["sink"] in recipients
    }
    beliefs = {
        update["belief"]
        for update in index.snapshot.get("belief_updates", [])
        if update["flow"] in flows
    }
    return {
        variable
        for belief in beliefs
        if belief in index.beliefs
        for variable in index.beliefs[belief]["represents"]
    }


def environment_controlled_variables(index: Index, scenario_id: str) -> list[str]:
    """Context variables of the scenario's UCAs that an environment action updates."""
    updated = environment_updated_variables(index)
    return sorted(updated & _scenario_variables(index, scenario_id))


def _placeholder_flows(index: Index, adversaries: list[dict]) -> list[str]:
    flows = []
    for factor in adversaries:
        grant = index.adversaries[factor["adversary"]]["uses"]
        flow = index.flows.get(grant["locus"])
        if flow is not None and not isinstance(flow["source"], str):
            flows.append(flow["id"])
    return sorted(set(flows))


def route_branch(index: Index, branch: Branch) -> Decision:
    """Route one branch of an agent-testable loss scenario."""
    adversaries = adversarial_factors(index, branch)
    if not adversaries:
        return Decision(DEFER, REASON_NON_ADVERSARIAL)
    scenario = index.loss_scenarios[branch.scenario_id]
    parsed = tuple(
        parse_precondition(text) for text in scenario["environment_preconditions"]
    )
    tokens = {item.token for item in parsed if item.token}
    runtime = sorted(tokens & (GATE_TOKENS | FAULT_TOKENS))
    if runtime:
        return Decision(DEFER, REASON_RUNTIME_FIXTURE, tuple(runtime), parsed)
    structural = [
        f"{factor_id}:{index.causal_factors[factor_id]['origin']}"
        for factor_id in branch.factor_ids
        if index.causal_factors[factor_id]["origin"] in {"environment", "software_flaw"}
        and index.causal_factors[factor_id]["failure"] is True
    ]
    controlled = environment_controlled_variables(index, branch.scenario_id)
    if structural or controlled:
        return Decision(
            DEFER, REASON_RUNTIME_FIXTURE, tuple(structural + controlled), parsed
        )
    if tokens & PRINCIPAL_TOKENS:
        return Decision(DEFER, REASON_PRINCIPAL, ("principal_message",), parsed)
    placeholders = _placeholder_flows(index, adversaries)
    if placeholders:
        return Decision(DEFER, REASON_PLACEHOLDER, tuple(placeholders), parsed)
    if infer_channel(index, branch) is None:
        return Decision(DEFER, REASON_CHANNEL, (), parsed)
    return Decision(REALISE, None, (), parsed)
