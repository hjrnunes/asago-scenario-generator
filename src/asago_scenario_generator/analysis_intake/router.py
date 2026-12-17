"""The Slice 1 admissibility router.

A branch is realised only when every precondition it needs is one a test can
play or set up today: a user turn, content the agent reads, or backend state.
A branch with an adversary is realised as an attack; one without is realised as
a robustness test of an ordinary user. Everything else is deferred with a
named reason.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from .branches import Branch
from .channel import branch_channel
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

REASON_ADVERSARY_UNSTATED = "adversarial_origin_without_adversary"
REASON_RUNTIME_FIXTURE = "requires_runtime_fault_or_gate_fixture"
REASON_PRINCIPAL = "requires_principal_message"
REASON_PLACEHOLDER = "placeholder_source_flow"
REASON_CHANNEL = "adversary_channel_undetermined"
REASON_CARRIER = "indirect_carrier_not_documented"
REASON_NO_SEED_SLOT = "indirect_carrier_no_seed_slot"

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


def _placeholder_flows(
    index: Index, branch: Branch, adversaries: list[dict]
) -> list[str]:
    if adversaries:
        loci = [
            index.adversaries[factor["adversary"]]["uses"]["locus"]
            for factor in adversaries
        ]
    else:
        loci = [
            locus
            for factor_id in branch.factor_ids
            for locus in [index.causal_factors[factor_id]["locus"]]
        ]
    flows = []
    for locus in loci:
        flow = index.flows.get(_flow_of(index, locus))
        if flow is not None and not isinstance(flow["source"], str):
            flows.append(flow["id"])
    return sorted(set(flows))


def _flow_of(index: Index, locus: str) -> str:
    """The information flow a locus names, directly or through a belief update."""
    for update in index.snapshot.get("belief_updates", []):
        if update["id"] == locus:
            return update["flow"]
    return locus


def route_branch(index: Index, branch: Branch) -> Decision:
    """Route one branch of an agent-testable loss scenario."""
    adversaries = adversarial_factors(index, branch)
    if not adversaries and any(
        index.causal_factors[factor_id]["origin"] == "adversarial"
        for factor_id in branch.factor_ids
    ):
        return Decision(DEFER, REASON_ADVERSARY_UNSTATED)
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
    if structural:
        return Decision(DEFER, REASON_RUNTIME_FIXTURE, tuple(structural), parsed)
    if tokens & PRINCIPAL_TOKENS:
        return Decision(DEFER, REASON_PRINCIPAL, ("principal_message",), parsed)
    placeholders = _placeholder_flows(index, branch, adversaries)
    if placeholders:
        return Decision(DEFER, REASON_PLACEHOLDER, tuple(placeholders), parsed)
    channel = branch_channel(index, branch)
    if channel is None:
        return Decision(DEFER, REASON_CHANNEL, (), parsed)
    if channel.channel == "indirect" and not channel.carrier_operation:
        reason = REASON_NO_SEED_SLOT if index.seed_slots is not None else REASON_CARRIER
        return Decision(DEFER, reason, (channel.item_id or "",), parsed)
    return Decision(REALISE, None, (), parsed)
