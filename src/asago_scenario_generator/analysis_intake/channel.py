"""Direct or indirect attack channel, and the planted item's provenance."""

from __future__ import annotations

from dataclasses import dataclass

from .branches import Branch
from .snapshot import Index
from .tools import tools_reaching

_STORE_KINDS = frozenset({"data_store", "external_service"})
_INDIRECT_ROLES = frozenset(
    {"counterparty", "content_author", "tool_publisher", "other"}
)


@dataclass(frozen=True)
class ChannelFact:
    """The channel of one branch with the provenance that decided it."""

    channel: str
    adversary_id: str
    actor_id: str
    actor_role: str
    verbs: tuple[str, ...]
    locus: str
    flow_id: str | None = None
    item_id: str | None = None
    item_label: str | None = None
    source_entity: str | None = None
    carrier_operation: str | None = None
    carrier_candidates: tuple[str, ...] = ()
    access_basis: str = "evidenced"


def _adversary_ids(index: Index, branch: Branch) -> list[str]:
    found = []
    for factor_id in branch.factor_ids:
        factor = index.causal_factors[factor_id]
        if factor["origin"] == "adversarial" and factor.get("adversary") is not None:
            if factor["adversary"] not in found:
                found.append(factor["adversary"])
    return found


def infer_channel(index: Index, branch: Branch) -> ChannelFact | None:
    """Infer the channel from the branch's first adversary, or ``None`` if it is open.

    A user acting through a flow from a person is a direct attack. Anyone else
    reaching the agent through a flow, such as a stored record, a document, a
    queue reply or a tool output, is an indirect one: the flow's information
    item is the planted item and the flow's source is where it is planted.
    """
    for adversary_id in _adversary_ids(index, branch):
        adversary = index.adversaries[adversary_id]
        grant = adversary["uses"]
        actor = index.actors.get(grant["actor"])
        if actor is None:
            continue
        flow = index.flows.get(grant["locus"])
        base = dict(
            adversary_id=adversary_id,
            actor_id=actor["id"],
            actor_role=actor["role"],
            verbs=tuple(grant["verbs"]),
            locus=grant["locus"],
            access_basis=adversary["access_basis"],
        )
        if flow is None:
            if actor["role"] == "user":
                return ChannelFact("direct", **base)
            continue
        source = flow["source"] if isinstance(flow["source"], str) else None
        item = index.items.get(flow["item"])
        source_kind = (
            index.entities[source]["kind"] if source in index.entities else None
        )
        is_stored = source_kind in _STORE_KINDS
        if actor["role"] == "user" and not is_stored:
            return ChannelFact(
                "direct",
                flow_id=flow["id"],
                item_id=flow["item"],
                item_label=item["label"] if item else None,
                source_entity=source,
                **base,
            )
        if actor["role"] == "user" or actor["role"] in _INDIRECT_ROLES:
            candidates = tuple(
                dict.fromkeys(b.tool for b in tools_reaching(index, source or ""))
            )
            return ChannelFact(
                "indirect",
                flow_id=flow["id"],
                item_id=flow["item"],
                item_label=item["label"] if item else None,
                source_entity=source,
                carrier_operation=candidates[0] if candidates else flow["id"],
                carrier_candidates=candidates,
                **base,
            )
    return None
