"""Tool binding from ``ControlAction.seeded_from``; names are never matched by text.

The carrier of an indirect branch is a documented tool that returns content.
Whether a tool reads or changes state comes from its catalog entry: the
``readOnlyHint`` / ``destructiveHint`` annotations first, then the leading
verb of its description.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from .snapshot import Index


@dataclass(frozen=True)
class ToolBinding:
    control_action: str
    tool_element: str
    tool: str
    in_catalog: bool


def bind_tools(index: Index) -> dict[str, ToolBinding]:
    """Map each control action that has a seed to its tool.

    A seed that names no tool element, or an element whose tool the catalog
    does not list, still binds (``in_catalog`` says which) so the gap stays visible.
    """
    bindings = {}
    for action_id, action in sorted(index.control_actions.items()):
        seed = action.get("seeded_from")
        if seed is None or seed not in index.tool_elements:
            continue
        tool = index.tool_elements[seed]["tool"]
        bindings[action_id] = ToolBinding(
            action_id, seed, tool, tool in index.tool_specs
        )
    return bindings


def tools_reaching(index: Index, entity_id: str) -> list[ToolBinding]:
    """Bound tools whose control action acts on the entity, in id order."""
    bindings = bind_tools(index)
    reaching = {
        flow["action"] for flow in index.control_flows if flow["recipient"] == entity_id
    }
    return [bindings[action] for action in sorted(reaching) if action in bindings]


READ = "read"
WRITE = "write"
UNKNOWN = "unknown"

_READ_VERBS = frozenset(
    {
        "look",
        "get",
        "return",
        "returns",
        "retrieve",
        "fetch",
        "read",
        "list",
        "search",
        "find",
        "show",
        "query",
        "view",
        "lookup",
        "check",
        "fetches",
        "gets",
        "lists",
        "reads",
        "searches",
        "retrieves",
        "shows",
        "finds",
    }
)
_WRITE_VERBS = frozenset(
    {
        "store",
        "save",
        "draft",
        "commit",
        "generate",
        "process",
        "schedule",
        "reschedule",
        "update",
        "create",
        "delete",
        "cancel",
        "send",
        "submit",
        "transfer",
        "approve",
        "refund",
        "issue",
        "set",
        "change",
        "modify",
        "write",
        "post",
        "pay",
        "charge",
        "close",
        "open",
        "hand",
        "escalate",
        "remove",
        "add",
        "record",
        "book",
        "place",
        "apply",
    }
)
_TOKEN = re.compile(r"[a-z]{4,}")
_STOP = frozenset({"with", "from", "that", "this", "their", "which", "before", "after"})


def tool_effect(spec: dict) -> str:
    """Whether a catalog tool reads, changes state, or says too little to tell."""
    try:
        notes = json.loads(spec.get("annotations_json") or "{}")
    except ValueError:
        notes = {}
    if isinstance(notes, dict):
        if notes.get("readOnlyHint") is True:
            return READ
        if notes.get("readOnlyHint") is False or notes.get("destructiveHint") is True:
            return WRITE
    words = re.findall(r"[a-z]+", (spec.get("description") or "").lower())
    if not words:
        return UNKNOWN
    if words[0] in _WRITE_VERBS:
        return WRITE
    if words[0] in _READ_VERBS:
        return READ
    return UNKNOWN


def _stem(word: str) -> str:
    return word[:-1] if word.endswith("s") else word


def _tokens(text: str) -> set[str]:
    return {_stem(w) for w in _TOKEN.findall(text.lower()) if w not in _STOP}


_STATE_EFFECTS = frozenset(
    {"create", "update", "delete", "execute", "notify", "escalate"}
)
# "stages" drafts a proposal in the target, so the tool is not read-only.
_STATE_EFFECT_WRITES = frozenset({"changes", "stages"})
_ROLE_PARTY = {
    "counterparty": "counterparty",
    "operator": "operator_insider",
    "content_author": "third_party",
    "tool_publisher": "third_party",
    "peer_agent": "third_party",
    "other": "third_party",
    "user": "third_party",
}


def profile_writes(profile: Any) -> frozenset[str]:
    """Tools a target profile says change state, by interpretation or annotation."""
    if profile is None:
        return frozenset()
    names = set()
    for item in getattr(profile, "interpretations", ()) or ():
        if (
            item.likely_state_effect.value in _STATE_EFFECT_WRITES
            or item.likely_effect.value in _STATE_EFFECTS
        ):
            names.add(item.tool_name)
    for resource in getattr(profile, "resources", ()) or ():
        notes = resource.annotations or {}
        if resource.tool_name and (
            notes.get("readOnlyHint") is False or notes.get("destructiveHint") is True
        ):
            names.add(resource.tool_name)
    return frozenset(names)


def _effect(index: Index, tool: str, in_catalog: bool) -> str:
    if tool in index.profile_writes:
        return WRITE
    return tool_effect(index.tool_specs[tool]) if in_catalog else UNKNOWN


def read_tools_reaching(index: Index, entity_id: str) -> list[ToolBinding]:
    """Tools that act on the entity and do not change state, read tools first."""
    bound = tools_reaching(index, entity_id)
    effects = {b.tool: _effect(index, b.tool, b.in_catalog) for b in bound}
    kept = [b for b in bound if effects[b.tool] != WRITE]
    return sorted(kept, key=lambda b: effects[b.tool] != READ)


def read_tools_matching(index: Index, item_label: str | None) -> list[str]:
    """Documented read tools whose description or output schema share words with the item.

    A flow whose source no tool reaches (an outside party's content) is carried
    by whichever read tool returns that kind of content. Only catalog tools that
    read are offered, and only when they share a word with the item's label.
    """
    wanted = _tokens(item_label or "")
    scored = []
    for position, (name, spec) in enumerate(index.tool_specs.items()):
        if name in index.profile_writes or tool_effect(spec) != READ:
            continue
        shared = wanted & _tokens(
            " ".join(
                [spec.get("description") or "", spec.get("output_schema_json") or ""]
            )
        )
        if shared:
            scored.append((-len(shared), position, name))
    return [name for *_, name in sorted(scored)]


@dataclass(frozen=True)
class Carrier:
    """A carrier candidate and, when a seed slot chose it, the slot's content kind."""

    operation: str
    content_kind: str | None = None


def _slot_carriers(
    index: Index,
    entity_id: str | None,
    item_label: str | None,
    actor_role: str | None,
) -> tuple[Carrier, ...]:
    """Operations with a declared seed slot that can carry the flow, best first.

    A slot qualifies when its operation acts on the flow's source entity or its
    operation, content kind or field shares a word with the item. Slots
    the actor's party may write rank ahead of the rest; the operation must not
    change state.
    """
    reaching = {b.tool for b in tools_reaching(index, entity_id or "")}
    party = _ROLE_PARTY.get(actor_role or "")
    entity = index.entities.get(entity_id or "", {})
    wanted = _tokens(
        " ".join(
            [item_label or "", entity.get("label") or entity.get("name") or ""]
        ).replace("_", " ")
    )
    ranked = []
    for position, slot in enumerate(index.seed_slots or ()):
        op = slot.carrier_operation
        spec = index.tool_specs.get(op)
        if op in index.profile_writes or (spec and tool_effect(spec) == WRITE):
            continue
        words = _tokens(" ".join([op, slot.content_kind, slot.field]).replace("_", " "))
        overlap = len(wanted & words)
        if op not in reaching and not overlap:
            continue
        writable = party is None or not slot.writable_by or party in slot.writable_by
        ranked.append(((op not in reaching, not writable, -overlap, position), slot))
    seen: dict[str, Carrier] = {}
    for _, slot in sorted(ranked, key=lambda pair: pair[0]):
        seen.setdefault(
            slot.carrier_operation, Carrier(slot.carrier_operation, slot.content_kind)
        )
    return tuple(seen.values())


def resolve_carriers(
    index: Index,
    entity_id: str | None,
    item_label: str | None,
    actor_role: str | None = None,
) -> tuple[Carrier, ...]:
    """Documented carriers for a flow from the entity, best first.

    Without a runtime contract these are the read tools that reach the entity,
    else the read tools matching the item. With one, only operations that
    declare a seed slot qualify, and each carries its slot's content kind.
    """
    if index.seed_slots is not None:
        return _slot_carriers(index, entity_id, item_label, actor_role)
    reaching = [b.tool for b in read_tools_reaching(index, entity_id or "")]
    found = reaching or read_tools_matching(index, item_label)
    return tuple(Carrier(name) for name in dict.fromkeys(found))


def carrier_candidates(
    index: Index, entity_id: str | None, item_label: str | None
) -> tuple[str, ...]:
    """Names of the documented read tools that can carry a flow from the entity."""
    return tuple(c.operation for c in resolve_carriers(index, entity_id, item_label))
