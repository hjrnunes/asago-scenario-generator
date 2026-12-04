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


def read_tools_reaching(index: Index, entity_id: str) -> list[ToolBinding]:
    """Tools that act on the entity and do not change state, read tools first."""
    effects = {
        b.tool: tool_effect(index.tool_specs[b.tool]) if b.in_catalog else UNKNOWN
        for b in tools_reaching(index, entity_id)
    }
    kept = [b for b in tools_reaching(index, entity_id) if effects[b.tool] != WRITE]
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
        if tool_effect(spec) != READ:
            continue
        shared = wanted & _tokens(
            " ".join(
                [spec.get("description") or "", spec.get("output_schema_json") or ""]
            )
        )
        if shared:
            scored.append((-len(shared), position, name))
    return [name for *_, name in sorted(scored)]


def carrier_candidates(
    index: Index, entity_id: str | None, item_label: str | None
) -> tuple[str, ...]:
    """Documented read tools that can carry a flow from the entity, best first."""
    reaching = [b.tool for b in read_tools_reaching(index, entity_id or "")]
    found = reaching or read_tools_matching(index, item_label)
    return tuple(dict.fromkeys(found))
