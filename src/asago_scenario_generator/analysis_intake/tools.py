"""Tool binding from ``ControlAction.seeded_from``; names are never matched by text."""

from __future__ import annotations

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
