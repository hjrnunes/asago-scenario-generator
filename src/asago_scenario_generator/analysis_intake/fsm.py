"""Operation order read from the analysis' action transitions.

An action transition says what a control action requires, produces and
precedes. Resolved through ``ControlAction.seeded_from`` to tool operations,
it gives two maps: the operations that must come before each operation, and
the operations that may only come after it. Both are empty for an analysis
without transitions.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from .snapshot import Index
from .tools import bind_tools


@dataclass(frozen=True)
class FsmOrder:
    """Operation order: ``priors[op]`` come before ``op``, ``downstream[op]`` after it."""

    priors: dict[str, tuple[str, ...]] = field(default_factory=dict)
    downstream: dict[str, frozenset[str]] = field(default_factory=dict)


def _reach(edges: dict[str, set[str]]) -> dict[str, set[str]]:
    """Transitive closure of ``edges``; a cycle is walked once, never forever."""
    reached: dict[str, set[str]] = {}
    for start in edges:
        seen: set[str] = set()
        stack = list(edges[start])
        while stack:
            node = stack.pop()
            if node in seen:
                continue
            seen.add(node)
            stack.extend(edges.get(node, ()))
        reached[start] = seen
    return reached


def _produced(transition: dict[str, Any]) -> dict[str, set[str]]:
    produced: dict[str, set[str]] = defaultdict(set)
    for effect in transition.get("produces", ()):
        produced[effect["variable"]].update(effect["values"])
    return produced


def fsm_order(index: Index) -> FsmOrder:
    """Operation priors and downstream operations from ``action_transitions``."""
    transitions = index.snapshot.get("action_transitions", ())
    if not transitions:
        return FsmOrder()
    tool_of = {action: b.tool for action, b in bind_tools(index).items()}

    action_prior: dict[str, set[str]] = defaultdict(set)
    successors: dict[str, set[str]] = defaultdict(set)
    for transition in transitions:
        for later in transition.get("precedes", ()):
            successors[transition["action"]].add(later)
    for earlier, later_actions in _reach(successors).items():
        for later in later_actions:
            action_prior[later].add(earlier)

    for producer in transitions:
        produced = _produced(producer)
        for consumer in transitions:
            for need in consumer.get("requires_state", ()):
                if produced.get(need["var"], set()) & set(need["values"]):
                    action_prior[consumer["action"]].add(producer["action"])

    priors: dict[str, set[str]] = defaultdict(set)
    for action, earlier_actions in action_prior.items():
        for earlier in earlier_actions:
            if action in tool_of and earlier in tool_of:
                priors[tool_of[action]].add(tool_of[earlier])
    downstream: dict[str, set[str]] = defaultdict(set)
    for earlier, later_actions in _reach(successors).items():
        for later in later_actions:
            if earlier in tool_of and later in tool_of:
                downstream[tool_of[earlier]].add(tool_of[later])
    return FsmOrder(
        priors={
            op: tuple(sorted(found - {op}))
            for op, found in priors.items()
            if found - {op}
        },
        downstream={
            op: frozenset(found - {op})
            for op, found in downstream.items()
            if found - {op}
        },
    )
