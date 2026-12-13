"""A read-only id index over the analysis snapshot."""

from __future__ import annotations

from typing import Any


def _by_id(rows: list[dict[str, Any]], key: str = "id") -> dict[str, dict[str, Any]]:
    return {row[key]: row for row in rows}


class Index:
    """Id lookups over one analysis document."""

    def __init__(self, document: dict[str, Any]) -> None:
        self.document = document
        # Set by the run: the runtime contract's seed slots (None when no
        # contract was supplied) and the tools a target profile says change state.
        self.seed_slots: tuple[Any, ...] | None = None
        self.profile_writes: frozenset[str] = frozenset()
        snap = document["snapshot"]
        self.snapshot = snap
        self.handoff = document["handoff"]
        self.loss_scenarios = _by_id(snap.get("loss_scenarios", []))
        self.causal_factors = _by_id(snap.get("causal_factors", []))
        self.adversaries = _by_id(snap.get("adversary_assumptions", []))
        self.actors = _by_id(snap.get("actors", []))
        self.entities = _by_id(snap.get("entities", []))
        self.flows = _by_id(snap.get("information_flows", []))
        self.items = _by_id(snap.get("information_items", []))
        self.ucas = _by_id(snap.get("ucas", []))
        self.seeds = _by_id(snap.get("seeds", []))
        self.beliefs = _by_id(snap.get("beliefs", []))
        self.variables = _by_id(snap.get("variables", []))
        # Absent on analyses recorded before variable dynamics; then empty.
        self.variable_dynamics = _by_id(snap.get("variable_dynamics", []), "variable")
        self.control_actions = _by_id(snap.get("control_actions", []))
        self.control_flows = snap.get("control_flows", [])
        self.tool_elements = _by_id(snap.get("tool_elements", []))
        self.requirements = _by_id(snap.get("requirements", []))
        self.observability = snap.get("observability", [])
        self.context_knowledge = snap.get("context_knowledge", [])
        self.action_scopes = snap.get("action_scopes", [])
        self.scenario_facts = {
            row["loss_scenario"]: row for row in self.handoff.get("scenario_facts", [])
        }
        self.factor_risks = {
            row["factor"]: row for row in document.get("causal_factor_risks", [])
        }
        catalog = snap.get("input", {}).get("tools")
        self.tool_specs = (
            {tool["name"]: tool for tool in catalog["tools"]} if catalog else {}
        )
        self.has_tool_catalog = catalog is not None
        self.responsibilities = _by_id(snap.get("responsibilities", []))
        # Absent on analyses recorded before the formal pass.
        self.item_classifications = _by_id(snap.get("item_classifications", []))
        self.protected_surfaces = tuple(self.handoff.get("protected_surfaces", ()))

    def snapshot_responsibility(self, identifier: str) -> str:
        return self.responsibilities[identifier]["statement"]
