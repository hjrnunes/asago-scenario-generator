"""Stated beliefs and process-model variables, projected without a model call."""

from __future__ import annotations

from dataclasses import dataclass, field

from .branches import Branch
from .snapshot import Index

# Factors in these parts of the controller explain the action by its decision
# rule, mode or inputs, not by a flawed belief, so they state none.
BELIEFLESS_PARTS = frozenset(
    {"control_algorithm", "other_inputs", "controller_mode", "responsibility"}
)


@dataclass(frozen=True)
class StatedBelief:
    """The belief a factor states, or why it states none."""

    factor_id: str
    status: str  # "stated" or "none"
    reason: str | None = None
    variable_ids: tuple[str, ...] = ()
    variable_names: tuple[str, ...] = ()
    belief_ids: tuple[str, ...] = ()
    holders: tuple[str, ...] = ()
    assessments: tuple[str, ...] = ()
    statements: tuple[str, ...] = field(default=())


def _uca_ids(index: Index, scenario_id: str) -> set[str]:
    return {
        index.seeds[seed]["derived_from_uca"]
        for seed in index.loss_scenarios[scenario_id]["seeds"]
        if seed in index.seeds
    }


def _targeted(index: Index, locus: str, rows: list[dict]) -> list[dict]:
    """Narrow assessments to the factor's locus when it names a belief or flow."""
    if locus in index.beliefs:
        return [row for row in rows if locus in row["beliefs"]]
    if locus in index.flows:
        updated = {
            update["belief"]
            for update in index.snapshot.get("belief_updates", [])
            if update["flow"] == locus
        }
        return [
            row
            for row in rows
            if locus in row["flows"] or updated & set(row["beliefs"])
        ]
    return rows


def project_factor_belief(
    index: Index, scenario_id: str, factor_id: str
) -> StatedBelief:
    """State the flawed belief of one factor from the context-knowledge records."""
    factor = index.causal_factors[factor_id]
    part = factor["decision_part"]
    if part in BELIEFLESS_PARTS:
        return StatedBelief(factor_id, "none", f"decision_part_{part}")
    ucas = _uca_ids(index, scenario_id)
    inadequate = [
        row
        for row in index.context_knowledge
        if row["uca"] in ucas and row["verdict"] == "inadequate"
    ]
    rows = _targeted(index, factor["locus"], inadequate) or inadequate
    if not rows:
        return StatedBelief(factor_id, "none", "no_inadequate_context_knowledge")
    rows = sorted(rows, key=lambda row: row["id"])
    variables = tuple(dict.fromkeys(row["variable"] for row in rows))
    beliefs = tuple(dict.fromkeys(belief for row in rows for belief in row["beliefs"]))
    holders = tuple(
        dict.fromkeys(
            index.beliefs[belief]["holder"]
            for belief in beliefs
            if belief in index.beliefs
        )
    )
    return StatedBelief(
        factor_id,
        "stated",
        None,
        variables,
        tuple(index.variables[v]["name"] for v in variables if v in index.variables),
        beliefs,
        holders,
        tuple(row["id"] for row in rows),
        tuple(row["reason"] for row in rows),
    )


def project_branch_beliefs(index: Index, branch: Branch) -> list[StatedBelief]:
    return [
        project_factor_belief(index, branch.scenario_id, factor_id)
        for factor_id in branch.factor_ids
    ]
