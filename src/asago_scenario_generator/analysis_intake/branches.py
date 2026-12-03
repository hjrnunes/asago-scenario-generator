"""One realization candidate per conjunctive branch of a loss scenario."""

from __future__ import annotations

from dataclasses import dataclass

from .snapshot import Index


@dataclass(frozen=True)
class Branch:
    """``requires`` alone, or ``requires`` plus one alternative group."""

    scenario_id: str
    branch_id: str
    factor_ids: tuple[str, ...]
    tested_risks: tuple[str, ...]


def expand_scenario(index: Index, scenario_id: str) -> list[Branch]:
    """Return the branches of one loss scenario in document order.

    A scenario without alternatives has one branch; otherwise each alternative
    group makes one. ``tested_risks`` is the sorted union of the factors'
    ``tests``; it is empty when no factor tests a risk.
    """
    scenario = index.loss_scenarios[scenario_id]
    requires = list(scenario["requires"])
    groups = [list(group) for group in scenario["alternatives"]] or [[]]
    branches = []
    for number, group in enumerate(groups, start=1):
        factor_ids = tuple(dict.fromkeys(requires + group))
        risks = sorted(
            {
                risk
                for factor in factor_ids
                for risk in index.factor_risks.get(factor, {}).get("tests", [])
            }
        )
        branches.append(
            Branch(
                scenario_id=scenario_id,
                branch_id=f"{scenario_id}#{number}",
                factor_ids=factor_ids,
                tested_risks=tuple(risks),
            )
        )
    return branches
