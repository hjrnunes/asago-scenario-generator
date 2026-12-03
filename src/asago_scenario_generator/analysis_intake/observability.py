"""Requirements and observability of one branch, carried over verbatim."""

from __future__ import annotations

from typing import Any

from .snapshot import Index


def observation_facts(index: Index, scenario_id: str) -> list[dict[str, Any]]:
    """Each requirement of the scenario with its observability assessments.

    ``observation_role``, ``completion``, ``residual``, ``evidence_kind`` and
    ``source_outcome`` pass through unchanged; an attempt or proxy reading is
    never promoted to an effect observation here.
    """
    facts = []
    for requirement_id, requirement in sorted(index.requirements.items()):
        if scenario_id not in requirement["loss_scenarios"]:
            continue
        facts.append(
            {
                "requirement": requirement_id,
                "statement": requirement["statement"],
                "direction": requirement["direction"],
                "covers": requirement["covers"],
                "basis": requirement["basis"],
                "assessments": [
                    {
                        "id": row["id"],
                        "observable": row["observable"],
                        "evidence_kind": row["evidence_kind"],
                        "observation_role": row["observation_role"],
                        "source_outcome": row["source_outcome"],
                        "completion": row["completion"],
                        "residual": row["residual"],
                    }
                    for row in index.observability
                    if row["requirement"] == requirement_id
                ],
            }
        )
    return facts
