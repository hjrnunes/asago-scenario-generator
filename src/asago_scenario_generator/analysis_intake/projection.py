"""Apply the analysis's stated beliefs to Stage 5 scenario specs."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from asago_scenario_generator.stpa.models.causal_factor import (
    ProcessModelVariable,
    is_belief_flaw,
)
from asago_scenario_generator.stpa.models.scenario_spec import ScenarioSpec

from .adapter import Adapted

BELIEFS_FILENAME = "beliefs.json"


def apply_projected_beliefs(
    specs: Sequence[ScenarioSpec], adapted: Adapted
) -> tuple[list[ScenarioSpec], dict[str, Any]]:
    """Return the specs with the belief the analysis states on each belief flaw.

    The belief and its variable come from the branch's inadequate
    context-knowledge records; no model is asked. A factor that is not a belief
    flaw keeps no belief. A spec whose branch states none keeps its factors as
    they are, and the payload records why.
    """
    variable_pm = {value: key for key, value in adapted.pm_variable.items()}
    entries: list[dict[str, Any]] = []
    result: list[ScenarioSpec] = []
    for spec in specs:
        binding = adapted.bindings.get(spec.threat_source.ica_id or "")
        stated = (
            [item for item in binding.beliefs if item.status == "stated"]
            if binding
            else []
        )
        entry: dict[str, Any] = {
            "scenario_id": spec.scenario_id,
            "source": "analysis" if stated else "none",
            "requests": 0,
            "reason": None if stated else "no_inadequate_context_knowledge",
        }
        entries.append(entry)
        if not stated:
            result.append(spec)
            continue
        pm_of = [
            {variable_pm[v] for v in item.variable_ids if v in variable_pm}
            for item in stated
        ]
        matched_by_factor: dict[int, list[int]] = {}
        for number, factor in enumerate(spec.causal_factors):
            if is_belief_flaw(factor.kind):
                matched_by_factor[number] = [
                    i for i, pms in enumerate(pm_of) if factor.source_id in pms
                ]
        used = {i for found in matched_by_factor.values() for i in found}
        spare = [i for i in range(len(stated)) if i not in used] or list(
            range(len(stated))
        )
        factors = []
        carried: list[dict[str, Any]] = []
        for number, factor in enumerate(spec.causal_factors):
            if number not in matched_by_factor:
                factors.append(factor)
                continue
            chosen = matched_by_factor[number] or spare
            parts = [stated[i] for i in chosen]
            statement = " ".join(
                dict.fromkeys(
                    s.strip() for part in parts for s in part.statements if s.strip()
                )
            )
            variable_ids = list(
                dict.fromkeys(v for part in parts for v in part.variable_ids)
            )
            if not statement or not variable_ids:
                factors.append(factor)
                continue
            names = list(
                dict.fromkeys(
                    name
                    for part in parts
                    for name in (part.variable_names or part.variable_ids)
                )
            )
            pm_id = (
                factor.source_id
                if matched_by_factor[number]
                else next(
                    (variable_pm[v] for v in variable_ids if v in variable_pm), None
                )
            )
            factors.append(
                factor.model_copy(
                    update={
                        "flawed_belief": statement,
                        "process_model_variable": ProcessModelVariable(
                            pm_id=pm_id, description="; ".join(names)
                        ),
                    }
                )
            )
            carried.append(
                {
                    "factor": factor.source_id,
                    "analysis_factors": [p.factor_id for p in parts],
                    "variables": variable_ids,
                }
            )
        entry["carried"] = carried
        result.append(spec.model_copy(update={"causal_factors": factors}))
    return result, {
        "stage": "analysis_beliefs",
        "step": "projection",
        "scenarios": entries,
    }


def apply_declared_context(
    specs: Sequence[ScenarioSpec],
    adapted: Adapted,
    run_assumptions: Sequence[str] = (),
) -> list[ScenarioSpec]:
    """Attach the analysis's declarative preconditions and assumptions to each spec.

    ``run_assumptions`` are stated on every spec, after the branch's own.
    """
    result = []
    for spec in specs:
        binding = adapted.bindings.get(spec.threat_source.ica_id or "")
        if binding is None:
            result.append(spec)
            continue
        assumptions = list(dict.fromkeys([*binding.assumptions, *run_assumptions]))
        if not (binding.preconditions or assumptions or binding.facts):
            result.append(spec)
            continue
        result.append(
            spec.model_copy(
                update={
                    "declared_preconditions": list(binding.preconditions),
                    "declared_assumptions": assumptions,
                    "declared_facts": list(binding.facts),
                }
            )
        )
    return result


def write_beliefs_file(run_dir: Path, payload: Mapping[str, Any]) -> Path:
    path = run_dir / BELIEFS_FILENAME
    path.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return path
