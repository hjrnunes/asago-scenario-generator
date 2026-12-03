"""Optional operation mapping for an analysis that carries no tool bindings.

When the analysis names no tool catalog and no control action is seeded from a
tool, and the caller supplies a target profile, each control action the realised
branches already use is mapped to one observed operation and independently
verified. The step only attaches an operation to an existing action: it never
adds a control action, a process or an unsafe control action.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from asago_scenario_generator.analysis_intake.adapter import Adapted
from asago_scenario_generator.analysis_intake.snapshot import Index
from asago_scenario_generator.analysis_intake.tools import bind_tools
from asago_scenario_generator.models.target_realization import verified_operations
from asago_scenario_generator.stpa.target_realization.provider import (
    TargetRealizationLlmInterpreter,
)
from asago_scenario_generator.stpa.target_realization.realize import (
    ActionToMap,
    realize_actions,
)

FALLBACK_FILENAME = "target-realization-fallback.json"
_TEMPERATURE = 0.0


def fallback_applies(index: Index, profile: Any) -> bool:
    """True only for a profile-backed run whose analysis has no tool bindings."""
    return (
        profile is not None
        and not index.has_tool_catalog
        and not index.tool_specs
        and not bind_tools(index)
    )


def _actions_to_map(adapted: Adapted) -> list[ActionToMap]:
    actions = []
    for responsibility in adapted.control_structure.responsibilities:
        for action in responsibility.control_actions:
            if action.ca_id in adapted.operations:
                continue
            actions.append(
                ActionToMap(
                    control_action_id=action.ca_id,
                    controller_id=responsibility.resp_id,
                    view={
                        "control_action_id": action.ca_id,
                        "controller_id": responsibility.resp_id,
                        "controller": {
                            "responsibility": responsibility.description,
                        },
                        "description": action.description,
                        "target": (
                            {"type": action.target.type.value, "id": action.target.id}
                            if action.target is not None
                            else None
                        ),
                        "effect_kind": (
                            action.effect_kind.value if action.effect_kind else None
                        ),
                        "temporality": (
                            action.temporality.value if action.temporality else None
                        ),
                    },
                )
            )
    return actions


def map_operations(
    adapted: Adapted,
    profile: Any,
    client: Any,
    run_dir: Path,
) -> dict[str, str]:
    """Return verified action-id to operation-id pairs and write the audit record."""
    actions = _actions_to_map(adapted)
    interpreter = TargetRealizationLlmInterpreter(
        client, run_dir, temperature=_TEMPERATURE
    )
    rows, diagnostics = realize_actions(actions, profile, interpreter)
    verified = verified_operations(SimpleNamespace(rows=rows, operation_records=()))
    record = {
        "mapped": dict(sorted(verified.items())),
        "rows": [
            {
                "control_action_id": row.control_action_id,
                "disposition": getattr(row.disposition, "value", row.disposition),
                "selected_operation": (
                    row.selected_operation.identity if row.selected_operation else None
                ),
                "verifier": row.verifier.status,
            }
            for row in rows
        ],
        "diagnostics": diagnostics,
    }
    (run_dir / FALLBACK_FILENAME).write_text(
        json.dumps(record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return verified
