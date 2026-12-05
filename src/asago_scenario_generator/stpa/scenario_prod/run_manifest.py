"""The content of a run's ``run-manifest.yaml``, built from plain values.

``scenario_prod`` writes the last manifest of a product run. The shell reads
what is on disk (the earlier manifest, the gates artifact, the call counts,
the prompt hashes) and hands it here as mappings; these functions return the
manifest mapping without reading, writing or looking at the clock.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from asago_scenario_generator.analysis_intake.run_input import (
    CandidateInput,
    ControlView,
    LossView,
    hash_value,
)

__all__ = [
    "PreservedStageKeys",
    "gate_statuses",
    "input_hashes",
    "manifest_document",
    "preserved_stage_keys",
    "stage_summary",
]


@dataclass(frozen=True)
class PreservedStageKeys:
    """SP1-owned manifest keys this final manifest write must keep."""

    stage_1a: dict[str, Any] = field(default_factory=dict)
    post_review_loss_analysis_digest: str | None = None
    uncited_security_constraints: list[str] | None = None
    critic_revision: dict[str, Any] | None = None
    loss_analysis_input_hash: str | None = None


def _mapping_or_empty(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _text_or_none(value: object) -> str | None:
    return value if isinstance(value, str) else None


def preserved_stage_keys(manifest: Mapping[str, Any] | None) -> PreservedStageKeys:
    """Pick the SP1 keys of the earlier manifest that call counts cannot rebuild.

    ``stage_summary`` is rebuilt from ``calls.jsonl``, which drops the keys SP1
    owns: the Stage 1a ``source`` and call count, the advisory
    coverage-review record, the Stage 2 post-review digest, the Stage 2
    uncited security constraints, and the Stage 2 critic-revision record.  A
    pinned run also owns ``input_hashes.loss_analysis``, which must stay the
    digest of the supplied file rather than the canonical model hash.
    """
    manifest = manifest or {}
    summary = manifest.get("stage_summary")
    if not isinstance(summary, dict):
        return PreservedStageKeys()
    stage_1a = dict(_mapping_or_empty(summary.get("stage_1a")))
    stage_2 = _mapping_or_empty(summary.get("stage_2"))
    uncited = stage_2.get("uncited_security_constraints")
    critic_revision = stage_2.get("critic_revision")
    hashes = _mapping_or_empty(manifest.get("input_hashes"))
    pinned_hash = (
        hashes.get("loss_analysis") if stage_1a.get("source") == "pinned" else None
    )
    return PreservedStageKeys(
        stage_1a=stage_1a,
        post_review_loss_analysis_digest=_text_or_none(
            stage_2.get("post_review_loss_analysis_digest")
        ),
        uncited_security_constraints=(
            [str(item) for item in uncited] if isinstance(uncited, list) else None
        ),
        critic_revision=(
            {str(key): copy.deepcopy(value) for key, value in critic_revision.items()}
            if isinstance(critic_revision, dict)
            else None
        ),
        loss_analysis_input_hash=_text_or_none(pinned_hash),
    )


def gate_statuses(gates: Mapping[str, Any] | None) -> dict[str, object]:
    """Carry the Stage 1a gate evidence into the product manifest.

    The SP1 manifest that first records the gate statuses is replaced by
    this one, so they are read back from the persisted gates artifact rather
    than lost.
    """
    if gates is None:
        return {}
    statuses: dict[str, object] = {
        "risk_accounting": "passed"
        if gates.get("risk_accounting", {}).get("passed")
        else "failed",
        "hazard_graph_density": "passed" if gates.get("passed") else "failed",
    }
    if gates.get("revision_attempted"):
        statuses["graph_revision_call_count"] = gates.get("revision_call_count", 0)
        if gates.get("revision_applied"):
            statuses["hazard_graph_density"] = "passed_after_revision"
    if gates.get("normalization_warnings"):
        statuses["accounting_normalizations"] = len(gates["normalization_warnings"])
    return statuses


def input_hashes(
    candidates: Sequence[CandidateInput],
    control_structure: ControlView,
    loss_analysis: LossView,
    preserved: PreservedStageKeys,
    target_observations_digest: str | None,
) -> dict[str, str]:
    """Hash the run's inputs; a pinned run keeps the digest of its supplied file."""
    hashes = {
        "candidates": hash_value(tuple(candidates)),
        "control_structure": hash_value(control_structure),
        "loss_analysis": hash_value(loss_analysis),
    }
    if preserved.loss_analysis_input_hash is not None:
        hashes["loss_analysis"] = preserved.loss_analysis_input_hash
    if target_observations_digest is not None:
        # The observation set's content digest pins the exact Stage 5
        # companion this run consumed; it is run-manifest bookkeeping,
        # not a schema field on any provider wire.
        hashes["target_observations"] = target_observations_digest
    return hashes


def stage_summary(
    counted: Mapping[str, Any],
    preserved: PreservedStageKeys,
    gates: Mapping[str, object],
) -> dict[str, Any]:
    """Merge the counted call totals with the SP1 keys the count cannot rebuild."""
    summary = dict(counted)
    summary["stage_2"] = dict(summary.get("stage_2") or {})
    if preserved.post_review_loss_analysis_digest is not None:
        summary["stage_2"]["post_review_loss_analysis_digest"] = (
            preserved.post_review_loss_analysis_digest
        )
    if preserved.uncited_security_constraints is not None:
        summary["stage_2"]["uncited_security_constraints"] = (
            preserved.uncited_security_constraints
        )
    if preserved.critic_revision is not None:
        summary["stage_2"]["critic_revision"] = preserved.critic_revision
    stage_1a = dict(summary.get("stage_1a") or {})
    # The count owns the call and token totals; the SP1 block supplies every
    # key it cannot rebuild (``source``, the review record, the pinned zero
    # count) without overriding a counted total.
    for key, value in preserved.stage_1a.items():
        if key in ("call_count", "total_tokens") and key in stage_1a:
            continue
        stage_1a[key] = value
    stage_1a.update(gates)
    if stage_1a:
        summary["stage_1a"] = stage_1a
    return summary


def manifest_document(
    *,
    run_id: str,
    run_dir: str,
    created_at: str,
    model_config: Mapping[str, Any],
    input_hashes: Mapping[str, str],
    prompt_hashes: Mapping[str, str],
    stage_summary: Mapping[str, Any],
    adversarial_scenario_count: int,
    functional_test_count: int,
    validation_errors: Sequence[str],
    max_workers: int,
    stage_errors: Sequence[str],
) -> dict[str, Any]:
    """Return the manifest mapping in its published key order.

    ``adversarial_scenario_count`` counts the handoffs whose publication
    completed, so a candidate whose write failed stays out and the counts match
    the YAML files under ``scenarios/``.
    """
    return {
        "run_id": run_id,
        "run_dir": run_dir,
        "created_at": created_at,
        "model_config": model_config,
        "input_hashes": input_hashes,
        "prompt_hashes": prompt_hashes,
        "stage_summary": stage_summary,
        "adversarial_scenario_count": adversarial_scenario_count,
        "functional_test_count": functional_test_count,
        "handoff_count": adversarial_scenario_count + functional_test_count,
        "validation_error_count": len(validation_errors),
        "validation_errors": validation_errors,
        "max_workers": max_workers,
        "stage_errors": stage_errors,
    }
