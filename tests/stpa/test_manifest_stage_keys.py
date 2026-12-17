"""The final product manifest keeps the SP1-owned stage keys.

``scenario_prod.run._write_manifest`` writes the last ``run-manifest.yaml``
of a product run and rebuilds ``stage_summary`` from ``calls.jsonl``.  That
rebuild cannot recover the Stage 1a pinned/derived source, the advisory
coverage-review record, or the Stage 2 post-review digest, so the final
write must merge them back from the SP1 manifest it replaces.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest
import yaml

from asago_scenario_generator.stpa.models.run_identity import (
    ExecutionRunIdentity,
)
from asago_scenario_generator.stpa.scenario_prod.run_manifest import PreservedStageKeys
from asago_scenario_generator.stpa.scenario_prod.run import (
    _preserved_stage_keys,
    _stage_1a_gate_statuses,
    _write_manifest,
)
from asago_scenario_generator.stpa.scenario_prod.target_observations import (
    TargetObservation,
    TargetObservationSnapshot,
)

from tests.helpers.stpa_builders import make_cs, make_loss_analysis
from tests.stpa.sp1_helpers import MockLLMClient
from tests.helpers.sp3_run import _make_ets

PINNED_DIGEST = "6e127482ffcfd0d38b474e4518264c6e81c509a2c4d123f6de11d6f6e7069046"


def _write_prior_manifest(
    run_dir: Path,
    *,
    stage_1a: dict,
    stage_2: dict,
    **rest,
):
    """Write the SP1 manifest the final SP3 write replaces."""
    run_dir.mkdir(parents=True, exist_ok=True)
    input_hashes = {"loss_analysis": PINNED_DIGEST}
    manifest = {
        "run_id": "sp1-prior",
        "run_dir": str(run_dir),
        "created_at": "2026-09-08T00:00:00+00:00",
        "input_hashes": input_hashes,
        "stage_summary": {"stage_1a": stage_1a, "stage_2": stage_2},
        **rest,
    }
    (run_dir / "run-manifest.yaml").write_text(
        yaml.safe_dump(manifest, sort_keys=False), encoding="utf-8"
    )


def _final_manifest(
    run_dir: Path,
    *,
    target_observations: TargetObservationSnapshot | None = None,
) -> dict:
    _write_manifest(
        run_dir=run_dir,
        llm_client=MockLLMClient(),
        candidates=_make_ets(num_threats=1),
        control_structure=make_cs(),
        loss_analysis=make_loss_analysis(),
        scenario_envelopes=[],
        validation_errors=[],
        max_workers=1,
        temperature=0.4,
        stage_errors=[],
        run_identity=ExecutionRunIdentity(run_id="synthesis-test"),
        run_started=datetime(2026, 9, 8, tzinfo=timezone.utc),
        target_observations=target_observations,
    )
    return yaml.safe_load((run_dir / "run-manifest.yaml").read_text(encoding="utf-8"))


def test_pinned_run_keeps_source_zero_calls_and_the_pinned_digest(tmp_path):
    run_dir = tmp_path / "pinned"
    _write_prior_manifest(
        run_dir,
        stage_1a={"call_count": 0, "source": "pinned"},
        stage_2={"call_count": 2},
    )

    manifest = _final_manifest(run_dir)

    stage_1a = manifest["stage_summary"]["stage_1a"]
    assert stage_1a["source"] == "pinned"
    assert stage_1a["call_count"] == 0
    assert manifest["input_hashes"]["loss_analysis"] == PINNED_DIGEST


def test_derived_run_keeps_the_review_and_post_review_digest(tmp_path):
    run_dir = tmp_path / "derived"
    review = {
        "status": "completed",
        "call_count": 2,
        "failure_reason": None,
        "reviewed_loss_analysis_digest": "a" * 64,
    }
    _write_prior_manifest(
        run_dir,
        stage_1a={"call_count": 3, "source": "derived", "risk_coverage_review": review},
        stage_2={
            "call_count": 2,
            "post_review_loss_analysis_digest": "b" * 64,
        },
    )

    manifest = _final_manifest(run_dir)

    stage_1a = manifest["stage_summary"]["stage_1a"]
    assert stage_1a["source"] == "derived"
    assert stage_1a["risk_coverage_review"] == review
    assert manifest["stage_summary"]["stage_2"]["post_review_loss_analysis_digest"] == (
        "b" * 64
    )


def test_derived_run_keeps_the_uncited_constraint_list(tmp_path):
    run_dir = tmp_path / "uncited"
    _write_prior_manifest(
        run_dir,
        stage_1a={"call_count": 3, "source": "derived"},
        stage_2={
            "call_count": 2,
            "uncited_security_constraints": ["SC-2", "SC-5"],
        },
    )

    manifest = _final_manifest(run_dir)

    assert manifest["stage_summary"]["stage_2"]["uncited_security_constraints"] == [
        "SC-2",
        "SC-5",
    ]


def test_canonical_hash_wins_for_a_run_without_a_prior_manifest(tmp_path):
    """A run with no SP1 manifest keeps the canonical model hash."""
    run_dir = tmp_path / "fresh"
    run_dir.mkdir()

    manifest = _final_manifest(run_dir)

    assert manifest["input_hashes"]["loss_analysis"] != PINNED_DIGEST


def test_manifest_records_the_observation_content_digest(tmp_path):
    """input_hashes carries the observation set digest."""
    run_dir = tmp_path / "observed"
    run_dir.mkdir()
    snapshot = TargetObservationSnapshot.create(
        target_profile_digest="c" * 64,
        observations=[
            TargetObservation(
                observation_ref="TARGET-STATE",
                kind="state",
                content_format="json",
                content='{"authenticated_customer_id": "CUST001"}',
            ),
        ],
    )

    manifest = _final_manifest(run_dir, target_observations=snapshot)

    assert manifest["input_hashes"]["target_observations"] == snapshot.content_digest


def test_manifest_omits_the_observation_digest_without_observations(tmp_path):
    """A target-blind run carries no observation digest."""
    run_dir = tmp_path / "blind"
    run_dir.mkdir()

    manifest = _final_manifest(run_dir)

    assert "target_observations" not in manifest["input_hashes"]


@pytest.mark.parametrize(
    "manifest_text",
    [
        "stage_summary: [unclosed\n",
        "- a list\n- not a mapping\n",
        "run_id: no-stage-summary\n",
        "stage_summary: a scalar\n",
        "",
    ],
    ids=["yaml-error", "non-mapping", "no-stage-summary", "scalar-summary", "empty"],
)
def test_unreadable_prior_manifest_preserves_nothing(tmp_path, manifest_text):
    """A prior manifest without a readable stage summary contributes no keys."""
    (tmp_path / "run-manifest.yaml").write_text(manifest_text, encoding="utf-8")

    assert _preserved_stage_keys(tmp_path) == PreservedStageKeys()


def test_malformed_stage_records_are_dropped_field_by_field(tmp_path):
    """Each SP1 key survives only when it has its recorded shape."""
    _write_prior_manifest(
        tmp_path,
        stage_1a="pinned",
        stage_2={
            "post_review_loss_analysis_digest": 7,
            "uncited_security_constraints": "SC-1",
        },
    )

    assert _preserved_stage_keys(tmp_path) == PreservedStageKeys()


def test_pinned_hash_must_be_a_string_in_a_hash_mapping(tmp_path):
    """A pinned source keeps the input hash only when it is a string."""
    _write_prior_manifest(
        tmp_path,
        stage_1a={"source": "pinned", "call_count": 0},
        stage_2=[],
        input_hashes={"loss_analysis": 12},
    )
    keys = _preserved_stage_keys(tmp_path)
    assert keys.stage_1a == {"source": "pinned", "call_count": 0}
    assert keys.loss_analysis_input_hash is None

    _write_prior_manifest(
        tmp_path,
        stage_1a={"source": "pinned"},
        stage_2={"uncited_security_constraints": ["SC-1", 2]},
        input_hashes="not-a-mapping",
    )
    keys = _preserved_stage_keys(tmp_path)
    assert keys.loss_analysis_input_hash is None
    assert keys.uncited_security_constraints == ["SC-1", "2"]


@pytest.mark.parametrize(
    "gates_text",
    ["key: [unclosed\n", "- a list\n- not a mapping\n"],
    ids=["yaml-error", "non-mapping"],
)
def test_unreadable_gates_artifact_yields_no_statuses(tmp_path, gates_text):
    (tmp_path / "loss-analysis-gates.yaml").write_text(gates_text, encoding="utf-8")

    assert _stage_1a_gate_statuses(tmp_path) == {}
