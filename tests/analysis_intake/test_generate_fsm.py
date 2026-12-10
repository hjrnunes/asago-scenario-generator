"""Declared operation order reaches Stage 5 as prior-read hints on timing candidates."""

from __future__ import annotations

import copy
from pathlib import Path

import yaml

from asago_scenario_generator.analysis_intake.adapter import adapt as real_adapt
from asago_scenario_generator.analysis_intake.fsm import FsmOrder
from asago_scenario_generator.pipeline import generate as driver
from asago_scenario_generator.pipeline.generate import GenerateInputs, run_generation
from asago_scenario_generator.stpa.scenario_prod.condition_family import (
    CONDITION_FAMILIES_FILENAME,
)

from .conftest import fixture_document, with_read_catalog
from .stub_client import StubClient

PRIOR = "lookup_account"


def _run(tmp_path: Path, monkeypatch, fsm: FsmOrder | None) -> dict:
    document = with_read_catalog(fixture_document("payments-sparse"))
    monkeypatch.setattr(driver, "load_analysis", lambda path: copy.deepcopy(document))
    captured: dict = {}

    def adapt(index, intake):
        adapted = real_adapt(index, intake)
        if fsm is not None:
            adapted.fsm = fsm
        captured["adapted"] = adapted
        return adapted

    real_sp3 = driver.run_sp3

    def spy(**kwargs):
        captured["condition_families"] = kwargs["condition_families"]
        return real_sp3(**kwargs)

    monkeypatch.setattr(driver, "adapt", adapt)
    monkeypatch.setattr(driver, "run_sp3", spy)
    result = run_generation(
        GenerateInputs(Path("unused.json.gz"), tmp_path), StubClient()
    )
    captured["result"] = result
    return captured


def test_declared_priors_hint_only_the_timing_candidates(
    tmp_path: Path, monkeypatch
) -> None:
    captured = _run(tmp_path, monkeypatch, FsmOrder(priors={"read_inbox": (PRIOR,)}))
    candidates = captured["adapted"].run_input.candidates
    plans = captured["condition_families"]
    assert len(plans) == len(candidates)
    timing = 0
    for candidate, plan in zip(candidates, plans, strict=True):
        if candidate.ica_slot_id.endswith(":WRONG_TIMING"):
            timing += 1
            assert plan.family is not None
            assert plan.family.kind == "prior_read"
            assert plan.family.operation == "read_inbox"
            assert plan.family.prior_operation == PRIOR
        else:
            assert plan == type(plan)()
    assert timing > 0
    document = yaml.safe_load(
        (tmp_path / CONDITION_FAMILIES_FILENAME).read_text(encoding="utf-8")
    )
    assert PRIOR in yaml.safe_dump(document)
    assert captured["result"].stage_errors == []


def test_no_declared_priors_leaves_the_run_unplanned(
    tmp_path: Path, monkeypatch
) -> None:
    captured = _run(tmp_path, monkeypatch, None)
    assert captured["adapted"].fsm.priors == {}
    assert captured["condition_families"] is None
    assert not (tmp_path / CONDITION_FAMILIES_FILENAME).exists()
