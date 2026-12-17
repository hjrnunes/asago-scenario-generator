"""Stage 5 and narration run concurrently and publish what a serial run does."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from asago_scenario_generator.stpa.scenario_prod import narration, run_stage5
from asago_scenario_generator.stpa.scenario_prod.run_stage5 import (
    _Stage5Result,
    collect_stage5_specs,
)

WORKERS = 4
TIMEOUT = 5.0


def _inputs(count: int, workers: int) -> Any:
    return SimpleNamespace(
        candidates=[SimpleNamespace(index=i) for i in range(count)],
        condition_families=None,
        max_workers=workers,
    )


def _builders(count: int) -> list[Any]:
    return [
        SimpleNamespace(status=None, diagnostics=[], recorded=None)
        for _ in range(count)
    ]


class _Recorder:
    """Stands in for ``record_stage5``: keeps what the main thread passed."""

    def __init__(self, builders: list[Any]) -> None:
        for builder in builders:
            builder.record_stage5 = self._bind(builder)

    @staticmethod
    def _bind(builder: Any) -> Any:
        def record(**kwargs: Any) -> None:
            builder.recorded = (threading.current_thread().name, kwargs)

        return record


def _collect(
    monkeypatch: pytest.MonkeyPatch, fake: Any, count: int, workers: int
) -> tuple[list[Any], list[str], list[Any]]:
    monkeypatch.setattr(run_stage5, "_run_for_candidate", fake)
    builders = _builders(count)
    _Recorder(builders)
    errors: list[str] = []
    specs = collect_stage5_specs(_inputs(count, workers), errors, builders)
    return specs, errors, builders


def _outcomes(builders: list[Any]) -> list[Any]:
    return [
        (b.status, b.diagnostics, None if b.recorded is None else b.recorded[1])
        for b in builders
    ]


def _fake(**behaviour: Any) -> Any:
    def run(inputs: Any, candidate: Any, index: int, plan: Any, errors: list[str]):
        behaviour.get("before", lambda i: None)(index)
        errors.append(f"note {index}")
        if index % 3 == 1:
            errors.append(f"failure {index}")
            return _Stage5Result(None)
        return _Stage5Result(f"spec-{index}")

    return run


def test_candidates_overlap_and_merge_in_candidate_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    count = 8
    barrier = threading.Barrier(WORKERS)

    def before(index: int) -> None:
        if index < WORKERS:
            barrier.wait(TIMEOUT)  # raises unless all four run at once
        time.sleep(0.02 * (count - index))  # later candidates finish first

    parallel = _collect(monkeypatch, _fake(before=before), count, WORKERS)
    serial = _collect(monkeypatch, _fake(), count, 1)

    assert parallel[0] == serial[0] == [f"spec-{i}" for i in (0, 2, 3, 5, 6)]
    assert parallel[1] == serial[1]
    assert parallel[1][:3] == ["note 0", "note 1", "failure 1"]
    assert _outcomes(parallel[2]) == _outcomes(serial[2])


def test_workers_never_touch_the_shared_error_list_or_builders(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[list[str]] = []

    def run(inputs: Any, candidate: Any, index: int, plan: Any, errors: list[str]):
        seen.append(errors)
        errors.append(f"err {index}")
        return _Stage5Result(f"spec-{index}")

    monkeypatch.setattr(run_stage5, "_run_for_candidate", run)
    builders = _builders(6)
    _Recorder(builders)
    shared: list[str] = []

    collect_stage5_specs(_inputs(6, WORKERS), shared, builders)

    assert all(errors is not shared for errors in seen)
    assert shared == [f"err {i}" for i in range(6)]
    main = threading.current_thread().name
    assert {b.recorded[0] for b in builders} == {main}


def _aborting(started: list[int], at: int) -> Any:
    def run(inputs: Any, candidate: Any, index: int, plan: Any, errors: list[str]):
        started.append(index)
        if index == at:
            errors.append(f"length {index}")
            return _Stage5Result(None, abort_remaining=True)
        time.sleep(0.05)
        return _Stage5Result(f"spec-{index}")

    return run


def test_the_circuit_breaker_stops_queued_work_and_matches_serial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    count = 20
    started: list[int] = []
    parallel = _collect(monkeypatch, _aborting(started, 1), count, 2)
    serial_started: list[int] = []
    serial = _collect(monkeypatch, _aborting(serial_started, 1), count, 1)

    assert len(started) < count
    assert serial_started == [0, 1]
    assert parallel[0] == serial[0] == ["spec-0"]
    assert parallel[1] == serial[1]
    assert "length 1" in parallel[1]
    assert _outcomes(parallel[2]) == _outcomes(serial[2])
    assert all(b.status is not None for b in parallel[2][2:])


def test_a_lower_index_candidate_is_never_skipped_by_a_later_abort(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    gate = threading.Event()

    def run(inputs: Any, candidate: Any, index: int, plan: Any, errors: list[str]):
        if index == 0:
            gate.wait(TIMEOUT)  # candidate 1 aborts while 0 is still running
            return _Stage5Result("spec-0")
        if index == 1:
            result = _Stage5Result(None, abort_remaining=True)
            threading.Timer(0.1, gate.set).start()
            return result
        return _Stage5Result(f"spec-{index}")

    monkeypatch.setattr(run_stage5, "_run_for_candidate", run)
    builders = _builders(5)
    _Recorder(builders)
    specs = collect_stage5_specs(_inputs(5, 3), [], builders)

    assert specs == ["spec-0"]


def test_an_exception_in_a_worker_fails_only_its_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def run(inputs: Any, candidate: Any, index: int, plan: Any, errors: list[str]):
        if index == 2:
            raise RuntimeError("boom")
        return _Stage5Result(f"spec-{index}")

    specs, errors, _ = _collect(monkeypatch, run, 5, WORKERS)

    assert specs == ["spec-0", "spec-1", "spec-3", "spec-4"]
    assert len(errors) == 1 and "boom" in errors[0]


def _fake_spec(index: int) -> Any:
    return SimpleNamespace(scenario_id=f"SCN-{index}")


def test_narration_overlaps_and_keeps_the_spec_order(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    count = 8
    barrier = threading.Barrier(WORKERS)

    def narrate(spec: Any, **_: Any) -> tuple[str, str]:
        index = int(spec.scenario_id.split("-")[1])
        if index < WORKERS:
            barrier.wait(TIMEOUT)
        time.sleep(0.02 * (count - index))
        return ("facts", spec.scenario_id)

    monkeypatch.setattr(narration, "narrate_scenario", narrate)
    specs = [_fake_spec(i) for i in range(count)]

    def run(workers: int) -> dict[str, Any]:
        return narration.narrate_scenarios(
            specs,
            llm_client=None,
            run_dir=tmp_path,
            max_workers=workers,  # type: ignore[arg-type]
        )

    parallel = run(WORKERS)
    monkeypatch.setattr(
        narration, "narrate_scenario", lambda spec, **_: ("facts", spec.scenario_id)
    )
    serial = run(1)

    assert list(parallel) == [spec.scenario_id for spec in specs]
    assert parallel == serial
