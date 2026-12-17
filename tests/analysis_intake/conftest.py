from __future__ import annotations

import copy
from pathlib import Path

import pytest

from asago_scenario_generator.analysis_intake.schema import load_analysis
from asago_scenario_generator.analysis_intake.snapshot import Index

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "analysis_intake"
_CACHE: dict[str, dict] = {}


def fixture_document(name: str) -> dict:
    """A fresh copy of a recorded post-scoping analysis."""
    if name not in _CACHE:
        _CACHE[name] = load_analysis(FIXTURES / f"{name}.v2.json.gz")
    return copy.deepcopy(_CACHE[name])


def run_document(tmp_path: Path, document: dict, monkeypatch, profile) -> tuple:
    """Run generation on ``document`` with the stub client; return result and client."""
    from asago_scenario_generator.pipeline import generate as driver
    from asago_scenario_generator.pipeline.generate import (
        GenerateInputs,
        run_generation,
    )

    from .stub_client import StubClient

    monkeypatch.setattr(driver, "load_analysis", lambda path: copy.deepcopy(document))
    client = StubClient()
    result = run_generation(
        GenerateInputs(
            Path("unused.json.gz"), tmp_path, execution_target_profile=profile
        ),
        client,
    )
    return result, client


def with_read_catalog(document: dict, tool_element: str = "TL-1") -> dict:
    """Give a recorded analysis the documented tool catalog, every action seeded from one tool."""
    tooled = fixture_document("payments-tools")["snapshot"]
    snapshot = document["snapshot"]
    snapshot["input"]["tools"] = copy.deepcopy(tooled["input"]["tools"])
    snapshot["tool_elements"] = copy.deepcopy(tooled["tool_elements"])
    for action in snapshot["control_actions"]:
        action["seeded_from"] = tool_element
    return document


@pytest.fixture
def sparse() -> dict:
    return with_read_catalog(fixture_document("payments-sparse"))


@pytest.fixture
def sparse_index(sparse: dict) -> Index:
    return Index(sparse)
