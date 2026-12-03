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


@pytest.fixture
def sparse() -> dict:
    return fixture_document("payments-sparse")


@pytest.fixture
def sparse_index(sparse: dict) -> Index:
    return Index(sparse)
