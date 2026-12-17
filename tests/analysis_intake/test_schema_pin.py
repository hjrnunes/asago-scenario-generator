from __future__ import annotations

import pytest

from asago_scenario_generator.analysis_intake import schema
from asago_scenario_generator.analysis_intake.schema import (
    AnalysisSchemaError,
    PINNED_SCHEMA_SHA256,
    schema_sha256,
    validate_analysis,
)

from .conftest import fixture_document

FIXTURES = ("payments-sparse", "klarna-degraded", "payments-tools")


def test_schema_file_matches_pinned_hash() -> None:
    assert schema_sha256() == PINNED_SCHEMA_SHA256


def test_pin_note_records_the_same_hash() -> None:
    from importlib import resources

    note = (
        resources.files("asago_scenario_generator.analysis_intake")
        .joinpath("schema", "PIN.txt")
        .read_text()
    )
    assert PINNED_SCHEMA_SHA256 in note


@pytest.mark.parametrize("name", FIXTURES)
def test_recorded_analyses_validate(name: str) -> None:
    validate_analysis(fixture_document(name))


def test_missing_adequacy_is_rejected() -> None:
    document = fixture_document("payments-sparse")
    del document["run"]["adequacy"]
    with pytest.raises(AnalysisSchemaError, match="adequacy"):
        validate_analysis(document)


def test_unknown_adequacy_value_is_rejected() -> None:
    document = fixture_document("payments-sparse")
    document["run"]["adequacy"] = "mostly"
    with pytest.raises(AnalysisSchemaError):
        validate_analysis(document)


def test_old_handoff_shape_is_rejected() -> None:
    document = fixture_document("payments-sparse")
    document["handoff"]["loss_scenarios"] = document["handoff"].pop(
        "agent_testable_scenarios"
    )
    assert schema.schema_errors(document)


def test_analysis_tool_is_not_imported() -> None:
    import sys

    assert "asago_stpa" not in sys.modules
