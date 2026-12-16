"""Tests for the mutating-operation channel coverage of a run."""

from __future__ import annotations

import logging
from types import SimpleNamespace

import pytest

from asago_scenario_generator.stpa.models.attack_shape import (
    ShapeDowngradeReason,
    default_attack_shape,
)
from asago_scenario_generator.stpa.models.execution_classification import (
    TargetStateEffect,
)
from asago_scenario_generator.stpa.scenario_prod import run as run_module
from asago_scenario_generator.stpa.scenario_prod.deduplication import (
    build_mutating_channel_coverage,
    deduplicate_scenario_specs,
)
from asago_scenario_generator.stpa.scenario_prod import run_decisions
from asago_scenario_generator.stpa.scenario_prod.run_decisions import (
    mutating_operation_names,
)
from tests.helpers.scenario_deduplication import _scenario
from tests.stpa.test_scenario_deduplication import _indirect_shape


def _spec(scenario_id: str, operation: str, indirect: bool, slot: str = "A"):
    shape = (
        _indirect_shape()
        if indirect
        else default_attack_shape(ShapeDowngradeReason.SHAPE_CALL_FAILED)
    )
    spec = _scenario(scenario_id, operation_name=operation)
    return spec.model_copy(
        update={
            "attack_shape": shape,
            "threat_source": spec.threat_source.model_copy(
                update={"ica_slot_id": f"RESP-1:CA-1-{slot}:NOT_PROVIDED"}
            ),
        }
    )


def _coverage(mutating, specs):
    return build_mutating_channel_coverage(
        mutating, specs, deduplicate_scenario_specs(specs)
    )


def test_counts_direct_only_indirect_only_mixed_and_zero_operations() -> None:
    specs = [
        _spec("SCN-001", "delete_order", indirect=False, slot="A"),
        _spec("SCN-002", "refund_payment", indirect=True, slot="B"),
        _spec("SCN-003", "update_address", indirect=False, slot="C"),
        _spec("SCN-004", "update_address", indirect=True, slot="D"),
    ]
    # Same key as SCN-004 except the slot: distinct canonicals need distinct slots.
    coverage = _coverage(
        ["update_address", "refund_payment", "delete_order", "cancel_order"], specs
    )

    assert list(coverage) == [
        "cancel_order",
        "delete_order",
        "refund_payment",
        "update_address",
    ]
    assert coverage == {
        "cancel_order": {"direct": 0, "indirect": 0},
        "delete_order": {"direct": 1, "indirect": 0},
        "refund_payment": {"direct": 0, "indirect": 1},
        "update_address": {"direct": 1, "indirect": 1},
    }


def test_duplicates_and_read_only_operations_are_ignored() -> None:
    specs = [
        _spec("SCN-001", "delete_order", indirect=False),
        _spec("SCN-002", "delete_order", indirect=False),
        _spec("SCN-003", "list_orders", indirect=True, slot="B"),
    ]

    coverage = _coverage(["delete_order"], specs)

    assert coverage == {"delete_order": {"direct": 1, "indirect": 0}}


def test_no_mutating_operations_gives_an_empty_summary() -> None:
    assert _coverage([], [_spec("SCN-001", "delete_order", indirect=False)]) == {}


def _profile(*effects: tuple[str, TargetStateEffect]):
    return SimpleNamespace(
        interpretations=[
            SimpleNamespace(tool_name=name, likely_state_effect=effect)
            for name, effect in effects
        ]
    )


def test_mutating_operation_names_take_changes_and_stages_sorted() -> None:
    profile = _profile(
        ("b_write", TargetStateEffect.changes),
        ("read", TargetStateEffect.none),
        ("maybe", TargetStateEffect.may_change),
        ("a_write", TargetStateEffect.changes),
        ("drafts", TargetStateEffect.stages),
        ("unk", TargetStateEffect.unknown),
    )

    assert mutating_operation_names(profile) == ("a_write", "b_write", "drafts")


def test_staging_tool_is_reported_in_testability_coverage() -> None:
    profile = _profile(
        ("drafts", TargetStateEffect.stages),
        ("read", TargetStateEffect.none),
    )
    specs = [_spec("SCN-001", "drafts", indirect=True)]

    document = run_decisions.testability_document(
        specs=specs,
        deduplication_by_scenario=deduplicate_scenario_specs(specs),
        constraint_ids=[],
        not_applicable=[],
        mutating_operations=mutating_operation_names(profile),
    )

    assert document["mutating_channel_coverage"] == {
        "drafts": {"direct": 0, "indirect": 1}
    }


def test_mutating_operation_names_without_a_profile_or_changes_are_empty() -> None:
    assert mutating_operation_names(None) == ()
    assert mutating_operation_names(_profile(("r", TargetStateEffect.none))) == ()


def test_testability_document_carries_the_coverage() -> None:
    specs = [_spec("SCN-001", "delete_order", indirect=True)]
    records = deduplicate_scenario_specs(specs)

    document = run_decisions.testability_document(
        specs=specs,
        deduplication_by_scenario=records,
        constraint_ids=[],
        not_applicable=[],
        mutating_operations=["delete_order"],
    )
    empty = run_decisions.testability_document(
        specs=specs,
        deduplication_by_scenario=records,
        constraint_ids=[],
        not_applicable=[],
    )

    assert document["mutating_channel_coverage"] == {
        "delete_order": {"direct": 0, "indirect": 1}
    }
    assert empty["mutating_channel_coverage"] == {}


def test_warns_when_a_mutating_operation_has_only_indirect_scenarios(
    caplog: pytest.LogCaptureFixture,
) -> None:
    coverage = {
        "only_indirect": {"direct": 0, "indirect": 2},
        "mixed": {"direct": 1, "indirect": 1},
        "none": {"direct": 0, "indirect": 0},
    }

    with caplog.at_level(logging.WARNING, logger=run_module.logger.name):
        run_module._warn_one_channel_mutating_operations(coverage)

    warnings = [r for r in caplog.records if r.levelno == logging.WARNING]
    assert len(warnings) == 1
    assert "only_indirect" in warnings[0].getMessage()


def test_no_warning_when_every_indirect_operation_has_a_direct_scenario(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING, logger=run_module.logger.name):
        run_module._warn_one_channel_mutating_operations(
            {"mixed": {"direct": 1, "indirect": 3}}
        )
        run_module._warn_one_channel_mutating_operations({})

    assert caplog.records == []
