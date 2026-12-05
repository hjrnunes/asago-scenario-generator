"""The run's pure decisions, accounting and manifest content, on plain values.

No model client, thread pool, file or clock is involved: each test hands plain
values to a function and reads its return value.
"""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from asago_scenario_generator.stpa.scenario_prod.condition_family import (
    CandidateFamilyPlan,
)
from asago_scenario_generator.stpa.scenario_prod.intent_reason import (
    IntentBasis,
    NotApplicableDisposition,
)
from asago_scenario_generator.stpa.scenario_prod.run_decisions import (
    not_applicable_entries,
    routed_after,
    select_scenario_context,
    stage5_abort_error,
    verify_family_alignment,
)
from asago_scenario_generator.stpa.scenario_prod.run_manifest import (
    PreservedStageKeys,
    gate_statuses,
    manifest_document,
    preserved_stage_keys,
    stage_summary,
)
from asago_scenario_generator.stpa.scenario_prod.run_outcomes import (
    SP3CandidateStatus,
    builder_for,
    candidate_outcome_builders,
    close_unresolved,
    fail_candidate,
    freeze,
    record_fallback_omissions,
    scenario_id_at,
    skip_after,
)
from tests.helpers.sp3_run import _make_ets


@dataclass(frozen=True)
class _Narrative:
    omitted: tuple[str, ...] = ()


def _routed() -> CandidateFamilyPlan:
    return CandidateFamilyPlan(
        not_applicable=NotApplicableDisposition(
            reason_code="intent_matches_action",
            reason="the user asked for it",
            basis=list(IntentBasis)[0],
        )
    )


class TestCandidateOutcomes:
    def test_each_candidate_gets_a_stable_scenario_id_in_order(self):
        builders = candidate_outcome_builders(_make_ets(3))

        assert [b.scenario_id for b in builders] == ["SCN-001", "SCN-002", "SCN-003"]
        assert scenario_id_at(11) == "SCN-012"
        assert builders[0].ica_id == "RESP-1:CA-1-1:NOT_PROVIDED:1"

    def test_a_candidate_with_no_status_freezes_as_skipped(self):
        outcomes = freeze(candidate_outcome_builders(_make_ets(1)))

        assert outcomes[0].status is SP3CandidateStatus.skipped

    def test_a_valid_stage5_spec_leaves_the_status_to_stage6(self):
        (builder,) = candidate_outcome_builders(_make_ets(1))

        builder.record_stage5(has_spec=True, errors=[], condition_diagnostics=["d"])

        assert builder.status is None
        assert builder.diagnostics == ["d"]

    def test_a_spec_with_stage5_errors_is_a_generation_failure(self):
        (builder,) = candidate_outcome_builders(_make_ets(1))

        builder.record_stage5(
            has_spec=True, errors=["bad"], condition_diagnostics=["d"]
        )

        assert builder.status is SP3CandidateStatus.generation_failed
        assert builder.diagnostics == ["bad"]

    def test_no_spec_and_no_error_states_that_nothing_was_produced(self):
        (builder,) = candidate_outcome_builders(_make_ets(1))

        builder.record_stage5(has_spec=False, errors=[], condition_diagnostics=[])

        assert builder.status is SP3CandidateStatus.generation_failed
        assert builder.diagnostics == [
            "Stage 5 did not produce a scenario specification"
        ]

    def test_a_routed_candidate_keeps_its_reason_code(self):
        (builder,) = candidate_outcome_builders(_make_ets(1))

        builder.route_not_applicable(_routed().not_applicable)

        outcome = freeze([builder])[0]
        assert outcome.status is SP3CandidateStatus.not_applicable
        assert outcome.reason_code == "intent_matches_action"
        assert outcome.diagnostics == ("the user asked for it",)

    def test_the_circuit_breaker_skips_only_candidates_without_a_status(self):
        builders = candidate_outcome_builders(_make_ets(3))
        builders[1].route_not_applicable(_routed().not_applicable)

        skip_after(builders, 0)

        assert [b.status for b in builders] == [
            None,
            SP3CandidateStatus.not_applicable,
            SP3CandidateStatus.skipped,
        ]

    def test_close_unresolved_fails_rendering_only_for_open_candidates(self):
        builders = candidate_outcome_builders(_make_ets(2))
        builders[0].publish([])

        close_unresolved(builders)

        assert [b.status for b in builders] == [
            SP3CandidateStatus.published,
            SP3CandidateStatus.rendering_failed,
        ]

    def test_a_failure_for_an_unknown_scenario_changes_nothing(self):
        builders = candidate_outcome_builders(_make_ets(1))

        fail_candidate(
            builders, "SCN-009", SP3CandidateStatus.publication_failed, ["x"]
        )

        assert builders[0].status is None
        assert builder_for(builders, "SCN-009") is None

    def test_a_fallback_that_omits_a_part_is_recorded_on_its_candidate(self):
        builders = candidate_outcome_builders(_make_ets(2))

        record_fallback_omissions(
            {
                "SCN-002": _Narrative(("failure", "safe outcome")),
                "SCN-001": _Narrative(),
            },
            builders,
        )

        assert builders[0].diagnostics == []
        assert builders[1].diagnostics == [
            "the fallback narrative does not fully state the failure, the safe "
            "outcome: no plain clause states all of it"
        ]


class TestStage5Decisions:
    def test_the_breaker_reports_only_when_candidates_remain(self):
        assert stage5_abort_error(0) is None
        assert "aborted 2 remaining threats" in stage5_abort_error(2)

    def test_routed_candidates_after_an_index_are_counted(self):
        plans = [CandidateFamilyPlan(), _routed(), CandidateFamilyPlan(), _routed()]

        assert routed_after(plans, 0) == 2
        assert routed_after(plans, 1) == 1
        assert routed_after(plans, 3) == 0
        assert routed_after(None, 0) == 0

    def test_plans_must_align_with_the_candidates(self):
        candidates = _make_ets(2)

        verify_family_alignment(candidates, None)
        verify_family_alignment(candidates, [CandidateFamilyPlan()] * 2)
        with pytest.raises(ValueError, match="align"):
            verify_family_alignment(candidates, [CandidateFamilyPlan()])

    def test_routed_candidates_become_testability_entries(self):
        builders = candidate_outcome_builders(_make_ets(2))
        plans = [CandidateFamilyPlan(), _routed()]

        entries = not_applicable_entries(builders, plans)

        assert [entry["scenario_id"] for entry in entries] == ["SCN-002"]
        assert entries[0]["ica_id"] == "RESP-1:CA-1-1:NOT_PROVIDED:2"
        assert not_applicable_entries(builders, None) == []

    def test_a_context_keyed_by_scenario_wins_over_one_keyed_by_ica(self):
        (candidate,) = _make_ets(1)
        by_scenario, by_ica = object(), object()
        supplied = {"SCN-001": by_scenario, candidate.ica_id: by_ica}

        assert (
            select_scenario_context(candidate, None, None, 0, supplied) is by_scenario
        )
        assert select_scenario_context(candidate, None, None, 1, supplied) is by_ica


class TestManifestContent:
    def test_nothing_is_preserved_without_a_stage_summary(self):
        assert preserved_stage_keys(None) == PreservedStageKeys()
        assert preserved_stage_keys({"stage_summary": "x"}) == PreservedStageKeys()

    def test_a_pinned_run_keeps_the_digest_of_its_supplied_file(self):
        manifest = {
            "stage_summary": {"stage_1a": {"source": "pinned", "call_count": 0}},
            "input_hashes": {"loss_analysis": "abc"},
        }

        assert preserved_stage_keys(manifest).loss_analysis_input_hash == "abc"
        manifest["stage_summary"]["stage_1a"]["source"] = "derived"
        assert preserved_stage_keys(manifest).loss_analysis_input_hash is None

    def test_counted_totals_win_over_the_preserved_stage_1a_block(self):
        preserved = PreservedStageKeys(
            stage_1a={"source": "derived", "call_count": 9, "review": "r"},
            uncited_security_constraints=["SC-1"],
        )

        summary = stage_summary(
            {"stage_1a": {"call_count": 2}, "stage_2": {"call_count": 1}},
            preserved,
            {"risk_accounting": "passed"},
        )

        assert summary["stage_1a"] == {
            "call_count": 2,
            "source": "derived",
            "review": "r",
            "risk_accounting": "passed",
        }
        assert summary["stage_2"] == {
            "call_count": 1,
            "uncited_security_constraints": ["SC-1"],
        }

    def test_gate_statuses_read_the_revision_outcome(self):
        gates = {
            "passed": False,
            "risk_accounting": {"passed": True},
            "revision_attempted": True,
            "revision_call_count": 1,
            "revision_applied": True,
            "normalization_warnings": ["w"],
        }

        assert gate_statuses(gates) == {
            "risk_accounting": "passed",
            "hazard_graph_density": "passed_after_revision",
            "graph_revision_call_count": 1,
            "accounting_normalizations": 1,
        }
        assert gate_statuses(None) == {}

    def test_the_manifest_counts_handoffs_and_keeps_its_key_order(self):
        document = manifest_document(
            run_id="r",
            run_dir="/d",
            created_at="t",
            model_config={},
            input_hashes={},
            prompt_hashes={},
            stage_summary={},
            adversarial_scenario_count=2,
            functional_test_count=1,
            validation_errors=["e"],
            max_workers=1,
            stage_errors=[],
        )

        assert document["handoff_count"] == 3
        assert document["validation_error_count"] == 1
        assert list(document)[:4] == ["run_id", "run_dir", "created_at", "model_config"]
        assert list(document)[-2:] == ["max_workers", "stage_errors"]
