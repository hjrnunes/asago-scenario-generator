"""A control action with no target is self-targeted and still builds a context."""

from __future__ import annotations

import pytest

from asago_scenario_generator.analysis_intake.run_input import (
    CandidateInput,
    ControlAction,
    ControlView,
    ControlledProcess,
    ElementRef,
    Responsibility,
)
from asago_scenario_generator.stpa.models.control_vocabulary import ReferenceType
from asago_scenario_generator.stpa.scenario_prod.context import (
    _controlled_process_or_none,
    build_scenario_generation_context,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.prompt_view import (
    _stage5_controlled_processes,
)
from tests.helpers.stpa_builders import make_loss_analysis

SLOT = "RESP-1:CA-1-1:NOT_PROVIDED"
ICA_ID = f"{SLOT}:1"


def _structure(target: ElementRef | None) -> ControlView:
    return ControlView(
        responsibilities=[
            Responsibility(
                resp_id="RESP-1",
                description="R1",
                control_actions=[
                    ControlAction(
                        ca_id="CA-1-1", description="Refuse a request", target=target
                    )
                ],
            )
        ],
        controlled_processes=[ControlledProcess(cp_id="CP-1", description="Store")],
    )


def _threat() -> CandidateInput:
    return CandidateInput(
        ica_slot_id=SLOT,
        ica_id=ICA_ID,
        ica_text="Unsafe control action",
        hazardous_context="Context",
        loss_scenario="Loss scenario",
        related_hazards=["H-1"],
        related_constraints=["SC-1"],
    )


def test_no_target_resolves_to_no_controlled_process() -> None:
    assert _controlled_process_or_none(_structure(None), None) is None


def test_dangling_process_target_still_fails_closed() -> None:
    target = ElementRef(type=ReferenceType.controlled_process, id="CP-9")
    with pytest.raises(ValueError, match="dangling or ambiguous"):
        _controlled_process_or_none(_structure(target), target)


def test_self_targeted_action_builds_a_context_without_a_controlled_process() -> None:
    context = build_scenario_generation_context(
        _threat(), _structure(None), make_loss_analysis(), scenario_id="SCN-001"
    )
    path = context.target_control_path
    assert path.controlled_process is None
    assert path.control_action.target_id == "unspecified"
    assert path.control_action.target_kind == "unspecified"
    assert _stage5_controlled_processes(context) == []


def test_process_targeted_action_keeps_its_controlled_process() -> None:
    target = ElementRef(type=ReferenceType.controlled_process, id="CP-1")
    context = build_scenario_generation_context(
        _threat(), _structure(target), make_loss_analysis(), scenario_id="SCN-001"
    )
    assert context.target_control_path.controlled_process.element_id == "CP-1"
