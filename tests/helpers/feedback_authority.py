"""Builders whose feedback channel records an authority for update."""

from __future__ import annotations

from dataclasses import replace

from asago_scenario_generator.analysis_intake.run_input import ControlView
from asago_scenario_generator.stpa.models.control_vocabulary import (
    FeedbackUpdateAuthority,
)
from asago_scenario_generator.stpa.models.control_vocabulary import UCAType
from asago_scenario_generator.stpa.models.scenario_context import (
    ScenarioGenerationContext,
)
from asago_scenario_generator.stpa.scenario_prod.context import (
    build_scenario_generation_context,
)
from tests.helpers.normal_authoring_wire import (
    _wrong_timing_structure,
)
from tests.helpers.sp3_scenario_continuity import _loss_analysis, _threat_of_type

AUTHORITY = FeedbackUpdateAuthority(
    status="non_authoritative",
    basis="The use case says only the payments team sets the action count.",
)

# The sensor-anomaly source of FB-1-1 in the standard Stage 5 context.
FEEDBACK_HANDLE = "cause_3"


def with_feedback_authority(
    structure: ControlView,
    authority: FeedbackUpdateAuthority = AUTHORITY,
) -> ControlView:
    """``structure`` with ``authority`` on every channel of its first owner."""
    owner = structure.responsibilities[0]
    channels = [
        replace(channel, authority_for_update=authority)
        for channel in owner.feedback_channels
    ]
    return replace(
        structure,
        responsibilities=[
            replace(owner, feedback_channels=channels),
            *structure.responsibilities[1:],
        ],
    )


def authority_structure() -> ControlView:
    """The standard Stage 5 structure with an assessed FB-1-1."""
    return with_feedback_authority(_wrong_timing_structure())


def authority_context() -> ScenarioGenerationContext:
    """The standard WRONG_TIMING context built from ``authority_structure``."""
    return build_scenario_generation_context(
        _threat_of_type(UCAType.wrong_timing),
        authority_structure(),
        _loss_analysis(),
        scenario_id="SCN-001",
    )
