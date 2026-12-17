"""The resolved inputs one SP3 run hands to its Stage 5 and Stage 6 steps."""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from asago_scenario_generator.analysis_intake.run_input import (
    CandidateInput,
    ControlView,
    LossView,
)
from asago_scenario_generator.stpa.infra.llm import LLMClient
from asago_scenario_generator.stpa.infra.templates import TemplateLoader
from asago_scenario_generator.stpa.models.execution_classification import (
    ExecutionTargetProfile,
)
from asago_scenario_generator.stpa.models.scenario_context import (
    ScenarioGenerationContext,
)
from asago_scenario_generator.stpa.models.scenario_spec import ScenarioSpec
from asago_scenario_generator.stpa.observation_contract import ObservationContract

from .condition_family import CandidateFamilyPlan
from .content_surface import ContentSurfaceFacts
from .handoff import HandoffTaxonomyInputs, Stage1aSource
from .stage5.shape_step import ShapeLock
from .target_observations import TargetObservationSnapshot

__all__ = ["BeliefProjector", "SP3Inputs"]

BeliefProjector = Callable[[list[ScenarioSpec], Path], list[ScenarioSpec]]
"""Applies stated beliefs to the Stage 5 specs; given the run directory."""


@dataclass(frozen=True)
class SP3Inputs:
    """The resolved ``run_sp3`` inputs Stages 5 and 6 read; never mutated."""

    llm_client: LLMClient
    candidates: Sequence[CandidateInput]
    control_structure: ControlView
    loss_analysis: LossView
    run_dir: Path
    scenarios_dir: Path
    loader: TemplateLoader
    temperature: float
    scenario_contexts: Mapping[str, ScenarioGenerationContext] | None
    execution_target_profile: ExecutionTargetProfile | None
    target_observations: TargetObservationSnapshot | None
    observation_contract: ObservationContract
    enriched_operations: Mapping[str, str] | None
    stage_1a_source: Stage1aSource | None
    condition_families: Sequence[CandidateFamilyPlan] | None
    handoff_taxonomy: HandoffTaxonomyInputs | None = None
    ica_process_model_contexts: Mapping[str, Mapping[str, str]] | None = None
    belief_projector: BeliefProjector | None = None
    shape_locks: Mapping[str, ShapeLock] | None = None
    content_surface: ContentSurfaceFacts | None = None
    stpa_runtime_established: Mapping[str, bool] | None = None
    # Concurrent model requests in Stage 5 and the narration step; 1 is serial.
    max_workers: int = 1
