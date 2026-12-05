"""Candidate outcomes of an SP3 run: the public result values and their accounting.

One :class:`CandidateOutcomeBuilder` per requested candidate collects that
candidate's status and diagnostics while the stages run; :func:`freeze` turns
the builders into the immutable :class:`SP3CandidateOutcome` rows of the run
result. Nothing here reads a file, calls a model or looks at the clock.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum
from typing import Protocol

from asago_scenario_generator.stpa.models.scenario_envelope import ScenarioEnvelope
from asago_scenario_generator.stpa.models.scenario_spec import ScenarioSpec

__all__ = [
    "CandidateOutcomeBuilder",
    "SP3CandidateOutcome",
    "SP3CandidateStatus",
    "SP3RunResult",
    "builder_at",
    "builder_for",
    "candidate_outcome_builders",
    "close_unresolved",
    "fail_candidate",
    "freeze",
    "record_fallback_omissions",
    "scenario_id_at",
    "skip_after",
]


class SP3CandidateStatus(str, Enum):
    """One terminal lifecycle status for a requested SP3 candidate."""

    published = "published"
    # ``kind: none`` marks a functional test.  It is persisted for
    # the owner's information but never enters the execution bundle.
    functional_test = "functional_test"
    # Code routed the candidate before Stage 5 (``intent_reason``): it is
    # kept and counted, but no request is sent and no scenario is written.
    not_applicable = "not_applicable"
    generation_failed = "generation_failed"
    rendering_failed = "rendering_failed"
    publication_failed = "publication_failed"
    skipped = "skipped"


@dataclass(frozen=True)
class SP3CandidateOutcome:
    """Terminal outcome for one exact scenario/slot/ICA candidate.

    ``reason_code`` is the machine-readable reason of a ``not_applicable``
    candidate; its diagnostics state the reason.
    """

    scenario_id: str
    ica_slot_id: str
    ica_id: str | None
    status: SP3CandidateStatus
    diagnostics: tuple[str, ...] = ()
    reason_code: str | None = None


@dataclass
class SP3RunResult:
    """Result of a full SP3 run."""

    scenario_specs: list[ScenarioSpec] = field(default_factory=list)
    scenario_envelopes: list[ScenarioEnvelope] = field(default_factory=list)
    stage_errors: list[str] = field(default_factory=list)
    validation_errors: list[str] = field(default_factory=list)
    # Functional-test specs (``kind: none``).  They are persisted under
    # scenarios/ but never enter scenario_specs, the bundle, or the
    # obligation accounting above.
    functional_test_specs: list[ScenarioSpec] = field(default_factory=list)
    # A real SP3 run always returns a tuple, including ``()`` when no
    # candidates were requested.  Legacy adapters that predate this field may
    # leave it absent/None; synthesis accounting treats that as unknown.
    candidate_outcomes: tuple[SP3CandidateOutcome, ...] = ()


class _Candidate(Protocol):
    ica_slot_id: str
    ica_id: str | None


class _Disposition(Protocol):
    reason_code: str
    reason: str


class _Narrative(Protocol):
    omitted: Sequence[str]


@dataclass
class CandidateOutcomeBuilder:
    """Mutable accounting state of one candidate until the run returns."""

    scenario_id: str
    ica_slot_id: str
    ica_id: str | None
    status: SP3CandidateStatus | None = None
    diagnostics: list[str] = field(default_factory=list)
    reason_code: str | None = None

    def terminal(self) -> SP3CandidateOutcome:
        """Freeze this candidate exactly once for public result accounting."""
        return SP3CandidateOutcome(
            scenario_id=self.scenario_id,
            ica_slot_id=self.ica_slot_id,
            ica_id=self.ica_id,
            status=self.status or SP3CandidateStatus.skipped,
            diagnostics=tuple(self.diagnostics),
            reason_code=self.reason_code,
        )

    def route_not_applicable(self, disposition: _Disposition) -> None:
        """Close a candidate code routed before Stage 5, with its reason."""
        self.status = SP3CandidateStatus.not_applicable
        self.reason_code = disposition.reason_code
        self.diagnostics.append(disposition.reason)

    def record_stage5(
        self,
        *,
        has_spec: bool,
        errors: Sequence[str],
        condition_diagnostics: Sequence[str],
    ) -> None:
        """Record Stage 5 diagnostics; a valid spec stays available to Stage 6.

        ``errors`` are the stage errors this candidate's Stage 5 run added.
        """
        if has_spec and not errors:
            # Stage 6 assigns the terminal rendering/publication result.
            self.status = None
            self.diagnostics.extend(condition_diagnostics)
            return
        self.status = SP3CandidateStatus.generation_failed
        if has_spec or errors:
            self.diagnostics.extend(errors)
        else:
            self.diagnostics.append("Stage 5 did not produce a scenario specification")

    def fail(self, status: SP3CandidateStatus, diagnostics: Sequence[str]) -> None:
        """Assign one terminal failure status with its diagnostics."""
        self.status = status
        self.diagnostics.extend(diagnostics)

    def publish(self, diagnostics: Sequence[str]) -> None:
        """Close the candidate as published."""
        self.status = SP3CandidateStatus.published
        self.diagnostics.extend(diagnostics)

    def close_functional_test(self, gain: str) -> None:
        """Close the candidate as a persisted functional test."""
        self.status = SP3CandidateStatus.functional_test
        self.diagnostics.append(f"adversary kind none: {gain}")


def scenario_id_at(index: int) -> str:
    """Return the stable scenario identity of the candidate at *index*."""
    return f"SCN-{index + 1:03d}"


def candidate_outcome_builders(
    candidates: Sequence[_Candidate],
) -> list[CandidateOutcomeBuilder]:
    """Create one stable candidate identity before any provider call."""
    return [
        CandidateOutcomeBuilder(
            scenario_id=scenario_id_at(index),
            ica_slot_id=candidate.ica_slot_id,
            ica_id=candidate.ica_id,
        )
        for index, candidate in enumerate(candidates)
    ]


def builder_at(
    builders: Sequence[CandidateOutcomeBuilder], index: int
) -> CandidateOutcomeBuilder | None:
    """Resolve one candidate outcome by the stable candidate order."""
    return builders[index] if index < len(builders) else None


def builder_for(
    builders: Sequence[CandidateOutcomeBuilder], scenario_id: str
) -> CandidateOutcomeBuilder | None:
    """Resolve one mutable outcome by exact scenario identity."""
    return next((item for item in builders if item.scenario_id == scenario_id), None)


def fail_candidate(
    builders: Sequence[CandidateOutcomeBuilder],
    scenario_id: str,
    status: SP3CandidateStatus,
    diagnostics: Sequence[str],
) -> None:
    """Assign one terminal failure without creating duplicate candidate rows."""
    builder = builder_for(builders, scenario_id)
    if builder is not None:
        builder.fail(status, diagnostics)


def record_fallback_omissions(
    narratives: Mapping[str, _Narrative],
    builders: Sequence[CandidateOutcomeBuilder],
) -> None:
    """Add a diagnostic to each candidate whose fallback leaves a part out."""
    for scenario_id, published in narratives.items():
        builder = builder_for(builders, scenario_id)
        if published.omitted and builder is not None:
            builder.diagnostics.append(
                "the fallback narrative does not fully state the "
                + ", the ".join(published.omitted)
                + ": no plain clause states all of it"
            )


def skip_after(builders: Sequence[CandidateOutcomeBuilder], index: int) -> None:
    """Mark candidates after a bounded Stage 5 length circuit break."""
    diagnostic = (
        "Not attempted after the bounded Stage 5 structured-output "
        "length-failure circuit breaker."
    )
    for remaining in builders[index + 1 :]:
        if remaining.status is None:
            remaining.status = SP3CandidateStatus.skipped
            remaining.diagnostics.append(diagnostic)


def close_unresolved(builders: Sequence[CandidateOutcomeBuilder]) -> None:
    """Close any candidate left without a Stage 6 terminal status."""
    for builder in builders:
        if builder.status is None:
            builder.status = SP3CandidateStatus.rendering_failed
            builder.diagnostics.append(
                "Stage 6 did not produce a terminal candidate outcome"
            )


def freeze(
    builders: Sequence[CandidateOutcomeBuilder],
) -> tuple[SP3CandidateOutcome, ...]:
    """Return the immutable outcome rows of a finished run."""
    return tuple(builder.terminal() for builder in builders)
