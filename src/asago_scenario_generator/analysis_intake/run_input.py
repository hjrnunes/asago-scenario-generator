"""Immutable values the realisation stages read, built from a routed analysis.

Stage 5 and later read the control structure, the loss facts and one
candidate per realised unsafe control action. These frozen values carry
exactly that, with the identifiers the handoff publishes; they hold no
validators because the builder derives every id and reference itself.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, fields, is_dataclass
from enum import Enum
from typing import Any

from asago_scenario_generator.stpa.models.control_vocabulary import (
    ControlActionEffectKind,
    ControlActionTemporality,
    FeedbackSourceKind,
    FeedbackUpdateAuthority,
    ReferenceType,
)


def _tuple(owner: object, *names: str) -> None:
    """Store list-valued fields as tuples so every value stays hashable."""
    for name in names:
        object.__setattr__(owner, name, tuple(getattr(owner, name)))


@dataclass(frozen=True)
class ElementRef:
    """A reference to a responsibility or controlled process."""

    type: ReferenceType
    id: str


@dataclass(frozen=True)
class ProcessModelPart:
    """A variable a controller holds a belief about."""

    pm_id: str
    description: str
    values: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _tuple(self, "values")


@dataclass(frozen=True)
class ControlAction:
    """A control action a controller can execute."""

    ca_id: str
    description: str
    target: ElementRef | None = None
    effect_kind: ControlActionEffectKind | None = None
    temporality: ControlActionTemporality | None = None
    operation: str | None = None
    process_model_refs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _tuple(self, "process_model_refs")


@dataclass(frozen=True)
class FeedbackChannel:
    """A flow into the controller that updates one process-model variable."""

    fb_id: str
    description: str
    updates: str
    source: ElementRef | None = None
    source_kind: FeedbackSourceKind | None = None
    authority_for_update: FeedbackUpdateAuthority | None = None


@dataclass(frozen=True)
class Responsibility:
    """A controller's responsibility with what it holds, issues and reads."""

    resp_id: str
    description: str
    process_model_parts: tuple[ProcessModelPart, ...] = ()
    control_actions: tuple[ControlAction, ...] = ()
    feedback_channels: tuple[FeedbackChannel, ...] = ()

    def __post_init__(self) -> None:
        _tuple(self, "process_model_parts", "control_actions", "feedback_channels")


@dataclass(frozen=True)
class ControlledProcess:
    """A controlled process the actions act on."""

    cp_id: str
    description: str


@dataclass(frozen=True)
class CoordinationMechanism:
    """A mechanism for coordinating between controllers."""

    cm_id: str
    description: str
    payload: str = ""


@dataclass(frozen=True)
class CoordinationLink:
    """A coordination link between two controllers."""

    link_id: str
    source: str
    target: str
    shared_pm: str
    coordination_mechanism: CoordinationMechanism
    description: str


@dataclass(frozen=True)
class ControlView:
    """The control structure the selected candidates are read against."""

    responsibilities: tuple[Responsibility, ...]
    controlled_processes: tuple[ControlledProcess, ...] = ()
    coordination_links: tuple[CoordinationLink, ...] = ()

    def __post_init__(self) -> None:
        _tuple(self, "responsibilities", "controlled_processes", "coordination_links")


class LossProvenance(str, Enum):
    """Where a loss comes from."""

    risk_card = "risk_card"
    use_case = "use_case"
    critic_derived = "critic_derived"


@dataclass(frozen=True)
class Loss:
    """A loss the analysis names."""

    loss_id: str
    description: str
    provenance: LossProvenance
    source_risk_cards: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "source_risk_cards", tuple(sorted(set(self.source_risk_cards)))
        )


@dataclass(frozen=True)
class Hazard:
    """A system-level condition that can lead to losses."""

    hazard_id: str
    description: str
    related_losses: tuple[str, ...]

    def __post_init__(self) -> None:
        _tuple(self, "related_losses")


@dataclass(frozen=True)
class SecurityConstraint:
    """A rule that prevents hazards, as the analysis states it."""

    constraint_id: str
    rule: str
    related_hazards: tuple[str, ...]

    def __post_init__(self) -> None:
        _tuple(self, "related_hazards")

    @property
    def description(self) -> str:
        return self.rule


@dataclass(frozen=True)
class LossView:
    """The losses, hazards and constraints candidates cite."""

    risk_card_losses: tuple[Loss, ...]
    use_case_losses: tuple[Loss, ...]
    hazards: tuple[Hazard, ...]
    security_constraints: tuple[SecurityConstraint, ...]

    def __post_init__(self) -> None:
        _tuple(
            self,
            "risk_card_losses",
            "use_case_losses",
            "hazards",
            "security_constraints",
        )


@dataclass(frozen=True)
class CandidateInput:
    """One realised unsafe control action, with the facts the stages cite.

    ``ica_slot_id`` is ``RESP:CA:TYPE`` and ``ica_id`` is that slot with its
    running count; both are plain strings that the handoff publishes.
    """

    ica_slot_id: str
    ica_id: str | None
    ica_text: str
    hazardous_context: str
    loss_scenario: str
    related_hazards: tuple[str, ...] = ()
    related_constraints: tuple[str, ...] = ()
    provenance: str = "structural"

    def __post_init__(self) -> None:
        _tuple(self, "related_hazards", "related_constraints")

    def as_json(self) -> dict[str, Any]:
        """The plain mapping the context's source pin digests."""
        return {
            "ica_slot_id": self.ica_slot_id,
            "provenance": self.provenance,
            "ica_id": self.ica_id,
            "ica_text": self.ica_text,
            "hazardous_context": self.hazardous_context,
            "loss_scenario": self.loss_scenario,
            "related_hazards": list(self.related_hazards),
            "related_constraints": list(self.related_constraints),
        }


@dataclass(frozen=True)
class RunInput:
    """Everything one run reads of the analysis."""

    control: ControlView
    losses: LossView
    candidates: tuple[CandidateInput, ...]

    def __post_init__(self) -> None:
        _tuple(self, "candidates")


def coordination_process_model_owner(
    control: ControlView, link: CoordinationLink
) -> Responsibility:
    """Resolve a coordination link's shared state to exactly one endpoint."""
    owners = [
        resp
        for resp in control.responsibilities
        if resp.resp_id in (link.source, link.target)
        and any(pm.pm_id == link.shared_pm for pm in resp.process_model_parts)
    ]
    if len(owners) != 1:
        raise ValueError(
            f"coordination link '{link.link_id}' shared PM '{link.shared_pm}' "
            "is not owned by exactly one endpoint responsibility"
        )
    return owners[0]


def _plain(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if hasattr(value, "model_dump"):
        return value.model_dump(mode="json", exclude_none=True)
    if is_dataclass(value) and not isinstance(value, type):
        return {
            field.name: _plain(getattr(value, field.name))
            for field in fields(value)
            if getattr(value, field.name) is not None
        }
    if isinstance(value, (list, tuple)):
        return [_plain(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _plain(item) for key, item in value.items()}
    return value


def hash_value(value: Any) -> str:
    """SHA-256 of a value's canonical JSON form, for run manifests."""
    content = json.dumps(
        _plain(value), sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )
    return hashlib.sha256(content.encode("utf-8")).hexdigest()
