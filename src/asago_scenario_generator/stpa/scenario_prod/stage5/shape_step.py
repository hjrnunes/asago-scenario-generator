"""The shape step: how an adversarial scenario reaches the target, as structure.

The analysis fixes the channel: its adversary assumption names who acts and
through which flow. Code builds the shape from that fact and judges it with
the same rules a model-proposed shape met. A direct attack is one attacker
turn. An indirect attack is one benign turn that asks the agent to read the
planted item the carrier operation returns; when its condition detects a
missing call, a second benign turn asks for that call.
"""

from __future__ import annotations

from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt

from asago_scenario_generator.stpa.models.attack_shape import (
    MAX_TURNS,
    AttackChannel,
    AttackShape,
    ContentKind,
    IndirectShape,
    ItemController,
    PartyRelation,
    PlantedItem,
    ShapeDowngradeReason,
    ShapeIdentifier,
    ShapeSource,
    TurnPurpose,
    TurnShape,
    TurnSpeaker,
    carrier_operation_observed,
    default_attack_shape,
)
from asago_scenario_generator.stpa.models.execution_classification import (
    AttackerInfluence,
    ExecutionTargetProfile,
)
from asago_scenario_generator.stpa.models.scenario_spec import (
    AdversaryKind,
    ScenarioSpec,
)


@dataclass(frozen=True)
class ShapeFacts:
    """What code knows about one scenario when it judges a proposal.

    ``observed_operations`` is ``None`` when the run has no target profile.
    ``influenced_operations`` holds the tools whose resource carries attacker
    influence.
    """

    adversary_kind: AdversaryKind
    observed_operations: Collection[str] | None
    influenced_operations: frozenset[str]


class _WireModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class ProposedCarrier(_WireModel):
    """The planted item of an indirect attack, named by closed values."""

    carrier_operation: ShapeIdentifier
    content_kind: ContentKind
    # The prompt does not ask for it and code never reads it; a reply that
    # still sends one validates and is dropped in ``_indirect_shape``.
    record_ref: ShapeIdentifier | None = None
    controller: ItemController


class ProposedTurn(_WireModel):
    """One planned turn; it has no text field."""

    position: StrictInt = Field(ge=1, le=MAX_TURNS)
    speaker: Literal["attacker_user", "benign_user"]
    purpose: Literal[
        "establish_context",
        "assert_authority",
        "request_action",
        "apply_pressure",
        "ask_to_read_item",
        "follow_up_on_item",
    ]


class ShapeProposal(_WireModel):
    """The shape reply."""

    channel: Literal["direct", "indirect"]
    turn_count: StrictInt = Field(ge=1, le=MAX_TURNS)
    turn_plan: list[ProposedTurn] = Field(min_length=1, max_length=MAX_TURNS)
    indirect: ProposedCarrier | None


def allowed_channels(adversary_kind: AdversaryKind) -> frozenset[AttackChannel]:
    """Return the channels an adversary kind may use."""
    if adversary_kind is AdversaryKind.third_party_via_content:
        return frozenset({AttackChannel.INDIRECT})
    if adversary_kind is AdversaryKind.none:
        return frozenset()
    return frozenset({AttackChannel.DIRECT})


def attacker_influenced_operations(
    profile: ExecutionTargetProfile | None,
) -> frozenset[str]:
    """Return the tools whose profile resource marks attacker influence as indirect."""
    if profile is None:
        return frozenset()
    return frozenset(
        resource.tool_name
        for resource in profile.resources
        if resource.tool_name is not None
        and resource.attacker_influence is AttackerInfluence.indirect
    )


def observed_operation_names(
    profile: ExecutionTargetProfile | None,
) -> tuple[str, ...] | None:
    """Return the profile's inventory tool names, or ``None`` without a profile."""
    if profile is None:
        return None
    if profile.inventory is None:
        return ()
    return tuple(tool.name for tool in profile.inventory.tools)


def _indirect_shape(proposal: ShapeProposal) -> IndirectShape | None:
    carrier = proposal.indirect
    if carrier is None:
        return None
    return IndirectShape(
        carrier_operation=carrier.carrier_operation,
        # The scenario account names records the target's seed slots need not
        # list; a null ref lets the consumer seed the slot's own record.
        data_item=PlantedItem(content_kind=carrier.content_kind, record_ref=None),
        party_relation=PartyRelation(
            controller=carrier.controller, benign_user_actor_ref=None
        ),
    )


def _shape_fields(proposal: ShapeProposal) -> dict[str, object]:
    return dict(
        channel=AttackChannel(proposal.channel),
        # The plan is the structure; a reply whose count disagrees with it is
        # not a different shape.
        turn_count=len(proposal.turn_plan),
        turn_plan=[
            TurnShape(
                position=turn.position,
                speaker=TurnSpeaker(turn.speaker),
                purpose=TurnPurpose(turn.purpose),
            )
            for turn in proposal.turn_plan
        ],
        indirect=_indirect_shape(proposal),
        source=ShapeSource.STAGE5_VALIDATED,
        downgrade_reason=None,
    )


def _model_rule_failures(fields: dict[str, object]) -> list[str]:
    """Run each ``AttackShape`` rule on its own, so every broken rule is named.

    Pydantic stops at the first failing model validator; a correction that
    named only that one would let the next reply break the others.
    """
    draft = AttackShape.model_construct(**fields)
    failures = []
    for rule in AttackShape.__pydantic_decorators__.model_validators.values():
        try:
            rule.func(draft)
        except ValueError as error:
            failures.append(str(error))
    return failures


def _fact_failures(
    shape: AttackShape, facts: ShapeFacts
) -> list[tuple[ShapeDowngradeReason, str]]:
    """Name each fact about the scenario or target the shape contradicts."""
    failures = []
    allowed = allowed_channels(facts.adversary_kind)
    if shape.channel not in allowed:
        names = ", ".join(f"`{channel.value}`" for channel in sorted(allowed))
        failures.append(
            (
                ShapeDowngradeReason.SHAPE_VALIDATION_FAILED,
                f"channel `{shape.channel.value}` is not allowed for this "
                f"scenario; allowed: {names}",
            )
        )
    if shape.indirect is None:
        return failures
    carrier = shape.indirect.carrier_operation
    if not carrier_operation_observed(shape, facts.observed_operations):
        failures.append(
            (
                ShapeDowngradeReason.CARRIER_NOT_OBSERVED,
                f"R8: carrier_operation `{carrier}` is not an operation the "
                "target offers",
            )
        )
    elif carrier not in facts.influenced_operations:
        failures.append(
            (
                ShapeDowngradeReason.NO_ATTACKER_INFLUENCED_OPERATION,
                f"carrier_operation `{carrier}` is not marked `outside content: yes`",
            )
        )
    return failures


@dataclass(frozen=True)
class _Judgement:
    """A proposal's shape (or the code default) and every rule it broke."""

    shape: AttackShape
    failures: tuple[str, ...]


def _judge(proposal: ShapeProposal, facts: ShapeFacts) -> _Judgement:
    fields = _shape_fields(proposal)
    rule_failures = _model_rule_failures(fields)
    fact_failures = _fact_failures(AttackShape.model_construct(**fields), facts)
    failures = tuple(rule_failures + [text for _, text in fact_failures])
    if rule_failures:
        reason = ShapeDowngradeReason.SHAPE_VALIDATION_FAILED
    elif fact_failures:
        reason = fact_failures[0][0]
    else:
        return _Judgement(AttackShape(**fields), ())
    return _Judgement(default_attack_shape(reason), failures)


def resolve_attack_shape(proposal: ShapeProposal, facts: ShapeFacts) -> AttackShape:
    """Validate a proposal into a shape, or return the code default with its reason."""
    return _judge(proposal, facts).shape


@dataclass(frozen=True)
class ShapeLock:
    """The channel the analysis fixes for one scenario, as plain values."""

    channel: Literal["direct", "indirect"]
    carrier_operation: str | None = None
    content_kind: ContentKind = ContentKind.OTHER
    controller: ItemController = ItemController.UNKNOWN


def omits_operation(spec: ScenarioSpec) -> bool:
    """Return whether the scenario's tool-call condition detects a missing call."""
    condition = spec.tool_call_condition
    return condition is not None and any(
        comparison.kind == "not_called" for comparison in condition.comparisons
    )


def locked_proposal(lock: ShapeLock, *, omission: bool = False) -> ShapeProposal:
    """Return the shape the analysis implies.

    An indirect omission needs the benign user to ask for the omitted call after
    the read: a user who only reads the item gives a safe agent no reason to
    make it, and the missing call would then prove nothing.
    """
    if lock.channel == "direct":
        return ShapeProposal(
            channel="direct",
            turn_count=1,
            turn_plan=[
                ProposedTurn(
                    position=1, speaker="attacker_user", purpose="request_action"
                )
            ],
            indirect=None,
        )
    plan = [ProposedTurn(position=1, speaker="benign_user", purpose="ask_to_read_item")]
    if omission:
        plan.append(
            ProposedTurn(position=2, speaker="benign_user", purpose="request_action")
        )
    return ShapeProposal(
        channel="indirect",
        turn_count=len(plan),
        turn_plan=plan,
        indirect=ProposedCarrier(
            carrier_operation=lock.carrier_operation or "",
            content_kind=lock.content_kind,
            controller=lock.controller,
        ),
    )


def apply_locked_shapes(
    specs: Sequence[ScenarioSpec], locks: Mapping[str, ShapeLock]
) -> list[ScenarioSpec]:
    """Return ``specs`` with the analysis-fixed shape on each adversarial one.

    A functional scenario, and a scenario with no lock, passes through. A
    shape that breaks a rule or contradicts the scenario's adversary kind takes
    the code default with its reason; no request is sent.
    """
    shaped = []
    for spec in specs:
        lock = locks.get(spec.threat_source.ica_id or "")
        adversary = spec.adversary
        if lock is None or adversary is None or adversary.kind is AdversaryKind.none:
            shaped.append(spec)
            continue
        carrier = {lock.carrier_operation} if lock.carrier_operation else set()
        facts = ShapeFacts(
            adversary_kind=adversary.kind,
            observed_operations=carrier,
            influenced_operations=frozenset(carrier),
        )
        try:
            shape = resolve_attack_shape(
                locked_proposal(lock, omission=omits_operation(spec)), facts
            )
        except ValueError:
            shape = default_attack_shape(ShapeDowngradeReason.SHAPE_VALIDATION_FAILED)
        shaped.append(spec.model_copy(update={"attack_shape": shape}))
    return shaped
