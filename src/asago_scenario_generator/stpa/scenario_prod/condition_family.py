"""Prior-read condition-family hints derived from operation schemas and state.

A condition family names one kind of distinction a discriminating condition
can draw for an operation, with the exact argument and records code found for
it. Families are hints: the model still authors the condition, may decline
the family, and the condition checker validates whatever it returns.

Everything is derived from the operation input schema, the operation order the
analysis declares, and the shape and value types of the supplied TARGET-STATE.
Nothing names a target, tool, collection, field, or identifier prefix.

Argument binding (``field_name`` before ``inferred_prefix``):

- ``field_name``: the argument name equals a field whose values are all keys
  of exactly one key domain (a record-key argument for that domain), or it
  equals a string field on collection records (a field argument).
- ``inferred_prefix``: the argument name ends in ``_id``; with that suffix
  removed it is prefix-compatible, case-insensitively, with the one ID
  prefix that every key of exactly one key domain shares.

``prior_read`` is the one family kind, a timing hint: a read-only operation
takes an argument bound to the same key domain as one of this operation's
record-key arguments, or the analysis declares it a prior of this operation.
"""

from __future__ import annotations

import itertools
from collections.abc import Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from asago_scenario_generator.models.target_realization import (
    TargetOperationObservation,
)
from asago_scenario_generator.stpa.discriminating_condition import (
    DiscriminatingCondition,
    ObservedRecordSelection,
    OrderComparison,
)

from .condition_index import StateIndex, id_prefix

FamilyKind = Literal["prior_read"]
BindingLabel = Literal["field_name", "inferred_prefix"]
ArgumentRole = Literal["record_key", "subject", "value"]
HonouredStatus = Literal["honoured", "declined", "not_honoured", "no_condition"]

PRIOR_READ_SLOT_TYPE = "WRONG_TIMING"
CONDITION_FAMILIES_FILENAME = "condition-families.yaml"
CONDITION_FAMILIES_SCHEMA_VERSION = "condition-families-v1"

_READ_EFFECTS = frozenset({"read", "observe"})
_KEY_TYPES = frozenset({"string"})
_ID_SUFFIX = "_id"
# Keeps the hint short inside the tight Stage 5 prompt budget.
_PROMPT_PATHS_PER_VALUE = 4


@dataclass(frozen=True)
class FamilyCandidate:
    """Records that share one observed value of the family's field."""

    value: str
    record_paths: tuple[str, ...]


@dataclass(frozen=True)
class ConditionFamily:
    """One generic condition family for one operation."""

    kind: FamilyKind
    operation: str
    argument: str | None = None
    argument_role: ArgumentRole | None = None
    binding: BindingLabel | None = None
    collection: str | None = None
    field_paths: tuple[str, ...] = ()
    candidates: tuple[FamilyCandidate, ...] = ()
    prior_operation: str | None = None
    same_argument: str | None = None
    session_path: str | None = None
    record_argument: str | None = None

    def as_log(self) -> dict[str, object]:
        """Return the plain mapping written to the family sidecar."""

        return {
            "kind": self.kind,
            "operation": self.operation,
            "argument": self.argument,
            "argument_role": self.argument_role,
            "binding": self.binding,
            "collection": self.collection,
            "field_paths": list(self.field_paths),
            "candidates": [
                {"value": item.value, "record_paths": list(item.record_paths)}
                for item in self.candidates
            ],
            "prior_operation": self.prior_operation,
            "same_argument": self.same_argument,
            "session_path": self.session_path,
            "record_argument": self.record_argument,
        }


@dataclass(frozen=True)
class ContextVariable:
    """One process-model variable of a cited row and the value it holds."""

    pm_id: str
    description: str | None
    value: str
    evidence_refs: tuple[str, ...] = ()


@dataclass(frozen=True)
class CitedContextRow:
    """The context-table row an ICA cites, resolved by its ID."""

    row_id: str | None
    variables: tuple[ContextVariable, ...]

    def prompt_view(self) -> list[dict[str, object]]:
        """Return the exact row values for Stage 5, without bookkeeping IDs."""
        view = []
        for variable in self.variables:
            item: dict[str, object] = {}
            if variable.description is not None:
                item["variable"] = variable.description
            item["value"] = variable.value
            item["evidence_refs"] = list(variable.evidence_refs)
            view.append(item)
        return view


@dataclass(frozen=True)
class ReasonFamilyChoice:
    """The family kind a reason selects, and the rule that selected it."""

    kind: FamilyKind | None
    rule: str
    reason_variable: str | None = None
    ownership_guarded: bool = False
    # Labels of the state fields the reason variable is read from; families
    # of the kind that cite one are preferred.
    field_labels: tuple[str, ...] = ()

    def as_log(self) -> dict[str, object]:
        """Return the plain mapping written to the family sidecar."""
        return {
            "kind": self.kind,
            "rule": self.rule,
            "reason_variable": self.reason_variable,
            "ownership_guarded": self.ownership_guarded,
        }


TIMING_CHOICE = ReasonFamilyChoice(kind="prior_read", rule="timing_slot")


@dataclass(frozen=True)
class CandidateFamilyPlan:
    """The family hint of one Stage 5 candidate and what the cap dropped.

    ``reason`` records how the hint was chosen (``None`` when no family was
    offered); ``context_row`` is the row the ICA cites, rendered in the
    candidate's Stage 5 request.
    """

    family: ConditionFamily | None = None
    capped_out: tuple[ConditionFamily, ...] = ()
    reason: ReasonFamilyChoice | None = None
    context_row: CitedContextRow | None = None


@dataclass(frozen=True)
class FamilyPlan:
    """Expanded Stage 5 threats with one aligned family plan each."""

    threats: tuple[Any, ...]
    candidates: tuple[CandidateFamilyPlan, ...]


@dataclass(frozen=True)
class _Binding:
    argument: str
    label: BindingLabel
    domain: str
    # Set for a field argument: the collection field whose name it shares.
    field_name: str | None = None


def derive_condition_families(
    operation: TargetOperationObservation,
    observed_operations: Sequence[TargetOperationObservation],
    state: StateIndex,
    fsm_priors: Mapping[str, Sequence[str]] | None = None,
    fsm_downstream: Mapping[str, Collection[str]] | None = None,
) -> tuple[ConditionFamily, ...]:
    """Return every prior-read family for ``operation``, in a fixed order.

    ``fsm_priors`` and ``fsm_downstream`` carry the operation order the
    analysis declares.
    """

    return tuple(
        _prior_read_families(
            operation,
            _bind_arguments(operation, state),
            observed_operations,
            state,
            fsm_priors or {},
            fsm_downstream or {},
        )
    )


def expand_family_candidates(
    threats: Sequence[Any],
    families_for_action: Callable[[str], Sequence[ConditionFamily]],
) -> FamilyPlan:
    """Give each threat exactly one candidate plan, hinting WRONG_TIMING slots.

    ``families_for_action`` returns the families of the operation realized
    for one control action, or nothing when none is realized.
    """

    families_for = _cached_families(families_for_action)
    plans = []
    for threat in threats:
        parts = threat.ica_slot_id.split(":")
        slot_type = parts[2] if len(parts) >= 3 else ""
        plans.append(_single_candidate_plan(slot_type, parts, families_for))
    return FamilyPlan(tuple(threats), tuple(plans))


def _cached_families(
    families_for_action: Callable[[str], Sequence[ConditionFamily]],
) -> Callable[[str], tuple[ConditionFamily, ...]]:
    """Ask for each control action's families at most once."""
    cache: dict[str, tuple[ConditionFamily, ...]] = {}

    def families_for(action_id: str) -> tuple[ConditionFamily, ...]:
        if action_id not in cache:
            cache[action_id] = tuple(families_for_action(action_id))
        return cache[action_id]

    return families_for


def _single_candidate_plan(
    slot_type: str,
    parts: list[str],
    families_for: Callable[[str], tuple[ConditionFamily, ...]],
) -> CandidateFamilyPlan:
    """Return the plan of a threat that keeps exactly one candidate."""
    if slot_type != PRIOR_READ_SLOT_TYPE:
        return CandidateFamilyPlan()
    prior = families_for(parts[1])
    if not prior:
        return CandidateFamilyPlan()
    return CandidateFamilyPlan(prior[0], tuple(prior[1:]), TIMING_CHOICE)


def family_honoured(
    family: ConditionFamily, condition: DiscriminatingCondition | None
) -> HonouredStatus:
    """Report whether a published condition follows its family hint.

    This is a diagnostic only; it never rejects a condition.
    """

    if condition is None:
        return "no_condition"
    if _cites_family(family, condition):
        return "honoured"
    if not isinstance(condition.record_selection, ObservedRecordSelection):
        return "declined"
    return "not_honoured"


def family_prompt_view(family: ConditionFamily | None) -> dict[str, object] | None:
    """Return the exact family facts the Stage 5 prompt renders."""

    if family is None:
        return None
    return {
        "kind": family.kind,
        "operation": family.operation,
        "argument": family.argument,
        "field_paths": list(family.field_paths),
        "candidates": [
            {
                "value": item.value,
                "record_paths": list(item.record_paths[:_PROMPT_PATHS_PER_VALUE]),
                "more": max(0, len(item.record_paths) - _PROMPT_PATHS_PER_VALUE),
            }
            for item in family.candidates
        ],
        "prior_operation": family.prior_operation,
        "same_argument": family.same_argument,
        "session_path": family.session_path,
        "record_argument": family.record_argument,
    }


# --- argument binding -------------------------------------------------------


def _schema_properties(operation: TargetOperationObservation) -> Mapping[str, Any]:
    properties = operation.input_schema.get("properties")
    return properties if isinstance(properties, Mapping) else {}


def _schema_types(schema: object) -> frozenset[str]:
    """Return the JSON types an argument schema admits (empty when untyped)."""

    if not isinstance(schema, Mapping):
        return frozenset()
    declared = schema.get("type")
    types: set[str] = set()
    if isinstance(declared, str):
        types.add(declared)
    elif isinstance(declared, (list, tuple)):
        types.update(item for item in declared if isinstance(item, str))
    for key in ("anyOf", "oneOf"):
        options = schema.get(key)
        if isinstance(options, (list, tuple)):
            for option in options:
                types.update(_schema_types(option))
    types.discard("null")
    return frozenset(types)


def _is_key_argument(schema: object) -> bool:
    types = _schema_types(schema)
    return not types or bool(types & _KEY_TYPES)


def _bind_arguments(
    operation: TargetOperationObservation, state: StateIndex
) -> tuple[_Binding, ...]:
    return tuple(
        binding
        for argument, schema in sorted(_schema_properties(operation).items())
        if _is_key_argument(schema)
        for binding in _bind_argument(argument, state)
    )


def _linked_collections(argument: str, state: StateIndex) -> list[str]:
    return sorted(
        {
            target
            for (_collection, field_name), targets in state.links.items()
            if field_name == argument
            for target in targets
        }
    )


def _holder_collections(argument: str, state: StateIndex) -> list[str]:
    return sorted(
        name
        for name, keyed in state.records.items()
        if any(isinstance(record.get(argument), str) for record in keyed.values())
    )


def _bind_argument(argument: str, state: StateIndex) -> list[_Binding]:
    linked = _linked_collections(argument, state)
    if len(linked) == 1:
        return [_Binding(argument, "field_name", linked[0])]
    if linked:
        return []
    holders = _holder_collections(argument, state)
    if holders:
        return [_Binding(argument, "field_name", name, argument) for name in holders]
    domain = _prefix_domain(argument, state)
    return [] if domain is None else [_Binding(argument, "inferred_prefix", domain)]


def _prefix_domain(argument: str, state: StateIndex) -> str | None:
    """Return the one key domain whose shared ID prefix fits ``argument``."""

    if not argument.lower().endswith(_ID_SUFFIX):
        return None
    stem = argument[: -len(_ID_SUFFIX)].lower()
    if not stem:
        return None
    matches = []
    for name, keys in state.key_domains.items():
        prefixes = {id_prefix(key) for key in keys}
        if len(prefixes) != 1:
            continue
        (prefix,) = prefixes
        if prefix is not None and (stem.startswith(prefix) or prefix.startswith(stem)):
            matches.append(name)
    return matches[0] if len(matches) == 1 else None


def _prior_read_families(
    operation: TargetOperationObservation,
    bindings: Sequence[_Binding],
    observed_operations: Sequence[TargetOperationObservation],
    state: StateIndex,
    fsm_priors: Mapping[str, Sequence[str]],
    fsm_downstream: Mapping[str, Collection[str]],
) -> list[ConditionFamily]:
    """Prior-call hints: the order the analysis declares, then key-domain readers.

    A key-domain match for a pair the analysis already orders enriches that
    prior with the shared argument instead of repeating it. A reader the
    analysis puts after this operation is never offered as a prior.
    """
    keyed = [binding for binding in bindings if binding.field_name is None]
    downstream = fsm_downstream.get(operation.operation_id, ())
    observed = {item.operation_id for item in observed_operations}
    declared = sorted(
        name
        for name in set(fsm_priors.get(operation.operation_id, ()))
        if name in observed and name != operation.operation_id
    )
    heuristic: list[ConditionFamily] = []
    seen: set[tuple[str, str]] = set()
    for reader in sorted(observed_operations, key=lambda item: item.operation_id):
        if (
            reader.operation_id == operation.operation_id
            or reader.effect not in _READ_EFFECTS
            or reader.state_changing
            or reader.operation_id in downstream
        ):
            continue
        heuristic.extend(_reader_families(operation, reader, keyed, state, seen))
    families = [
        next(
            (family for family in heuristic if family.prior_operation == prior),
            ConditionFamily(
                kind="prior_read",
                operation=operation.operation_id,
                prior_operation=prior,
            ),
        )
        for prior in declared
    ]
    families.extend(f for f in heuristic if f.prior_operation not in declared)
    return families


def _reader_families(
    operation: TargetOperationObservation,
    reader: TargetOperationObservation,
    keyed: Sequence[_Binding],
    state: StateIndex,
    seen: set[tuple[str, str]],
) -> list[ConditionFamily]:
    reader_bindings = [
        item for item in _bind_arguments(reader, state) if item.field_name is None
    ]
    families: list[ConditionFamily] = []
    for binding, other in itertools.product(keyed, reader_bindings):
        key = (reader.operation_id, binding.argument)
        if other.domain != binding.domain or key in seen:
            continue
        seen.add(key)
        families.append(
            ConditionFamily(
                kind="prior_read",
                operation=operation.operation_id,
                argument=binding.argument,
                argument_role="record_key",
                binding=binding.label,
                collection=binding.domain,
                prior_operation=reader.operation_id,
                same_argument=(
                    binding.argument if other.argument == binding.argument else None
                ),
            )
        )
    return families


def _cites_family(family: ConditionFamily, condition: DiscriminatingCondition) -> bool:
    return any(
        isinstance(comparison, OrderComparison)
        and _order_cites_family(family, comparison)
        for comparison in condition.comparisons
    )


def _order_cites_family(family: ConditionFamily, comparison: OrderComparison) -> bool:
    """Return whether an order comparison names a prior-read family's pair."""
    return (
        comparison.operation == family.operation
        and comparison.requires_prior == family.prior_operation
        and (
            family.same_argument is None
            or comparison.same_argument == family.same_argument
        )
    )


__all__ = [
    "CONDITION_FAMILIES_FILENAME",
    "CONDITION_FAMILIES_SCHEMA_VERSION",
    "TIMING_CHOICE",
    "CandidateFamilyPlan",
    "CitedContextRow",
    "ConditionFamily",
    "ContextVariable",
    "FamilyCandidate",
    "FamilyPlan",
    "ReasonFamilyChoice",
    "derive_condition_families",
    "expand_family_candidates",
    "family_honoured",
    "family_prompt_view",
]
