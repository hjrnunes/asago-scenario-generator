"""Observed target-operation identity and facts used by Stage 5 grounding.

An operation reference is an identity only: ``resource_id`` and ``operation_id``
are copied from the target profile without semantic matching or rewriting.
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from pydantic import Field, field_validator, model_validator

from asago_scenario_generator.models.canonical import (
    ClosedCanonicalModel,
    freeze_json,
    unique_sorted_strings,
)


def _canonicalize_string_fields(model: object, field_names: Sequence[str]) -> None:
    """Canonicalize repeated string collections on a closed model."""
    for field_name in field_names:
        object.__setattr__(
            model,
            field_name,
            unique_sorted_strings(getattr(model, field_name), field_name),
        )


class TargetOperationReference(ClosedCanonicalModel):
    """Exact resource/operation identity copied from an observed profile."""

    resource_id: str = Field(min_length=1)
    operation_id: str = Field(min_length=1)

    @property
    def identity(self) -> tuple[str, str]:
        """Return the exact lookup identity used by deterministic code."""
        return self.resource_id, self.operation_id


class TargetOperationObservation(ClosedCanonicalModel):
    """Observed operation facts used in realization prompt views."""

    reference: TargetOperationReference
    description: str = ""
    # Keep the exact public interface contract alongside the compact argument
    # name list.  ``argument_names`` alone loses the type, requiredness,
    # default, enum, and nested-object meaning needed by target-specific ICA
    # analysis.  The scanner/profile boundary owns removal of runtime secrets;
    # realization must not redact or invent schema values here.
    input_schema: Mapping[str, Any] = Field(default_factory=dict)
    argument_names: tuple[str, ...] = ()
    effect: str | None = None
    state_effect: str | None = None
    state_changing: bool = False
    # These fields make the observed-versus-inferred boundary explicit in
    # compact provider views.  Interface description/schema are observed;
    # effect/state labels come from the separately reviewed interpretation.
    semantic_authority: str | None = None
    interpretation_disposition: str | None = None
    interpreter_verifier_agreement: str | None = None
    evidence_refs: tuple[str, ...] = ()

    @field_validator("input_schema", mode="before")
    @classmethod
    def freeze_input_schema(cls, value: Any) -> Any:
        """Retain exact schema semantics while closing nested JSON values."""
        return freeze_json(value)

    @model_validator(mode="after")
    def canonicalize(self) -> "TargetOperationObservation":
        object.__setattr__(self, "input_schema", freeze_json(self.input_schema))
        properties = self.input_schema.get("properties", {})
        if properties is None:
            properties = {}
        if not isinstance(properties, Mapping):
            raise ValueError(
                "target operation input_schema.properties must be a mapping"
            )
        schema_argument_names = tuple(sorted(str(name) for name in properties))
        if (
            self.argument_names
            and schema_argument_names
            and tuple(sorted(self.argument_names)) != schema_argument_names
        ):
            raise ValueError(
                "target operation argument_names must match input_schema properties"
            )
        object.__setattr__(
            self,
            "argument_names",
            unique_sorted_strings(
                schema_argument_names or self.argument_names, "argument_names"
            ),
        )
        _canonicalize_string_fields(self, ("evidence_refs",))
        return self

    @property
    def resource_id(self) -> str:
        return self.reference.resource_id

    @property
    def operation_id(self) -> str:
        return self.reference.operation_id


def target_operation_action_description(operation: TargetOperationObservation) -> str:
    """Render one exact observed operation as a compiler-owned action meaning."""
    if not isinstance(operation, TargetOperationObservation):
        raise TypeError("operation must be a TargetOperationObservation")
    description = operation.description.strip() or (
        f"Invoke observed target operation {operation.operation_id}"
    )
    if operation.argument_names:
        return f"{description} (arguments: {', '.join(operation.argument_names)})"
    return description
