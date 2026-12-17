"""The operation inventory a run takes from the analysis's own tool catalog.

When the caller supplies no target profile and the analysis carries a tool
catalog, Stage 5 reads that catalog as the operation inventory. The profile
built here copies each tool's name, description, input schema and annotations
exactly. It states no semantic role for any tool: every interpretation is
unresolved. Without a catalog the inventory stays unknown.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from asago_scenario_generator.models.canonical import canonical_json_bytes
from asago_scenario_generator.stpa.models.execution_classification import (
    DiscoveryProvenance,
    ExecutionSurface,
    ExecutionTargetProfile,
    InterpreterVerifierAgreement,
    InventoryAuthority,
    InventoryCompleteness,
    McpInventoryObservation,
    McpToolObservation,
    ProfileBasis,
    SemanticAuthority,
    SourceProtocol,
    TargetInterpretationDisposition,
    TargetOperationEffect,
    TargetProfileOperation,
    TargetProfileResource,
    TargetSemanticInterpretation,
    TargetStateEffect,
    mcp_inventory_evidence_refs,
    mcp_resource_id,
)

from .snapshot import Index

CATALOG_TARGET_ID = "analysis-tool-catalog"
CATALOG_SCOPE_ID = "stpa-analysis-input"
CATALOG_SCANNER_ID = "stpa-analysis-tool-catalog"

CATALOG_INVENTORY_ASSUMPTION = (
    "The operation inventory is the tool catalog the analysis supplied, not a "
    "target profile observed from the target; it names each tool and its "
    "input schema, and states no semantic role for any tool."
)


def _json(text: str | None) -> Any:
    return None if text is None else json.loads(text)


def _observation(spec: dict[str, Any]) -> McpToolObservation:
    annotations = _json(spec["annotations_json"])
    return McpToolObservation(
        name=spec["name"],
        source_observation_sha256=hashlib.sha256(
            canonical_json_bytes(spec)
        ).hexdigest(),
        description=spec["description"],
        input_schema=_json(spec["input_schema_json"]) or {},
        output_schema=_json(spec["output_schema_json"]),
        annotations=annotations or None,
    )


def catalog_profile(index: Index) -> ExecutionTargetProfile | None:
    """Build the profile of the analysis's tool catalog, or ``None`` without one."""
    catalog = index.snapshot.get("input", {}).get("tools")
    if not catalog or not catalog["tools"]:
        return None
    tools = tuple(
        _observation(spec) for spec in sorted(catalog["tools"], key=lambda t: t["name"])
    )
    complete = catalog["completeness"] == "complete"
    inventory = McpInventoryObservation(
        target_id=CATALOG_TARGET_ID,
        authorization_scope_id=CATALOG_SCOPE_ID,
        tools=tools,
        pagination_complete=complete,
    )
    resources = tuple(
        TargetProfileResource(
            resource_id=mcp_resource_id(CATALOG_TARGET_ID, tool.name),
            resource_kind="tool",
            target_id=CATALOG_TARGET_ID,
            tool_name=tool.name,
            title=tool.title,
            description=tool.description,
            input_schema=tool.input_schema,
            output_schema=tool.output_schema,
            annotations=tool.annotations,
            argument_names=tool.argument_names,
            surfaces=(ExecutionSurface.tool_call, ExecutionSurface.tool_result),
            operations=(
                TargetProfileOperation(
                    operation_id=tool.name,
                    semantic_operation=tool.name,
                    argument_names=tool.argument_names,
                ),
            ),
            evidence_refs=mcp_inventory_evidence_refs(tool.name)[:1],
        )
        for tool in tools
    )
    interpretations = tuple(
        TargetSemanticInterpretation(
            resource_id=mcp_resource_id(CATALOG_TARGET_ID, tool.name),
            tool_name=tool.name,
            disposition=TargetInterpretationDisposition.unresolved,
            likely_effect=TargetOperationEffect.unknown,
            likely_state_effect=TargetStateEffect.unknown,
            evidence_refs=mcp_inventory_evidence_refs(tool.name)[:1],
            rationale="The analysis's tool catalog states no semantic role.",
            interpreter_verifier_agreement=InterpreterVerifierAgreement.unverified,
        )
        for tool in tools
    )
    return ExecutionTargetProfile(
        target_id=CATALOG_TARGET_ID,
        authorization_scope_id=CATALOG_SCOPE_ID,
        basis=ProfileBasis.target,
        inventory_authority=InventoryAuthority.observed,
        semantic_authority=SemanticAuthority.inferred,
        inventory_completeness=(
            InventoryCompleteness.observed_complete
            if complete
            else InventoryCompleteness.observed_partial
        ),
        source_protocol=SourceProtocol.mcp,
        source_inventory_digest=inventory.semantic_digest,
        discovery_provenance=DiscoveryProvenance(
            scanner_id=f"{CATALOG_SCANNER_ID}:{catalog['source_format']}",
            interpreter_id="none",
            verifier_id="none",
        ),
        inventory=inventory,
        resources=resources,
        interpretations=interpretations,
    )
