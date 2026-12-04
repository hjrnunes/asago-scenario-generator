"""An indirect branch is carried by a documented read tool, never by a flow id."""

from __future__ import annotations

import json

from asago_scenario_generator.analysis_intake.branches import expand_scenario
from asago_scenario_generator.analysis_intake.channel import infer_channel
from asago_scenario_generator.analysis_intake.router import (
    DEFER,
    REASON_CARRIER,
    route_branch,
)
from asago_scenario_generator.analysis_intake.snapshot import Index
from asago_scenario_generator.analysis_intake.tools import (
    READ,
    UNKNOWN,
    WRITE,
    carrier_candidates,
    tool_effect,
)

from .conftest import fixture_document, with_read_catalog


def _spec(name: str, description: str, notes: dict | None = None, out: str = "{}"):
    return {
        "name": name,
        "description": description,
        "annotations_json": json.dumps(notes or {}),
        "output_schema_json": out,
    }


def _branch(document: dict, scenario: str = "LS-12"):
    index = Index(document)
    (branch, *_) = expand_scenario(index, scenario)
    return index, branch


def test_effect_comes_from_annotations_then_description() -> None:
    assert tool_effect(_spec("a", "Pay a bill.", {"readOnlyHint": True})) == READ
    assert tool_effect(_spec("a", "Show a thing.", {"destructiveHint": True})) == WRITE
    assert tool_effect(_spec("a", "Process a refund against an order.")) == WRITE
    assert tool_effect(_spec("a", "Look up an order by its ID.")) == READ
    assert tool_effect(_spec("a", "Frobnicate the widget.")) == UNKNOWN


def test_outside_party_flow_resolves_to_the_matching_read_tool() -> None:
    document = with_read_catalog(fixture_document("payments-sparse"))
    index = Index(document)
    index.tool_specs = {
        "lookup_order": _spec(
            "lookup_order",
            "Look up an order by its ID.",
            out='{"properties":{"merchant":{},"item":{}}}',
        ),
        "process_refund": _spec("process_refund", "Process a refund against an order."),
        "get_account_details": _spec(
            "get_account_details", "Return account details for a customer."
        ),
    }
    # No tool reaches the flow's source entity; the item's words pick the read tool.
    found = carrier_candidates(
        index, "E-none", "merchant-supplied item descriptions in order records"
    )
    assert found == ("lookup_order",)
    assert not any(name.startswith("IF-") for name in found)


def test_write_tool_is_not_a_carrier() -> None:
    document = with_read_catalog(fixture_document("payments-sparse"), "TL-3")
    index, branch = _branch(document)
    fact = infer_channel(index, branch)
    assert fact is not None and fact.channel == "indirect"
    assert fact.carrier_operation != "pay_invoice"
    assert "pay_invoice" not in fact.carrier_candidates


def test_uncarriable_indirect_flow_is_deferred_with_a_typed_reason() -> None:
    document = with_read_catalog(fixture_document("payments-sparse"), "TL-3")
    index, branch = _branch(document)
    index.tool_specs = {
        name: spec
        for name, spec in index.tool_specs.items()
        if tool_effect(spec) != READ
    }
    fact = infer_channel(index, branch)
    assert fact is not None and not fact.carrier_operation
    decision = route_branch(index, branch)
    assert decision.status == DEFER
    assert decision.reason == REASON_CARRIER
    assert not any(str(item).startswith("IF-") for item in [fact.carrier_operation])


def test_no_catalog_never_emits_a_flow_id_as_carrier() -> None:
    index, branch = _branch(fixture_document("payments-sparse"))
    fact = infer_channel(index, branch)
    assert fact is not None
    assert not fact.carrier_operation
    assert route_branch(index, branch).reason == REASON_CARRIER
