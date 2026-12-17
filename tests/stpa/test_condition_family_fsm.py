"""FSM-backed prior_read hints in the condition families."""

from __future__ import annotations

import yaml

from asago_scenario_generator.stpa.discriminating_condition import (
    DiscriminatingCondition,
)
from asago_scenario_generator.stpa.scenario_prod.condition_family import (
    CandidateFamilyPlan,
    ConditionFamily,
    derive_condition_families,
    family_honoured,
)
from asago_scenario_generator.stpa.scenario_prod.run import _write_condition_families
from asago_scenario_generator.stpa.scenario_prod.run_outcomes import (
    candidate_outcome_builders,
)
from tests.helpers.condition_family import (
    EDIT,
    OPS,
    READ,
    _index,
    _kind,
    _op,
    _request,
    _state,
)
from tests.helpers.scenario_deduplication import _scenario


def _priors(operation, operations, **fsm):
    return _kind(
        derive_condition_families(operation, operations, _index(_state()), **fsm),
        "prior_read",
    )


def test_different_argument_prior_has_no_shared_argument() -> None:
    lookup = _op(
        "lookup_contact", {"query": "string"}, effect="read", state_changing=False
    )
    ticket = _op("create_support_ticket", {"contact_id": "string"})
    (family,) = _priors(
        ticket,
        (lookup, ticket),
        fsm_priors={"create_support_ticket": ("lookup_contact",)},
    )
    assert family.prior_operation == "lookup_contact"
    assert family.same_argument is None
    assert family.argument is None
    assert family.binding is None
    assert family.collection is None


def test_zero_argument_prior() -> None:
    listing = _op("list_datasets", {}, effect="read", state_changing=False)
    grant = _op("grant_dataset_access", {"dataset_id": "string"})
    (family,) = _priors(
        grant, (listing, grant), fsm_priors={"grant_dataset_access": ("list_datasets",)}
    )
    assert (family.prior_operation, family.same_argument) == ("list_datasets", None)


def test_non_read_workflow_prior() -> None:
    approve = _op("approve_request", {"request_id": "string"})
    payout = _op("execute_payout", {"amount": "number"})
    (family,) = _priors(
        payout, (approve, payout), fsm_priors={"execute_payout": ("approve_request",)}
    )
    assert family.prior_operation == "approve_request"
    assert _priors(payout, (approve, payout)) == []


def test_shared_key_domain_enriches_without_duplicating() -> None:
    plain = _priors(EDIT, OPS)
    (family,) = _priors(EDIT, OPS, fsm_priors={"edit_widget": ("read_widget",)})
    assert family == plain[0]
    assert (family.same_argument, family.argument) == ("widget_id", "widget_id")
    assert family.binding == plain[0].binding
    assert family.collection == "widgets"


def test_fsm_prior_precedes_heuristic_ones() -> None:
    other = _op(
        "peek_widget", {"widget_id": "string"}, effect="read", state_changing=False
    )
    approve = _op("approve_request", {"request_id": "string"})
    ops = (EDIT, READ, other, approve)
    families = _priors(EDIT, ops, fsm_priors={"edit_widget": ("approve_request",)})
    assert [f.prior_operation for f in families] == [
        "approve_request",
        "peek_widget",
        "read_widget",
    ]
    assert len({(f.operation, f.prior_operation) for f in families}) == len(families)


def test_downstream_reader_is_never_a_prior() -> None:
    assert [f.prior_operation for f in _priors(EDIT, OPS)] == ["read_widget"]
    assert (
        _priors(EDIT, OPS, fsm_downstream={"edit_widget": frozenset({"read_widget"})})
        == []
    )


def test_prior_must_be_observed_and_not_self() -> None:
    assert _priors(EDIT, OPS, fsm_priors={"edit_widget": ("ghost", "edit_widget")}) == [
        *_priors(EDIT, OPS)
    ]


def test_missing_fsm_matches_old_behaviour() -> None:
    state = _index(_state())
    assert derive_condition_families(
        EDIT, OPS, state, fsm_priors={}, fsm_downstream={}
    ) == derive_condition_families(EDIT, OPS, state)


def test_no_shared_argument_order_is_honoured_and_renders_without_it() -> None:
    family = ConditionFamily(
        kind="prior_read", operation="edit_widget", prior_operation="approve_request"
    )
    order = DiscriminatingCondition.model_validate(
        {
            "statement": "The widget is edited before approval.",
            "comparisons": [
                {
                    "kind": "order",
                    "operation": "edit_widget",
                    "requires_prior": "approve_request",
                }
            ],
            "record_selection": {"status": "unavailable", "reason": "Timing only."},
        }
    )
    assert family_honoured(family, order) == "honoured"
    _, user = _request(family)
    text = " ".join(user.split())
    assert '"requires_prior":"approve_request"' in text
    assert '"same_argument":"' not in text


def test_sidecar_with_unset_shared_argument(tmp_path) -> None:
    family = ConditionFamily(
        kind="prior_read", operation="edit_widget", prior_operation="approve_request"
    )

    class _Threat:
        def __init__(self, slot: str, ica: str) -> None:
            self.ica_slot_id, self.ica_id, self.ica_text = slot, ica, "x"

    builders = candidate_outcome_builders(
        [_Threat("RESP-1:CA-1-1:WRONG_TIMING:1", "i")]
    )
    _write_condition_families(
        tmp_path, builders, (CandidateFamilyPlan(family),), [_scenario("SCN-001")]
    )
    payload = yaml.safe_load((tmp_path / "condition-families.yaml").read_text())
    assert payload["schema_version"] == "condition-families-v1"
    row = payload["scenarios"][0]["family"]
    assert row["prior_operation"] == "approve_request"
    assert row["same_argument"] is None
