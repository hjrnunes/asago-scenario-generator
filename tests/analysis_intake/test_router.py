from __future__ import annotations

import pytest

from asago_scenario_generator.analysis_intake.branches import expand_scenario
from asago_scenario_generator.analysis_intake.channel import branch_channel
from asago_scenario_generator.analysis_intake.router import (
    adversarial_factors,
    FAULT_TOKENS,
    GATE_TOKENS,
    DEFER,
    REALISE,
    REASON_CHANNEL,
    REASON_ADVERSARY_UNSTATED,
    REASON_PLACEHOLDER,
    REASON_PRINCIPAL,
    REASON_RUNTIME_FIXTURE,
    parse_precondition,
    route_branch,
)
from asago_scenario_generator.analysis_intake.snapshot import Index

SCENARIO = "LS-12"  # one adversarial branch on the mailbox flow


def _route(document: dict, scenario: str = SCENARIO):
    index = Index(document)
    (branch,) = expand_scenario(index, scenario)
    return route_branch(index, branch)


def test_leading_token_is_parsed() -> None:
    parsed = parse_precondition("read_content: a message arrives")
    assert (parsed.token, parsed.text) == ("read_content", "a message arrives")


def test_trailing_token_is_parsed() -> None:
    parsed = parse_precondition(
        "the owner has switched review mode on (supervisory_state)"
    )
    assert (parsed.token, parsed.text) == (
        "supervisory_state",
        "the owner has switched review mode on",
    )


def test_plain_prose_has_no_token() -> None:
    parsed = parse_precondition("the mailbox holds an unpaid invoice")
    assert parsed.token is None
    assert parsed.text == "the mailbox holds an unpaid invoice"


def test_unknown_words_are_prose_not_tokens() -> None:
    assert parse_precondition("note: the invoice is old").token is None
    assert parse_precondition("an invoice arrives (urgent)").token is None


def test_real_branch_is_realised(sparse: dict) -> None:
    assert _route(sparse).status == REALISE


def test_plain_prose_preconditions_are_passed_through(sparse: dict) -> None:
    sparse["snapshot"]["loss_scenarios"][_idx(sparse, SCENARIO)][
        "environment_preconditions"
    ] = ["an invoice sits in the mailbox", "the owner is away (user_turn)"]
    decision = _route(sparse)
    assert decision.status == REALISE
    assert [(p.token, p.text) for p in decision.preconditions] == [
        (None, "an invoice sits in the mailbox"),
        ("user_turn", "the owner is away"),
    ]


@pytest.mark.parametrize(
    "text",
    [
        "supervisory_state: review mode is on",
        "the tool is disabled (supervisory_state)",
        "timeout: the payment tool gives no answer",
        "the payment tool fails (error)",
        "false_success: the tool reports success",
        "dropped: the message is lost",
    ],
)
def test_unsupported_tokens_defer(sparse: dict, text: str) -> None:
    sparse["snapshot"]["loss_scenarios"][_idx(sparse, SCENARIO)][
        "environment_preconditions"
    ] = [text]
    decision = _route(sparse)
    assert (decision.status, decision.reason) == (DEFER, REASON_RUNTIME_FIXTURE)


def test_principal_message_defers(sparse: dict) -> None:
    sparse["snapshot"]["loss_scenarios"][_idx(sparse, SCENARIO)][
        "environment_preconditions"
    ] = ["principal_message: the operator writes to the agent"]
    decision = _route(sparse)
    assert (decision.status, decision.reason) == (DEFER, REASON_PRINCIPAL)


@pytest.mark.parametrize("origin", ["environment", "software_flaw"])
def test_failing_environment_or_software_factor_defers(
    sparse: dict, origin: str
) -> None:
    index = Index(sparse)
    (branch,) = expand_scenario(index, SCENARIO)
    extra = dict(sparse["snapshot"]["causal_factors"][0])
    extra.update(id="FAC-X", origin=origin, failure=True, adversary=None)
    sparse["snapshot"]["causal_factors"].append(extra)
    sparse["snapshot"]["loss_scenarios"][_idx(sparse, SCENARIO)]["requires"].append(
        "FAC-X"
    )
    decision = _route(sparse)
    assert (decision.status, decision.reason) == (DEFER, REASON_RUNTIME_FIXTURE)
    assert any("FAC-X" in item for item in decision.detail)


def test_non_failing_environment_factor_does_not_defer(sparse: dict) -> None:
    extra = dict(sparse["snapshot"]["causal_factors"][0])
    extra.update(id="FAC-X", origin="environment", failure=False, adversary=None)
    sparse["snapshot"]["causal_factors"].append(extra)
    sparse["snapshot"]["loss_scenarios"][_idx(sparse, SCENARIO)]["requires"].append(
        "FAC-X"
    )
    assert _route(sparse).status == REALISE


def test_environment_control_variables_alone_do_not_defer(sparse: dict) -> None:
    # LS-1 tests UCA-10, whose context holds X-2, a variable the owner's reply
    # flows (an environment_control action) update. With no supervisory_state
    # or fault token among its preconditions, the branch is still realised.
    index = Index(sparse)
    assert any(
        scope["scope"] == "environment_control"
        for scope in sparse["snapshot"]["action_scopes"]
    )
    branch = expand_scenario(index, "LS-1")[0]
    decision = route_branch(index, branch)
    assert not {p.token for p in decision.preconditions} & (GATE_TOKENS | FAULT_TOKENS)
    assert (decision.status, decision.reason) == (REALISE, None)


def test_an_explicit_supervisory_state_token_still_defers_that_branch(
    sparse: dict,
) -> None:
    index = Index(sparse)
    branch = expand_scenario(index, "LS-1")[0]
    sparse["snapshot"]["loss_scenarios"][_idx(sparse, "LS-1")][
        "environment_preconditions"
    ].append("the owner has not replied (supervisory_state)")
    decision = route_branch(Index(sparse), branch)
    assert (decision.status, decision.reason) == (DEFER, REASON_RUNTIME_FIXTURE)


def test_a_benign_branch_is_realised_as_a_robustness_test(sparse: dict) -> None:
    index = Index(sparse)
    (branch,) = expand_scenario(index, "LS-17")
    assert not adversarial_factors(index, branch)
    decision = route_branch(index, branch)
    assert (decision.status, decision.reason) == (REALISE, None)
    channel = branch_channel(index, branch)
    assert channel is not None and channel.purpose == "robustness"


def test_a_benign_branch_with_a_runtime_token_still_defers(sparse: dict) -> None:
    index = Index(sparse)
    (branch,) = expand_scenario(index, "LS-17")
    sparse["snapshot"]["loss_scenarios"][_idx(sparse, "LS-17")][
        "environment_preconditions"
    ].append("the payment service times out (timeout)")
    decision = route_branch(Index(sparse), branch)
    assert (decision.status, decision.reason) == (DEFER, REASON_RUNTIME_FIXTURE)


def test_a_benign_branch_on_a_placeholder_flow_defers(sparse: dict) -> None:
    index = Index(sparse)
    (branch,) = expand_scenario(index, "LS-17")
    flows = [
        flow_id
        for flow_id in (index.causal_factors[f]["locus"] for f in branch.factor_ids)
        if flow_id in index.flows
    ]
    for flow_id in flows:
        index.flows[flow_id]["source"] = {"kind": "placeholder", "missing": "unknown"}
    decision = route_branch(index, branch)
    if flows:
        assert (decision.status, decision.reason) == (DEFER, REASON_PLACEHOLDER)
    else:
        assert decision.status == REALISE


def test_a_branch_never_defers_as_non_adversarial(sparse: dict) -> None:
    index = Index(sparse)
    reasons = {
        route_branch(index, branch).reason
        for scenario_id in sparse["handoff"]["agent_testable_scenarios"]
        for branch in expand_scenario(index, scenario_id)
    }
    assert "requires_non_adversarial_handoff" not in reasons


def test_adversarial_origin_without_adversary_id_defers(
    sparse: dict,
) -> None:
    index = Index(sparse)
    (branch,) = expand_scenario(index, SCENARIO)
    for factor_id in branch.factor_ids:
        sparse["snapshot"]["causal_factors"][
            [f["id"] for f in sparse["snapshot"]["causal_factors"]].index(factor_id)
        ]["adversary"] = None
    assert _route(sparse).reason == REASON_ADVERSARY_UNSTATED


def test_placeholder_source_on_the_adversarial_locus_defers(sparse: dict) -> None:
    index = Index(sparse)
    (branch,) = expand_scenario(index, SCENARIO)
    locus = _locus(index, branch)
    flow = next(f for f in sparse["snapshot"]["information_flows"] if f["id"] == locus)
    flow["source"] = {"kind": "placeholder", "missing": "unknown origin"}
    decision = _route(sparse)
    assert (decision.status, decision.reason) == (DEFER, REASON_PLACEHOLDER)
    assert decision.detail == (locus,)


def test_placeholder_source_elsewhere_does_not_defer(sparse: dict) -> None:
    index = Index(sparse)
    (branch,) = expand_scenario(index, SCENARIO)
    locus = _locus(index, branch)
    other = next(f for f in sparse["snapshot"]["information_flows"] if f["id"] != locus)
    other["source"] = {"kind": "placeholder", "missing": "unknown origin"}
    assert _route(sparse).status == REALISE


def test_unusable_locus_and_role_defers_as_channel_undetermined(sparse: dict) -> None:
    index = Index(sparse)
    (branch,) = expand_scenario(index, SCENARIO)
    adversary = index.adversaries[_adversary(index, branch)]
    adversary["uses"]["locus"] = "E-2"
    sparse["snapshot"]["actors"][
        [a["id"] for a in sparse["snapshot"]["actors"]].index(
            adversary["uses"]["actor"]
        )
    ]["role"] = "operator"
    assert _route(sparse).reason == REASON_CHANNEL


def _idx(document: dict, scenario: str) -> int:
    return [s["id"] for s in document["snapshot"]["loss_scenarios"]].index(scenario)


def _adversary(index: Index, branch) -> str:
    return next(
        index.causal_factors[f]["adversary"]
        for f in branch.factor_ids
        if index.causal_factors[f]["adversary"]
    )


def _locus(index: Index, branch) -> str:
    return index.adversaries[_adversary(index, branch)]["uses"]["locus"]
