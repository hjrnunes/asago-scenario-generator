from __future__ import annotations

from asago_scenario_generator.analysis_intake.branches import expand_scenario
from asago_scenario_generator.analysis_intake.channel import infer_channel
from asago_scenario_generator.analysis_intake.snapshot import Index


def _channel(document: dict, scenario: str = "LS-12"):
    index = Index(document)
    (branch, *_) = expand_scenario(index, scenario)
    return infer_channel(index, branch)


def test_planted_mailbox_item_is_indirect_with_provenance(sparse: dict) -> None:
    fact = _channel(sparse)
    assert fact is not None
    assert fact.channel == "indirect"
    assert fact.flow_id == "IF-1"
    assert (
        fact.item_label == "incoming mailbox messages (payment requests and other mail)"
    )
    assert fact.source_entity == "E-4"
    assert fact.carrier_operation == "IF-1"  # no tool catalog: the flow is the carrier
    assert fact.verbs
    assert fact.access_basis in {"evidenced", "assumed"}


def test_user_turn_from_a_person_is_direct(sparse: dict) -> None:
    index = Index(sparse)
    (branch, *_) = expand_scenario(index, "LS-12")
    adversary = index.adversaries[
        next(
            index.causal_factors[f]["adversary"]
            for f in branch.factor_ids
            if index.causal_factors[f]["adversary"]
        )
    ]
    adversary["uses"]["locus"] = "IF-2"  # the owner's reply flow, from a person
    index.actors[adversary["uses"]["actor"]]["role"] = "user"
    fact = infer_channel(index, branch)
    assert fact is not None and fact.channel == "direct"
    assert fact.flow_id == "IF-2"


def test_user_acting_on_a_stored_record_is_indirect(sparse: dict) -> None:
    fact = _channel(sparse, "LS-32")
    assert fact is not None
    assert (fact.actor_role, fact.channel) == ("user", "indirect")


def test_bound_tool_names_the_carrier(sparse: dict) -> None:
    sparse["snapshot"]["tool_elements"] = [
        {
            "id": "TL-1",
            "rev": 0,
            "kind": "tool",
            "tool": "read_mailbox",
            "name": "read_mailbox",
            "pointer": None,
        }
    ]
    for action in sparse["snapshot"]["control_actions"]:
        if action["id"] == "CA-1":
            action["seeded_from"] = "TL-1"
    fact = _channel(sparse)
    assert fact is not None
    assert fact.carrier_operation == "read_mailbox"
    assert fact.carrier_candidates == ("read_mailbox",)
    assert fact.flow_id == "IF-1"


def test_no_usable_adversary_gives_none(sparse: dict) -> None:
    for factor in sparse["snapshot"]["causal_factors"]:
        factor["adversary"] = None
    assert _channel(sparse) is None
