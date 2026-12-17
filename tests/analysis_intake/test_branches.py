from __future__ import annotations

from asago_scenario_generator.analysis_intake.branches import expand_scenario
from asago_scenario_generator.analysis_intake.snapshot import Index


def test_alternatives_make_one_branch_each(sparse_index: Index) -> None:
    scenario = sparse_index.loss_scenarios["LS-1"]
    assert scenario["requires"] == ["FAC-3"]
    assert scenario["alternatives"] == [["FAC-1"], ["FAC-2"]]
    branches = expand_scenario(sparse_index, "LS-1")
    assert [b.branch_id for b in branches] == ["LS-1#1", "LS-1#2"]
    assert [b.factor_ids for b in branches] == [("FAC-3", "FAC-1"), ("FAC-3", "FAC-2")]


def test_no_alternatives_is_one_branch_of_requires(sparse_index: Index) -> None:
    (branch,) = expand_scenario(sparse_index, "LS-12")
    assert branch.factor_ids == tuple(sparse_index.loss_scenarios["LS-12"]["requires"])


def test_tested_risks_are_the_union_of_tests(sparse_index: Index) -> None:
    for branch in expand_scenario(sparse_index, "LS-1"):
        expected = sorted(
            {
                risk
                for factor in branch.factor_ids
                for risk in sparse_index.factor_risks[factor]["tests"]
            }
        )
        assert list(branch.tested_risks) == expected


def test_motivated_only_risks_are_not_tested(sparse_index: Index) -> None:
    (branch,) = expand_scenario(sparse_index, "LS-12")
    motivated = {
        risk
        for factor in branch.factor_ids
        for risk in sparse_index.factor_risks[factor]["motivated_only"]
    }
    assert not motivated & set(branch.tested_risks)


def test_empty_tested_risks_is_accepted(sparse: dict) -> None:
    for row in sparse["causal_factor_risks"]:
        row["tests"] = []
    index = Index(sparse)
    for branch in expand_scenario(index, "LS-1"):
        assert branch.tested_risks == ()
