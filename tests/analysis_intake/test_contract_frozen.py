"""The handoff contract and its ownership rules are not part of this change."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
# SHA-256 of each file as committed before the analysis intake replaced the
# legacy implementation.
FROZEN = {
    "data/contracts/scenario-handoff/scenario-handoff-v1/schema.json": (
        "3b61a91b019c11b265d450b56789b3087455102000645b8004744564d649ed42"
    ),
    "data/contracts/scenario-handoff/scenario-handoff-v1/spec.json": (
        "2c2e1fb641bdc85e1551fbb6d3c08cb1c0abc6c3734b9016f45e35b9dad224f8"
    ),
    "data/contracts/scenario-handoff/ownership-rules.json": (
        "d1c57c1298fc4eacf098508cf8294b95366a36041719bd4ebf906fb7f9e4742d"
    ),
    "packages/asago-contracts-core/src/asago_contracts_core/data/"
    "scenario-handoff/ownership-rules.json": (
        "d1c57c1298fc4eacf098508cf8294b95366a36041719bd4ebf906fb7f9e4742d"
    ),
}


@pytest.mark.parametrize("relative", sorted(FROZEN))
def test_contract_file_is_byte_identical(relative: str) -> None:
    digest = hashlib.sha256((ROOT / relative).read_bytes()).hexdigest()
    assert digest == FROZEN[relative]
