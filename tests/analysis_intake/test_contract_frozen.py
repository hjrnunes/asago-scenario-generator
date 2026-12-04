"""The handoff contract and its ownership rules change only deliberately.

The schema and spec pins moved once, when the tool-call condition the handoff
embeds gained the `called` comparison.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
# SHA-256 of each file as committed before the analysis intake replaced the
# legacy implementation.
FROZEN = {
    "data/contracts/scenario-handoff/scenario-handoff-v1/schema.json": (
        "4303079a05ad3bff2ea0e249bb9be05ca40d4c00242e1d4e5823023c02ef5984"
    ),
    "data/contracts/scenario-handoff/scenario-handoff-v1/spec.json": (
        "8fe824cfca10cfe5f28b259b2fe7570f0240feedae38a2d57a257af083a0c503"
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
