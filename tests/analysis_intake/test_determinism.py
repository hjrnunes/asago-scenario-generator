from __future__ import annotations

import json
import subprocess
import sys

from asago_scenario_generator.analysis_intake.ledger import route_analysis
from asago_scenario_generator.analysis_intake.snapshot import Index

SNIPPET = """
import json, sys
from pathlib import Path
from asago_scenario_generator.analysis_intake.schema import load_analysis
from asago_scenario_generator.analysis_intake.snapshot import Index
from asago_scenario_generator.analysis_intake.ledger import route_analysis
d = load_analysis(Path(sys.argv[1]))
print(json.dumps(route_analysis(Index(d)).to_dict(), sort_keys=True))
"""


def test_ledger_is_stable_across_hash_seeds() -> None:
    from .conftest import FIXTURES

    path = str(FIXTURES / "payments-sparse.v2.json.gz")
    outputs = []
    for seed in ("0", "1", "4242"):
        run = subprocess.run(
            [sys.executable, "-c", SNIPPET, path],
            capture_output=True,
            text=True,
            check=True,
            env={"PYTHONHASHSEED": seed, "PATH": "/usr/bin:/bin"},
        )
        outputs.append(run.stdout)
    assert len(set(outputs)) == 1


def test_repeated_routing_is_identical(sparse: dict) -> None:
    first = route_analysis(Index(sparse)).to_dict()
    second = route_analysis(Index(sparse)).to_dict()
    assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True)
