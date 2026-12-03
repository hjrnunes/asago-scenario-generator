"""Acceptance of scanner profiles at the product CLI boundary."""

from __future__ import annotations

import builtins
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from helpers.cli_helpers import PlainCliRunner

from asago_scenario_generator.cli import app


_ROOT = Path(__file__).parents[3]
_PROFILE = (
    _ROOT
    / "data"
    / "contracts"
    / "target-profile"
    / "target-profile-v1"
    / "valid"
    / "minimal.json"
)


_ANALYSIS = (
    _ROOT / "tests" / "fixtures" / "analysis_intake" / "payments-sparse.v2.json.gz"
)


def _result(output_dir: Path) -> SimpleNamespace:
    return SimpleNamespace(
        output_dir=output_dir,
        ledger_path=output_dir / "test-work-ledger.json",
        run_status="published",
        counts={},
        published_scenario_ids=[],
        stage_errors=[],
        refusal=None,
    )


def test_product_run_loads_scanner_profile_without_mcp_transport(
    tmp_path: Path,
) -> None:
    """A persisted profile is strict-loaded without rescanning or MCP imports."""
    output_dir = tmp_path / "run"
    captured: dict[str, object] = {}

    def fake_run(inputs, llm_client=None):  # type: ignore[no-untyped-def]
        captured["inputs"] = inputs
        return _result(output_dir)

    real_import = builtins.__import__

    def reject_mcp_transport(name, *args, **kwargs):  # type: ignore[no-untyped-def]
        if name == "mcp" or name.startswith("asago_target_discovery.transport"):
            raise AssertionError("product run must not import MCP transport")
        return real_import(name, *args, **kwargs)

    with (
        patch(
            "asago_scenario_generator.pipeline.generate.run_generation",
            side_effect=fake_run,
        ),
        patch("builtins.__import__", side_effect=reject_mcp_transport),
    ):
        result = PlainCliRunner().invoke(
            app,
            [
                "generate",
                "--analysis",
                str(_ANALYSIS),
                "--output-dir",
                str(output_dir),
                "--target-profile",
                str(_PROFILE),
            ],
        )

    assert result.exit_code == 0, result.output
    inputs = captured["inputs"]
    profile = inputs.execution_target_profile
    assert profile.target_id == "fixture-target"
    assert profile.source_protocol.value == "mcp"
    assert profile.inventory_authority.value == "observed"
    assert profile.semantic_authority.value == "inferred"
