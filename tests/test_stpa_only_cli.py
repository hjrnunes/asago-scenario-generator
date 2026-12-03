"""Public CLI contract for the STPA-only execution cutover."""

from __future__ import annotations

import pytest
from tests.cli_helpers import PlainCliRunner

from asago_scenario_generator.cli import _VERSION, app

runner = PlainCliRunner()


def test_bare_invocation_prints_version_banner() -> None:
    result = runner.invoke(app, [])

    assert result.exit_code == 0
    assert (
        f"asago-scenario-generator v{_VERSION} — use --help for commands"
        in result.stdout
    )


def test_root_help_exposes_one_product_command() -> None:
    result = runner.invoke(app, ["--help"])

    assert result.exit_code == 0
    assert "generate" in result.stdout
    assert "stpa-run" not in result.stdout
    assert "synthesis-run" not in result.stdout


@pytest.mark.parametrize(
    "command",
    [
        "run",
        "resume",
        "synthesis-run",
        "report",
        "eval",
        "stpa-run",
        "stpa-report",
        "validate-stpa-projection",
        "validate-stpa-execution-bundle",
    ],
)
def test_retired_execution_command_is_absent(command: str) -> None:
    result = runner.invoke(app, [command, "--help"])

    assert result.exit_code != 0
    assert "No such command" in result.output


def test_generate_takes_a_stpa_analysis_and_replay_options() -> None:
    result = runner.invoke(app, ["generate", "--help"])

    assert result.exit_code == 0
    for option in (
        "--analysis",
        "--output-dir",
        "--target-profile",
        "--target-observations",
        "--max-workers",
        "--replay-calls",
        "--max-live-requests",
    ):
        assert option in result.stdout


@pytest.mark.parametrize(
    "option",
    [
        "--stpa-analysis",
        "--use-case",
        "--risk-extraction",
        "--qualification-facts",
        "--sssom",
        "--loss-analysis",
        "--taxonomy-inputs",
        "--cross-taxonomy",
        "--capability-profile",
        "--temperature",
        "--max-batch-size",
        "--resume",
        "--sp1-profile",
        "--sp2-profile",
        "--sp3-profile",
        "--basis",
        "--requested-environment-basis",
    ],
)
def test_generate_rejects_a_retired_option(option: str) -> None:
    result = runner.invoke(app, ["generate", option, "value"])

    assert result.exit_code != 0
    assert "No such option" in result.output
