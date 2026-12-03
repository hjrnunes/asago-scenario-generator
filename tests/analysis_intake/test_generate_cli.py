"""The generate command refuses what it cannot realise, with distinct exit codes."""

from __future__ import annotations

from pathlib import Path

from tests.cli_helpers import PlainCliRunner

from asago_scenario_generator.cli import app

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "analysis_intake"
runner = PlainCliRunner()


def _generate(tmp_path: Path, analysis: Path):
    return runner.invoke(
        app, ["generate", "--analysis", str(analysis), "--output-dir", str(tmp_path)]
    )


def test_help_lists_analysis_and_no_legacy_flag() -> None:
    result = runner.invoke(app, ["generate", "--help"])

    assert result.exit_code == 0
    assert "--analysis" in result.stdout
    assert "--stpa-analysis" not in result.stdout


def test_an_invalid_analysis_exits_2(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")

    result = _generate(tmp_path / "out", bad)

    assert result.exit_code == 2


def test_a_degraded_analysis_is_refused_with_exit_3(tmp_path: Path) -> None:
    result = _generate(tmp_path, FIXTURES / "klarna-degraded.v2.json.gz")

    assert result.exit_code == 3
    assert (tmp_path / "test-work-ledger.json").is_file()
    assert not list((tmp_path / "scenarios").glob("*.yaml"))


def test_a_blocked_handoff_is_refused_with_exit_3(tmp_path: Path) -> None:
    result = _generate(tmp_path, FIXTURES / "payments-tools.v2.json.gz")

    assert result.exit_code == 3
    assert (tmp_path / "test-work-ledger.json").is_file()


def test_nothing_to_realise_exits_4(tmp_path: Path, monkeypatch) -> None:
    from asago_scenario_generator.pipeline import generate as driver

    def nothing(inputs, llm_client=None):
        return driver.GenerateResult(
            Path(inputs.output_dir),
            Path(inputs.output_dir) / "test-work-ledger.json",
            driver.NOTHING_TO_REALISE,
            counts={"deferred": 3},
        )

    monkeypatch.setattr(driver, "run_generation", nothing)

    result = _generate(tmp_path, FIXTURES / "payments-sparse.v2.json.gz")

    assert result.exit_code == 4
