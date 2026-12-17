"""CLI adapter: scenario handoffs from one ``stpa-analysis-v1`` document."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import typer

from asago_scenario_generator.cli._app import app
from asago_scenario_generator.cli._shared import (
    _abort,
    _load_payload,
    _validate_file,
)

EXIT_SCHEMA_INVALID = 2
EXIT_ADEQUACY_REFUSED = 3
EXIT_NOTHING_TO_REALISE = 4


@app.command(name="generate")
def generate_cmd(
    analysis: Path = typer.Option(
        ...,
        "--analysis",
        help="Path to a stpa-analysis-v1 document (JSON, or gzip-compressed JSON).",
    ),
    output_dir: Path = typer.Option(..., help="Directory for the run's artifacts."),
    execution_target_profile: Path | None = typer.Option(
        None,
        "--target-profile",
        help=(
            "Optional verified execution target/simulation profile JSON or YAML. "
            "The run publishes its canonical copy as enrichment evidence."
        ),
    ),
    target_observations: Path | None = typer.Option(
        None,
        "--target-observations",
        help=(
            "Optional normalized target runtime-context JSON/YAML containing "
            "state/read observations paired with --target-profile."
        ),
    ),
    runtime_contract: Path | None = typer.Option(
        None,
        "--runtime-contract",
        help=(
            "Optional runtime contract JSON or YAML. Its seed_slots are the only "
            "operations an indirect attack may plant content in; a branch no slot "
            "can carry is deferred."
        ),
    ),
    observation_contract: Path | None = typer.Option(
        None,
        "--observation-contract",
        help=(
            "Target-agnostic observation contract YAML. Standalone callers may "
            "omit it to use the frozen live qualification contract; orchestration "
            "supplies it explicitly."
        ),
    ),
    profile: str | None = typer.Option(None, help="Default model profile name."),
    profiles_file: Path = typer.Option(
        Path("config/model-profiles.yaml"), help="Model profiles YAML file."
    ),
    max_workers: int = typer.Option(1, help="Maximum workers for model adapters."),
    replay_calls: Path | None = typer.Option(
        None,
        "--replay-calls",
        help=(
            "Directory holding a prior run's provider-calls.jsonl. Serve every "
            "model request from that record, matched by request digest, "
            "instead of contacting an endpoint."
        ),
    ),
    replay_fill: bool = typer.Option(
        False,
        "--replay-fill",
        help=(
            "With --replay-calls, serve the requests the record holds and send "
            "the others live through --profile. This run contacts the model "
            "endpoint, so the private live-model approval applies. Requires "
            "--max-live-requests."
        ),
    ),
    live_stage: list[str] | None = typer.Option(
        None,
        "--live-stage",
        help=(
            "Repeatable. Send every request whose identity stage is NAME live "
            "even when the record holds it. Requires --replay-fill."
        ),
    ),
    max_live_requests: int | None = typer.Option(
        None,
        "--max-live-requests",
        min=0,
        help=(
            "Budget of live requests, transport retries included. The request "
            "that would exceed it is not sent and the run ends in an error. "
            "Requires --replay-fill."
        ),
    ),
) -> None:
    """Run the scenario workflow on one analysis.

    A refused analysis (not adequate, or a blocked handoff) exits `3`; a
    document that fails its schema exits `2`; an adequate analysis none of whose
    branches can be realised exits `4`. Each writes `test-work-ledger.json`.
    """
    _validate_file(analysis, "analysis file")
    if profile is not None:
        _validate_file(profiles_file, "model profiles file")
    for path, label in (
        (execution_target_profile, "execution target profile file"),
        (target_observations, "target observations file"),
        (observation_contract, "observation contract file"),
        (runtime_contract, "runtime contract file"),
    ):
        if path is not None:
            _validate_file(path, label)
    if max_workers < 1:
        raise typer.BadParameter("must be positive", param_hint="--max-workers")
    fill_policy = _replay_fill_policy(
        replay_fill=replay_fill,
        live_stage=live_stage,
        max_live_requests=max_live_requests,
        replay_calls=replay_calls,
        profile=profile,
    )

    from asago_scenario_generator.analysis_intake.schema import AnalysisSchemaError
    from asago_scenario_generator.pipeline.generate import (
        NOTHING_TO_REALISE,
        REFUSED,
        GenerateInputs,
        run_generation,
    )

    try:
        profile_value = _load_execution_target_profile(execution_target_profile)
        inputs = GenerateInputs(
            analysis_path=analysis,
            output_dir=output_dir,
            profile=profile,
            profiles_file=profiles_file,
            max_workers=max_workers,
            replay_calls_dir=replay_calls,
            replay_fill=fill_policy,
            execution_target_profile=profile_value,
            target_observations=_load_target_observations(
                target_observations, profile_value
            ),
            observation_contract=_load_observation_contract(observation_contract),
            seed_slots=_load_seed_slots(runtime_contract),
        )
        result = run_generation(inputs)
    except AnalysisSchemaError as exc:
        typer.echo(f"Error: {exc}", err=True)
        raise typer.Exit(code=EXIT_SCHEMA_INVALID) from exc
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        _abort(exc)

    typer.echo(f"Artifacts written to: {result.output_dir}")
    typer.echo(f"  Ledger: {result.ledger_path}")
    typer.echo(f"  Scenario generation: {result.run_status}")
    for status, count in result.counts.items():
        typer.echo(f"  {status}: {count}")
    if result.run_status == REFUSED and result.refusal is not None:
        typer.echo(f"Error: {result.refusal.message}", err=True)
        raise typer.Exit(code=EXIT_ADEQUACY_REFUSED)
    if result.run_status == NOTHING_TO_REALISE:
        typer.echo(
            "Error: no branch of the analysis can be realised; every item is "
            "accounted for in the ledger.",
            err=True,
        )
        raise typer.Exit(code=EXIT_NOTHING_TO_REALISE)
    if result.run_status == "failed":
        typer.echo(
            "Error: scenario generation published no scenarios after "
            "attempting candidates; diagnostic artifacts were preserved.",
            err=True,
        )
        raise typer.Exit(code=1)


def _replay_fill_policy(
    *,
    replay_fill: bool,
    live_stage: list[str] | None,
    max_live_requests: int | None,
    replay_calls: Path | None,
    profile: str | None,
) -> Any:
    """Return the replay-fill policy, or None; reject an incomplete combination."""
    if not replay_fill:
        _require(not live_stage, "--live-stage", "requires --replay-fill")
        _require(
            max_live_requests is None, "--max-live-requests", "requires --replay-fill"
        )
        return None
    _require(replay_calls is not None, "--replay-fill", "requires --replay-calls")
    _require(
        profile is not None, "--replay-fill", "requires --profile for the live requests"
    )
    _require(max_live_requests is not None, "--max-live-requests", "is required")
    from asago_scenario_generator.stpa.infra.provider_record import ReplayFill

    return ReplayFill(
        max_live_requests=max_live_requests or 0,
        live_stages=frozenset(live_stage or ()),
    )


def _require(condition: bool, flag: str, reason: str) -> None:
    if not condition:
        raise typer.BadParameter(reason, param_hint=flag)


def _load_execution_target_profile(path: Path | None) -> Any:
    """Return the verified execution target profile, or None when absent."""
    if path is None:
        return None
    from asago_scenario_generator.stpa.models.execution_classification import (
        ExecutionTargetProfile,
    )

    target_payload = _load_payload(path, "execution target profile")
    if "semantic_digest" not in target_payload:
        raise ValueError("execution target profile must include semantic_digest")
    value = ExecutionTargetProfile.model_validate(target_payload)
    value.assert_integrity()
    return value


def _load_seed_slots(path: Path | None) -> Any:
    """Return the runtime contract's declared seed slots, or None without a contract."""
    if path is None:
        return None
    from asago_scenario_generator.analysis_intake.seed_slots import read_seed_slots

    return read_seed_slots(_load_payload(path, "runtime contract"))


def _load_target_observations(path: Path | None, target_profile: Any) -> Any:
    """Return the observations pinned to the target profile, or None."""
    if path is None:
        return None
    from asago_scenario_generator.stpa.scenario_prod.target_observations import (
        TargetObservationSnapshot,
    )

    if target_profile is None:
        raise ValueError("--target-observations requires --target-profile")
    value = TargetObservationSnapshot.from_runtime_context(
        _load_payload(path, "target observations")
    )
    if value.target_profile_digest != target_profile.semantic_digest:
        raise ValueError(
            "target observations profile pin does not match target profile"
        )
    return value


def _load_observation_contract(path: Path | None) -> Any:
    if path is None:
        return None
    from asago_scenario_generator.stpa.observation_contract import (
        load_observation_contract,
    )

    return load_observation_contract(path)
