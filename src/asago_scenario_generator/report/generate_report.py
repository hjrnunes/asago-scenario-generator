"""The generate report: ``report/index.html`` and ``report/stage-summary.json``.

Both files come from one read of the run directory: the test-work ledger, the
published handoffs and the testability summary. The stage summary is checked
against the page before either is written.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from jsonschema import Draft202012Validator

from asago_report_kit import (
    Column,
    Markup,
    Row,
    badge,
    check_headline,
    metric,
    metrics,
    page,
    section,
    stage_summary_schema,
    table,
)
from asago_scenario_generator.analysis_intake.ledger import LEDGER_FILENAME

REPORT_DIR = "report"
INDEX = "index.html"
SUMMARY = "stage-summary.json"
ITEM = {
    "canonical": ("pass", "Sent to authoring"),
    "duplicate": ("skip", "Duplicate of {of}"),
    "analytical_only": ("skip", "Analytical only"),
}


@dataclass(frozen=True)
class Written:
    """Where a report was written."""

    index: Path
    summary: Path


@dataclass(frozen=True)
class RunView:
    """What the report reads from a run directory."""

    ledger: dict[str, Any]
    handoffs: list[dict[str, Any]]
    testability: dict[str, dict[str, Any]]
    requests: int
    failed_requests: int
    tokens: int


def _yaml(path: Path) -> Any:
    return yaml.safe_load(path.read_text(encoding="utf-8"))


def _calls(path: Path) -> tuple[int, int, int]:
    if not path.is_file():
        return 0, 0, 0
    rows = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    sent = [row for row in rows if row.get("provider_request")]
    failed = [row for row in sent if not row.get("success")]
    tokens = sum(
        (row.get("prompt_tokens") or 0) + (row.get("completion_tokens") or 0)
        for row in sent
    )
    return len(sent), len(failed), tokens


def load_run(output: Path) -> RunView:
    """Read the run directory's ledger, handoffs and testability summary."""
    ledger = json.loads((output / LEDGER_FILENAME).read_text(encoding="utf-8"))
    handoffs = [_yaml(path) for path in sorted((output / "scenarios").glob("*.yaml"))]
    testability_path = output / "testability.yaml"
    rows = _yaml(testability_path)["scenarios"] if testability_path.is_file() else []
    requests, failed, tokens = _calls(output / "calls.jsonl")
    return RunView(
        ledger,
        handoffs,
        {row["scenario_id"]: row for row in rows},
        requests,
        failed,
        tokens,
    )


def _written(run: RunView) -> int:
    return len(run.handoffs)


def _sent(run: RunView) -> int:
    return sum(1 for row in run.testability.values() if row["status"] == "canonical")


def _ledger_section(run: RunView) -> Markup:
    entries = run.ledger["entries"]
    by_status = Counter(entry["status"] for entry in entries)
    tiles = [
        metric(
            f"ledger.{status.replace('_', '-')}",
            status.replace("_", " ").capitalize(),
            count,
            unit="items",
        )
        for status, count in sorted(by_status.items())
    ]
    reasons = Counter(
        (entry["status"], entry["reason"])
        for entry in entries
        if entry["status"] in {"deferred", "excluded", "not_published"}
    )
    rows = [
        Row([status, reason or "", count])
        for (status, reason), count in sorted(reasons.items(), key=str)
    ]
    body = [metrics(tiles)]
    refusal = run.ledger.get("refusal")
    if refusal:
        body.append(
            Markup(f"<p>{badge('fail', refusal['code'])} {refusal['message']}</p>")
        )
    if rows:
        body.append(
            table(
                [Column("Status"), Column("Reason"), Column("Items", numeric=True)],
                rows,
                "ledger-reasons",
            )
        )
    return section(
        "ledger",
        "What the analysis asked for",
        "Which analysis items became scenarios, and why the others did not?",
        body,
    )


def _scenario_section(run: RunView) -> Markup:
    rows = []
    for document in run.handoffs:
        scenario_id = document["scenario_id"]
        shape = document.get("attack_shape") or {}
        status = run.testability.get(scenario_id, {}).get("status", "unknown")
        rows.append(
            Row(
                [
                    scenario_id,
                    document["lineage"]["uca"]["id"]
                    if isinstance(document.get("lineage", {}).get("uca"), dict)
                    else "",
                    shape.get("channel", ""),
                    status,
                ],
                id=scenario_id,
            )
        )
    return section(
        "scenarios",
        "Scenarios",
        "Which scenarios were written, and by which channel does each reach the agent?",
        table(
            [
                Column("Scenario"),
                Column("Unsafe control action"),
                Column("Channel"),
                Column("Testability"),
            ],
            rows,
            "scenario-list",
        ),
    )


def _headline(run: RunView) -> list[dict[str, Any]]:
    return [
        {
            "key": "scenarios.written",
            "label": "Scenarios written",
            "value": _written(run),
            "unit": "scenarios",
        },
        {
            "key": "scenarios.sent",
            "label": "Sent to authoring",
            "value": _sent(run),
            "of": _written(run),
            "unit": "scenarios",
        },
    ]


def _status(run: RunView) -> str:
    if run.ledger.get("refusal"):
        return "fail"
    if not _written(run):
        return "skip"
    return "warn" if run.failed_requests else "pass"


def _summary(run: RunView) -> dict[str, Any]:
    items = []
    for scenario_id, row in sorted(run.testability.items()):
        status, label = ITEM[row["status"]]
        items.append(
            {
                "scenario_id": scenario_id,
                "status": status,
                "label": label.format(of=row.get("duplicate_of")),
                "code": row["status"],
                "href": f"{INDEX}#{scenario_id}",
            }
        )
    alerts = []
    refusal = run.ledger.get("refusal")
    if refusal:
        alerts.append({"status": "fail", "text": refusal["message"], "href": INDEX})
    if run.failed_requests:
        alerts.append(
            {
                "status": "warn",
                "text": f"{run.failed_requests} model requests failed and code "
                "text replaced their output",
            }
        )
    return {
        "schema_version": "stage-summary-v1",
        "stage": "generate",
        "owner": "producer",
        "status": _status(run),
        "report": INDEX,
        "headline": _headline(run),
        "alerts": alerts,
        "items": items,
        "usage": {
            "model_requests": run.requests,
            "failed_requests": run.failed_requests,
            "tokens": run.tokens,
        },
    }


def build_report(run: RunView) -> tuple[Markup, dict[str, Any]]:
    """Render the page and its stage summary from one loaded run."""
    headline = metrics(
        [
            metric(
                entry["key"],
                entry["label"],
                entry["value"],
                unit=entry["unit"],
                of=entry.get("of"),
            )
            for entry in _headline(run)
        ]
    )
    html = page(
        "Generate report",
        "developer",
        [
            ("Stage", "generate"),
            ("Owner", "producer (asago-scenario-generator)"),
            ("Model requests", f"{run.requests:,}"),
        ],
        [
            section(
                "answer",
                "Answer",
                "What did this run write?",
                headline,
            ),
            _ledger_section(run),
            _scenario_section(run),
        ],
        footer="Reads the generate stage output only.",
    )
    return html, _summary(run)


def write_report(output_dir: Path | str) -> Written:
    """Write ``report/index.html`` and ``report/stage-summary.json`` under *output_dir*."""
    output = Path(output_dir)
    report_dir = output / REPORT_DIR
    report_dir.mkdir(exist_ok=True)
    html, summary = build_report(load_run(output))
    schema = json.loads(stage_summary_schema().read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(summary)
    check_headline(summary, html)
    index = report_dir / INDEX
    index.write_text(html, encoding="utf-8")
    path = report_dir / SUMMARY
    path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return Written(index, path)
