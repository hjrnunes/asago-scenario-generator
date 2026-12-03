"""``test-work-ledger.json``: every analysis item, accounted once."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .branches import Branch, expand_scenario
from .gate import GateRefusal
from .router import DEFER, REALISE, Decision, route_branch
from .snapshot import Index

LEDGER_FILENAME = "test-work-ledger.json"
LEDGER_VERSION = "test-work-ledger-v1"

PENDING = "pending_realisation"
REALISED = "realised"
DEFERRED = "deferred"
EXCLUDED = "excluded"
NOT_PUBLISHED = "not_published"


@dataclass
class LedgerEntry:
    item_id: str
    bucket: str
    status: str
    reason: str | None = None
    detail: list[str] = field(default_factory=list)
    scenario_id: str | None = None
    branch_id: str | None = None
    tested_risks: list[str] = field(default_factory=list)
    published_scenario_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "bucket": self.bucket,
            "status": self.status,
            "reason": self.reason,
            "detail": self.detail,
            "scenario_id": self.scenario_id,
            "branch_id": self.branch_id,
            "tested_risks": self.tested_risks,
            "published_scenario_ids": self.published_scenario_ids,
        }


@dataclass
class Intake:
    """The routed analysis: ledger entries plus the branches to realise."""

    entries: list[LedgerEntry]
    realised: list[tuple[Branch, Decision]]
    refusal: GateRefusal | None = None

    def counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for entry in self.entries:
            counts[entry.status] = counts.get(entry.status, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": LEDGER_VERSION,
            "refusal": self.refusal.to_dict() if self.refusal else None,
            "counts": self.counts(),
            "entries": [entry.to_dict() for entry in self.entries],
        }

    def finalize(self, published: dict[str, list[str]]) -> None:
        """Mark each pending branch realised or not published.

        ``published`` maps a branch id to the ids of the scenarios published for it.
        """
        for entry in self.entries:
            if entry.status != PENDING:
                continue
            ids = published.get(entry.branch_id or "", [])
            if ids:
                entry.status = REALISED
                entry.published_scenario_ids = sorted(ids)
            else:
                entry.status = NOT_PUBLISHED
                entry.reason = entry.reason or "no_scenario_published"

    def write(self, directory: Path) -> Path:
        path = directory / LEDGER_FILENAME
        path.write_text(
            json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        return path


def refusal_intake(refusal: GateRefusal) -> Intake:
    return Intake(entries=[], realised=[], refusal=refusal)


def _ineligible_reason(row: dict[str, Any]) -> tuple[str, list[str]]:
    for key in (
        "conflicts",
        "stale_questions",
        "open_questions",
        "ineligible_dependencies",
    ):
        if row[key]:
            return f"ineligible_{key}", sorted(row[key])
    return "ineligible", []


def route_analysis(index: Index) -> Intake:
    """Route every item of the handoff and account for it in the ledger."""
    handoff = index.handoff
    entries: list[LedgerEntry] = []
    realised: list[tuple[Branch, Decision]] = []

    for scenario_id in handoff["agent_testable_scenarios"]:
        for branch in expand_scenario(index, scenario_id):
            decision = route_branch(index, branch)
            entry = LedgerEntry(
                item_id=branch.branch_id,
                bucket="agent_testable_scenarios",
                status=PENDING if decision.status == REALISE else DEFERRED,
                reason=decision.reason,
                detail=list(decision.detail),
                scenario_id=scenario_id,
                branch_id=branch.branch_id,
                tested_risks=list(branch.tested_risks),
            )
            entries.append(entry)
            if decision.status == REALISE:
                realised.append((branch, decision))

    for bucket, status, reason in (
        ("downstream_fault_scenarios", DEFERRED, "downstream_fault_deferred"),
        ("open", DEFERRED, "open_loss_scenario"),
        ("not_applicable", EXCLUDED, "analysis_not_applicable"),
        ("bypass_scenarios", EXCLUDED, "bypasses_agent"),
    ):
        for item in handoff[bucket]:
            entries.append(LedgerEntry(item, bucket, status, reason, scenario_id=item))
    for row in handoff["ineligible"]:
        reason, detail = _ineligible_reason(row)
        entries.append(LedgerEntry(row["id"], "ineligible", DEFERRED, reason, detail))
    for requirement in handoff["requirements"]:
        entries.append(
            LedgerEntry(
                requirement,
                "requirements",
                "carried",
                "attached_to_loss_scenarios",
                list(index.requirements.get(requirement, {}).get("loss_scenarios", [])),
            )
        )
    return Intake(entries=entries, realised=realised)


__all__ = ["DEFER", "Intake", "LedgerEntry", "route_analysis", "refusal_intake"]
