"""The adequacy gate: refuse a run the analysis did not close."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class GateRefusal:
    """Why generation must not start."""

    code: str
    adequacy: str
    handoff_status: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "adequacy": self.adequacy,
            "handoff_status": self.handoff_status,
            "message": self.message,
        }


class AdequacyRefused(RuntimeError):
    """Raised when the analysis is not adequate or its handoff is blocked."""

    def __init__(self, refusal: GateRefusal) -> None:
        self.refusal = refusal
        super().__init__(refusal.message)


def check_gate(document: dict[str, Any]) -> GateRefusal | None:
    """Return a refusal when ``run.adequacy`` is not ``adequate`` or the handoff is blocked."""
    adequacy = document["run"]["adequacy"]
    status = document["handoff"]["status"]
    if adequacy != "adequate":
        return GateRefusal(
            "analysis_not_adequate",
            adequacy,
            status,
            f"the analysis is not adequate (run.adequacy = {adequacy})",
        )
    if status == "blocked":
        return GateRefusal(
            "handoff_blocked",
            adequacy,
            status,
            "the analysis handoff is blocked (handoff.status = blocked)",
        )
    return None


def require_gate(document: dict[str, Any]) -> None:
    refusal = check_gate(document)
    if refusal is not None:
        raise AdequacyRefused(refusal)
