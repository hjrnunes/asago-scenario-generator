"""The declared seed slots of a runtime contract, read as plain data.

A seed slot says which operation's result a test may plant text in, of what
content kind, in which field, and which parties may write it. The producer
reads only those keys from a JSON or YAML mapping; it shares no code with the
consumer that owns the contract.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class SeedSlot:
    carrier_operation: str
    content_kind: str
    field: str = ""
    writable_by: tuple[str, ...] = ()


def read_seed_slots(payload: Mapping[str, Any]) -> tuple[SeedSlot, ...]:
    """The well-formed ``seed_slots`` of a runtime contract; none when it lists none."""
    rows = payload.get("seed_slots")
    if not isinstance(rows, list):
        return ()
    slots = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        carrier, kind = row.get("carrier_operation"), row.get("content_kind")
        if not (
            isinstance(carrier, str) and carrier and isinstance(kind, str) and kind
        ):
            continue
        parties = row.get("writable_by")
        slots.append(
            SeedSlot(
                carrier,
                kind,
                row["field"] if isinstance(row.get("field"), str) else "",
                tuple(p for p in parties if isinstance(p, str))
                if isinstance(parties, list)
                else (),
            )
        )
    return tuple(slots)
