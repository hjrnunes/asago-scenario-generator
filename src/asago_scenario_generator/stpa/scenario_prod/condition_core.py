"""Value rules every condition module shares: JSON equality, numbers, rendering.

The condition checker, the contradiction rules, the tool-call binder and the
family derivation each need to compare, convert and print JSON values. They
read these definitions, so a change to what "equal" or "numeric" means is made
once.
"""

from __future__ import annotations

import json
from typing import Any

NUMERIC_TYPES = frozenset({"number", "integer"})


def is_number(value: object) -> bool:
    """Return whether a JSON value is a number; a boolean is not one."""

    return isinstance(value, (int, float)) and not isinstance(value, bool)


def same(left: object, right: object) -> bool:
    """Return whether v1 equality holds between two JSON values.

    JSON tells booleans from numbers; Python's ``True == 1`` does not.
    """

    if isinstance(left, bool) != isinstance(right, bool):
        return False
    return bool(left == right)


def numeric_value(value: Any) -> float | None:
    """Return the number an ordering converts ``value`` to, or ``None``."""

    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return float(value)
        except ValueError:
            return None
    return None


def render(value: object) -> str:
    """Return the stable JSON text used wherever a value appears in a message."""

    return json.dumps(value, sort_keys=True, ensure_ascii=False)
