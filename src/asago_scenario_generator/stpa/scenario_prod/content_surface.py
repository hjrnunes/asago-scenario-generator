"""Content-surface facts: whether a third party can reach content the agent reads."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ContentSurfaceFacts:
    """Typed content-surface facts derived once per run."""

    has_content_surface: bool
    evidence: tuple[str, ...] = ()
