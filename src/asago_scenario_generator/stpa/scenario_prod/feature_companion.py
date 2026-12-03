"""The feature-companion rule: a feature file restates its handoff's Gherkin."""

from __future__ import annotations

from typing import Any


def feature_matches(gherkin: Any, text: str) -> bool:
    """Tell whether a feature file holds the YAML block's feature, scenario, steps, and comments."""
    lines = [s.strip() for s in text.splitlines() if s.strip()]
    skipped = ("Feature:", "Background:", "Scenario:", "#")
    steps = [s for s in lines if not s.startswith(skipped)]
    expected = gherkin.given + gherkin.when + gherkin.then_expected
    return (
        lines[:1] == [f"Feature: {gherkin.feature}"]
        and f"Scenario: {gherkin.scenario}" in lines
        and steps == expected
        and sum(s.startswith("#") for s in lines)
        == len(gherkin.then_unsafe_alternative)
    )
