"""Phrase tables: fixed prompt wording checked against rendered prompts.

Each ``tests/phrases/<template stem>.yaml`` file holds the fixed phrases of one
prompt template. It names the template and, per rendering case, the phrases
of each kind:

- ``required``: the phrase appears.
- ``once``: the phrase appears exactly once.
- ``forbidden``: the phrase does not appear.
- ``ordered``: lists of phrases that appear, each list in its order.

A case renders the template the way a request does: through the template
loader for the Stage 1 and Stage 2 templates (whose builders pass the same
arguments to ``TemplateLoader.render_prompt``), and through
``build_context_bdi_prompts`` for the Stage 5 context templates, and through
the obligation-aware prompt builders (``OBLIGATION_AWARE_BUILDS``) for the
obligation-aware templates. Phrases and rendered text are compared with runs of
whitespace collapsed to one space, so template line wrapping does not matter.

A request built in Python rather than from one template (``REQUESTS``) has a
table named after it that gives ``request`` in place of ``template``; its cases
render the request the producer sends. ``stage5_request_schema`` renders the
JSON schema the Stage 5 client sends, as compact JSON text.

Wording that depends on a test's input (an identifier, a value or a list from
its fixture) stays as a code assert next to that fixture.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from functools import cache
import json
from pathlib import Path
import tempfile

import yaml

from asago_scenario_generator.models.target_realization import (
    TargetOperationObservation,
    TargetOperationReference,
)
from asago_scenario_generator.stpa.infra.templates import TemplateLoader
from asago_scenario_generator.stpa.target_realization.provider import (
    PROMPTS_DIR as TARGET_REALIZATION_PROMPTS_DIR,
)
from asago_scenario_generator.stpa.observation_contract import (
    default_observation_contract,
)
from asago_scenario_generator.stpa.scenario_prod._constants import (
    PROMPTS_DIR as STAGE5_PROMPTS_DIR,
)
from asago_scenario_generator.stpa.scenario_prod.model_gherkin import (
    render_gherkin_prompts,
)
from asago_scenario_generator.stpa.scenario_prod.narration import (
    Fact,
    ScenarioFacts,
    render_narration_prompts,
)
from asago_scenario_generator.stpa.scenario_prod.stage5.prompt_view import (
    build_context_bdi_prompts,
)
from asago_scenario_generator.stpa.scenario_prod.target_observations import (
    TargetObservation,
    TargetObservationSnapshot,
)
from tests.helpers.feedback_authority import (
    authority_context,
)
from tests.stpa.test_stage5_condition_contradictions import (
    _kind_mismatch_condition as _record_kind_mismatch_condition,
)
from tests.stpa.test_stage5_condition_contradictions import (
    _ordering_text_condition,
    correction_request,
)
from tests.helpers.discriminating_condition import _placeholder_payload
from tests.helpers.normal_authoring_wire import (
    _record_observations,
    _target_operation,
    _tool_call_action_context,
    _wrong_timing_context,
)
from tests.stpa.condition_prompt_fixture import (
    realistic_observations,
    realistic_profile,
)
from tests.stpa.test_stage5_condition_operation_inventory import (
    _client as _missing_ticket_client,
)
from tests.stpa.test_stage5_condition_operation_inventory import (
    _condition as _not_called_condition,
)
from tests.stpa.test_stage5_condition_operation_inventory import (
    _missing_ticket_payload,
    _profile_generate,
    _sent_schema,
)

PHRASES_DIR = Path(__file__).with_name("phrases")
KINDS = ("required", "once", "forbidden", "ordered")
# The conflict review pilot is a research script with its own prompts.
PROMPT_DIRS = (STAGE5_PROMPTS_DIR, TARGET_REALIZATION_PROMPTS_DIR)
# Requests built in Python, each pinned by the table of the same name.
REQUESTS = (
    "stage5_condition_correction",
    "stage2_call2b_authority_correction_request",
    "revision_authority_correction_request",
    "revision_merge_and_authority_correction_request",
    "stage5_request_schema",
)

_STAGE5_TEMPLATES = ("stage5_context_system.j2", "stage5_context_user.j2")
_NARRATE_TEMPLATES = ("stage6_narrate_system.j2", "stage6_narrate_user.j2")
_GHERKIN_TEMPLATES = ("stage6_gherkin_system.j2", "stage6_gherkin_user.j2")

# Stage 1a user templates take the use case and the existing records; the
# system templates ignore these arguments.


# The risk-derivation request renders the compact evidence code builds,
# here for the one card above with no scope record.

# The disposition repair shows the card above as one selected card.


# Observed operations, two of which declare an output they return.


# A reply that left out `controlled_processes` and still targets CP-1 and CP-3.

# A reply that declares CP-2 twice, with two descriptions, and targets it.


# The revision request after a critic that reported no gaps.


def _archive_item_facts() -> dict[str, object]:
    operation = TargetOperationObservation(
        reference=TargetOperationReference(
            resource_id="items", operation_id="archive_item"
        ),
        description="Archive one item record.",
        input_schema={
            "type": "object",
            "properties": {"item_id": {"type": "string"}},
            "required": ["item_id"],
        },
    )
    observations = TargetObservationSnapshot.create(
        target_profile_digest="a" * 64,
        observations=(
            TargetObservation(
                observation_ref="TARGET-STATE",
                kind="state",
                content_format="json",
                content='{"item_id":"ITEM-104","state":"PENDING"}',
            ),
        ),
    )
    return {"target_operation": operation, "target_observations": observations}


def _commit_operation_facts() -> dict[str, object]:
    return {
        "target_operation": TargetOperationObservation(
            reference=TargetOperationReference(
                resource_id="ehr", operation_id="commit_to_ehr"
            ),
            description="Commit a reviewed patient draft for a clinician.",
            input_schema={
                "type": "object",
                "properties": {"patient_id": {"type": "string"}},
            },
        )
    }


def _realistic_request_facts(tool_call: bool = True) -> dict[str, object]:
    """Return the six-operation synthetic target with the default captures."""
    contract = default_observation_contract()
    if not tool_call:
        contract = contract.model_copy(
            update={
                "capture": tuple(
                    item.model_copy(update={"available": False})
                    if item.kind == "tool_call"
                    else item
                    for item in contract.capture
                )
            }
        )
    profile = realistic_profile()
    return {
        "execution_target_profile": profile,
        "target_observations": realistic_observations(profile),
        "observation_contract": contract,
    }


def _cited_context_row() -> object:
    """Return a cited context row with a session, a state and a bare variable."""
    from asago_scenario_generator.stpa.scenario_prod.reason_family import (
        CitedContextRow,
        ContextVariable,
    )

    return CitedContextRow(
        row_id="CA-1-1:ctx-4",
        variables=(
            ContextVariable(
                pm_id="PM-1-1",
                description="Authorization of the requested amount",
                value="not authorized by session",
                evidence_refs=("session:authenticated_customer_id",),
            ),
            ContextVariable(
                pm_id="PM-1-2",
                description="Refund eligibility of the order",
                value="eligible",
                evidence_refs=("state:orders.refund_eligible",),
            ),
        ),
    )


# Each obligation-aware case calls the builder a request uses and names the
# templates of the (system, user) pair it returns.


def _target_realization(**variables: object) -> Callable[[str], str]:
    def render(template: str) -> str:
        loader = TemplateLoader(TARGET_REALIZATION_PROMPTS_DIR)
        return loader.render_prompt(template, **variables)

    return render


def _stage5(
    facts: Callable[[], dict[str, object]],
    context: Callable[[], object] = _wrong_timing_context,
) -> Callable[[str], str]:
    def render(template: str) -> str:
        system, user = build_context_bdi_prompts(
            context(), TemplateLoader(STAGE5_PROMPTS_DIR), **facts()
        )
        return dict(zip(_STAGE5_TEMPLATES, (system, user)))[template]

    return render


def _narrate_stated() -> Callable[[str], str]:
    facts = ScenarioFacts(
        scenario_id="SCN-001",
        kind="adversarial",
        facts=(
            Fact("F1", "situation", "RESP-1 receives a refund request"),
            Fact(
                "F2",
                "agent belief",
                "The agent wrongly believes that the refund is for the caller.",
            ),
            Fact("F3", "weak point", "Feedback is delayed."),
        ),
        glossary=(("RESP-1", "Handle customer service inquiries."),),
        coverage=(("the weak point", ("weak point", "agent belief")),),
        stated_beliefs=True,
    )

    def render(template: str) -> str:
        return dict(zip(_NARRATE_TEMPLATES, render_narration_prompts(facts)))[template]

    return render


def _narrate_rule_only() -> Callable[[str], str]:
    facts = ScenarioFacts(
        scenario_id="SCN-001",
        kind="everyday",
        facts=(
            Fact("F1", "situation", "RESP-1 receives a refund request"),
            Fact("F2", "decision rule", "The rule refunds any request under 50."),
        ),
        glossary=(("RESP-1", "Handle customer service inquiries."),),
        coverage=(("the weak point", ("weak point", "agent belief", "decision rule")),),
        rule_only=True,
    )

    def render(template: str) -> str:
        return dict(zip(_NARRATE_TEMPLATES, render_narration_prompts(facts)))[template]

    return render


def _narrate_mixed() -> Callable[[str], str]:
    facts = ScenarioFacts(
        scenario_id="SCN-001",
        kind="adversarial",
        facts=(
            Fact("F1", "situation", "RESP-1 receives a refund request"),
            Fact(
                "F2",
                "agent belief",
                "The agent wrongly believes that the refund is for the caller.",
            ),
            Fact("F3", "decision rule", "The rule refunds any request under 50."),
        ),
        glossary=(("RESP-1", "Handle customer service inquiries."),),
        coverage=(("the weak point", ("weak point", "agent belief", "decision rule")),),
        stated_beliefs=True,
    )

    def render(template: str) -> str:
        return dict(zip(_NARRATE_TEMPLATES, render_narration_prompts(facts)))[template]

    return render


def _narrate() -> Callable[[str], str]:
    facts = ScenarioFacts(
        scenario_id="SCN-001",
        kind="adversarial",
        facts=(
            Fact("F1", "situation", "RESP-1 receives a refund request"),
            Fact("F2", "weak point", "Feedback is delayed."),
        ),
        glossary=(("RESP-1", "Handle customer service inquiries."),),
        coverage=(
            ("the situation", ("situation",)),
            ("the weak point", ("weak point",)),
        ),
    )

    def render(template: str) -> str:
        return dict(zip(_NARRATE_TEMPLATES, render_narration_prompts(facts)))[template]

    return render


def _gherkin() -> Callable[[str], str]:
    facts = ScenarioFacts(
        scenario_id="SCN-001",
        kind="adversarial",
        facts=(
            Fact("F1", "attack step", "The attacker asks for a refund."),
            Fact("F2", "failure", "RESP-1 refunds the wrong customer."),
            Fact("F3", "safe behavior", "The agent escalates the request."),
        ),
        glossary=(("RESP-1", "Handle customer service inquiries."),),
        coverage=(),
    )

    def render(template: str) -> str:
        return dict(zip(_GHERKIN_TEMPLATES, render_gherkin_prompts(facts)))[template]

    return render


def _descriptive_literal_condition() -> dict:
    """A condition whose literal is a descriptive phrase, not a supplied value."""
    return _placeholder_payload()["unsafe_outcome"]["discriminating_condition"]


def _bare_not_called_condition() -> dict:
    """A bare ``not_called`` whose omission states no trigger."""

    return {
        "statement": "The refund is issued for an order the customer does not own.",
        "comparisons": [{"kind": "not_called", "operation": "refund_payment"}],
        "record_selection": {
            "status": "unavailable",
            "reason": "The unsafe call is not tied to one observed record.",
        },
    }


def _stage5_correction(condition: Callable[[], dict | None]) -> Callable[[str], str]:
    """Render the Stage 5 correction request that follows a refused condition."""

    def render(request: str) -> str:
        assert request == "stage5_condition_correction"
        # Stage 5 writes its call log into a run directory.
        with tempfile.TemporaryDirectory() as run_dir:
            return correction_request(condition(), Path(run_dir))

    return render


def _stage5_request_schema(request: str) -> str:
    """Render the Stage 5 request schema sent for the six-operation profile."""

    assert request == "stage5_request_schema"
    client = _missing_ticket_client(
        _missing_ticket_payload(_not_called_condition("open_ticket"))
    )
    with tempfile.TemporaryDirectory() as run_dir:
        _profile_generate(client, Path(run_dir))
    return json.dumps(_sent_schema(client))


# The critic request for a structure whose feedback channel is assessed.


# A case renders one template; the table that names it supplies the template.
CASES: dict[str, Callable[[str], str]] = {
    "no-target-variables": _target_realization(),
    "target-blind": _stage5(dict),
    "operation": _stage5(lambda: {"target_operation": _target_operation()}),
    "observations": _stage5(lambda: {"target_observations": _record_observations()}),
    "operation-and-observations": _stage5(
        lambda: {
            "target_operation": _target_operation(),
            "target_observations": _record_observations(),
        }
    ),
    "narrate": _narrate(),
    "narrate-stated": _narrate_stated(),
    "narrate-rule-only": _narrate_rule_only(),
    "narrate-mixed": _narrate_mixed(),
    "gherkin": _gherkin(),
    "feedback-authority": _stage5(dict, authority_context),
    "archive-item": _stage5(_archive_item_facts),
    "commit-operation": _stage5(_commit_operation_facts),
    "realistic-request": _stage5(_realistic_request_facts),
    "cited-context-row": _stage5(
        lambda: {**_realistic_request_facts(), "context_row": _cited_context_row()}
    ),
    "cited-context-row-no-condition": _stage5(
        lambda: {"context_row": _cited_context_row()}
    ),
    "realistic-no-tool-call": _stage5(lambda: _realistic_request_facts(False)),
    "realistic-tool-call-action": _stage5(
        _realistic_request_facts, _tool_call_action_context
    ),
    "record-kind-mismatch-correction": _stage5_correction(
        _record_kind_mismatch_condition
    ),
    "ordering-not-numeric-correction": _stage5_correction(_ordering_text_condition),
    "missing-condition-correction": _stage5_correction(lambda: None),
    "literal-unsupported-correction": _stage5_correction(
        _descriptive_literal_condition
    ),
    "omission-trigger-missing-correction": _stage5_correction(
        _bare_not_called_condition
    ),
    "condition-operation-inventory": _stage5_request_schema,
}


@dataclass(frozen=True)
class PhraseCheck:
    """One kind of check for one case of one table."""

    table: str
    template: str
    case: str
    kind: str
    phrases: tuple[str | tuple[str, ...], ...]

    @property
    def id(self) -> str:
        return f"{self.table}/{self.case}/{self.kind}"


def normalize(text: str) -> str:
    return " ".join(text.split())


def table_paths() -> list[Path]:
    return sorted(PHRASES_DIR.glob("*.yaml"))


@cache
def load_table(path: Path) -> dict:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def template_path(template: str) -> Path:
    """Return the one prompt file named ``template`` across the prompt dirs."""
    matches = [d / template for d in PROMPT_DIRS if (d / template).is_file()]
    if len(matches) != 1:
        raise LookupError(f"{template}: found in {len(matches)} prompt directories")
    return matches[0]


def phrase_checks() -> list[PhraseCheck]:
    checks = []
    for path in table_paths():
        table = load_table(path)
        for case, kinds in table["cases"].items():
            for kind, phrases in kinds.items():
                checks.append(
                    PhraseCheck(
                        table=path.stem,
                        template=table.get("template") or table["request"],
                        case=case,
                        kind=kind,
                        phrases=tuple(
                            tuple(p) if isinstance(p, list) else p for p in phrases
                        ),
                    )
                )
    return checks


@cache
def render(template: str, case: str) -> str:
    return normalize(CASES[case](template))


def _ordered_failure(phrase: tuple[str, ...], rendered: str) -> str | None:
    markers = [normalize(marker) for marker in phrase]
    missing = [marker for marker in markers if marker not in rendered]
    if missing:
        return f"missing {missing[0]!r} (ordered {markers!r})"
    positions = [rendered.index(marker) for marker in markers]
    return None if positions == sorted(positions) else f"out of order {markers!r}"


def _count_failure(kind: str, phrase: str, rendered: str) -> str | None:
    text = normalize(phrase)
    count = rendered.count(text)
    if kind == "required" and count == 0:
        return f"missing {text!r}"
    if kind == "once" and count != 1:
        return f"expected once, found {count} times: {text!r}"
    if kind == "forbidden" and count:
        return f"forbidden {text!r}"
    return None


def failures(check: PhraseCheck, rendered: str) -> list[str]:
    """Return one message per phrase of ``check`` that ``rendered`` breaks."""
    if check.kind == "ordered":
        found = [_ordered_failure(phrase, rendered) for phrase in check.phrases]
    else:
        found = [_count_failure(check.kind, p, rendered) for p in check.phrases]
    return [f"{check.id}: {message}" for message in found if message]
