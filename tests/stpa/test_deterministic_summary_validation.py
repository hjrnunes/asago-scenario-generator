"""Deterministic summaries publish exactly their source rendering."""

from asago_scenario_generator.stpa.scenario_prod.and_or_tree import (
    build_sibling_index,
    render_and_or_tree,
)
from asago_scenario_generator.stpa.scenario_prod.presentation import (
    render_scenario_presentation,
)
from asago_scenario_generator.stpa.scenario_prod.tree_sources import (
    AND_OR_TREE_FORMAT,
)
from asago_scenario_generator.stpa.scenario_prod.run import run_sp3
from asago_scenario_generator.stpa.scenario_prod.run_decisions import (
    envelope_stage7_errors,
)
from asago_scenario_generator.stpa.scenario_prod.run_stage6 import render_envelope
from tests.helpers.stpa_builders import make_cs, make_loss_analysis
from tests.stpa.helpers import make_minimal_loss_analysis
from tests.helpers.stpa_producer_seams import _spec
from tests.helpers.sp3_run import _make_ets, _setup_mock_client


def _summary():
    return render_envelope(_spec())


def test_deterministic_feedback_summary_needs_no_invented_process_model_id():
    envelope = _summary()
    assert envelope.attack_tree["format"] == AND_OR_TREE_FORMAT
    assert all("PM-" not in step for step in envelope.gherkin_spec.given)
    assert envelope_stage7_errors(envelope, make_minimal_loss_analysis()) == []


def test_stage6_envelope_carries_the_rendered_presentation_unchanged():
    spec = _spec()
    narrative, tree, gherkin = render_scenario_presentation(spec)

    envelope = render_envelope(spec)

    assert envelope.narrative == narrative
    assert envelope.attack_tree == render_and_or_tree(
        spec, tree, build_sibling_index([spec])
    )
    assert envelope.gherkin_spec == gherkin
    assert envelope.gherkin_raw == gherkin.to_feature_text()


def test_normal_product_run_validates_deterministic_summary_without_render_calls(
    tmp_path,
):

    client = _setup_mock_client(1)
    result = run_sp3(
        llm_client=client,
        candidates=_make_ets(num_threats=1),
        control_structure=make_cs(),
        loss_analysis=make_loss_analysis(),
        run_dir=tmp_path,
    )
    assert len(result.scenario_envelopes) == 1
    assert result.validation_errors == []
    assert not any("Stage 6" in str(call) for call in client.calls)
