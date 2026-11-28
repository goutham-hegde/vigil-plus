import copy

from test_analyst_context import _inflate

from vigil.analyst.context import build_bundle
from vigil.analyst.fallback import template_analysis
from vigil.analyst.schema import Analysis
from vigil.analyst.validate import ground


def test_template_is_schema_valid_and_grounded(analyst_runtime, chain_incident_id):
    snap = analyst_runtime.analysis_snapshot(chain_incident_id)
    bundle = build_bundle(snap)
    a = template_analysis(snap, bundle)
    Analysis.model_validate(a.model_dump())  # round-trips through the same strict schema
    assert ground(a, bundle.allowed) == []
    assert all(f.basis == "observed" for f in a.findings)
    assert "Template output" in a.uncertainties[0]
    assert [s.order for s in a.attack_path] == list(range(1, len(a.attack_path) + 1))
    assert {s.phase for s in a.next_steps} == {"contain", "investigate", "remediate"}
    assert len(a.attack_path) >= 3  # the kill chain spans at least three tactics


def test_template_is_deterministic(analyst_runtime, chain_incident_id):
    snap = analyst_runtime.analysis_snapshot(chain_incident_id)
    one = template_analysis(snap, build_bundle(snap))
    two = template_analysis(copy.deepcopy(snap), build_bundle(copy.deepcopy(snap)))
    assert one == two


def test_template_cites_only_included_alerts_and_reports_omissions(analyst_runtime, chain_incident_id):
    snap = _inflate(analyst_runtime.analysis_snapshot(chain_incident_id))
    bundle = build_bundle(snap)
    a = template_analysis(snap, bundle)
    cited = {i for part in (a.attack_path, a.findings, a.next_steps) for item in part for i in item.alert_ids}
    assert cited <= bundle.allowed.alert_ids
    assert "5 alert(s) were left out of this analysis (it keeps the origin alert and one per threat first, then the most severe)." in a.uncertainties
    assert ground(a, bundle.allowed) == []
