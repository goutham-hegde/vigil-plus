"""Deterministic template analysis, used when the LLM is disabled, fails or is rejected.

Everything here is restated from Vigil's own output: incident stages, alert
summaries and the fixed playbooks. Nothing is inferred, so every finding is
`observed` and the uncertainties say plainly that this is template output.

It reads the bundle for anything the analysis cites (so citations stay inside
the included alerts) and the snapshot only for the rendered playbook steps,
which the bundle deliberately leaves out.
"""

from __future__ import annotations

from ..playbooks import PHASES
from ..schema import SEVERITY_RANK
from .context import EvidenceBundle
from .schema import ACTION_MAX, SUMMARY_MAX, TEXT_MAX, Analysis

STEPS_PER_PHASE = 3


def _cut(s: str, n: int) -> str:
    return s if len(s) <= n else s[: n - 1] + "…"


def template_analysis(snapshot: dict, bundle: EvidenceBundle) -> Analysis:
    inc = bundle.data["incident"]
    alerts = bundle.data["alerts"]
    by_id = {a["id"]: a for a in alerts}
    omitted = bundle.omitted_alerts

    tactics = ", ".join(inc["tactics"]) or "no named tactic"
    summary = (f"Template analysis (no language model): {inc['title']}. {len(alerts)} alert(s) across "
               f"{tactics}; severity {inc['severity']}, risk {inc['risk']}/100.")

    # One step per tactic, in the incident's kill-chain order (bundle tactics keep the correlator's order).
    path = []
    for tactic in inc["tactics"][:8]:
        members = [a for a in alerts if a["tactic"] == tactic]
        first = members[0]
        path.append({"order": len(path) + 1, "tactic": tactic, "alert_ids": [a["id"] for a in members][:15],
                     "description": _cut(f"{first['title']}: {first['summary']}", TEXT_MAX)})

    ranked = sorted(alerts, key=lambda a: (-SEVERITY_RANK[a["severity"]], a["first_seen"], a["id"]))
    findings = [{"claim": _cut(a["summary"], TEXT_MAX), "basis": "observed", "alert_ids": [a["id"]]}
                for a in ranked[:8]]

    playbooks = {a["id"]: a.get("playbook", {}) for a in snapshot["alerts"] if a["id"] in by_id}
    steps = []
    for phase in PHASES:
        merged: dict[str, list[str]] = {}
        for a in ranked:
            for text in playbooks.get(a["id"], {}).get(phase, []):
                merged.setdefault(text, []).append(a["id"])
        for text, ids in list(merged.items())[:STEPS_PER_PHASE]:
            steps.append({"phase": phase, "priority": len(steps) + 1, "action": _cut(text, ACTION_MAX),
                          "alert_ids": ids[:15]})

    uncertainties = [
        "Template output built from Vigil's detections and fixed playbooks; no language model reviewed this incident.",
        "Evidence is a sample of each alert's most recent events, not its full history.",
    ]
    if omitted:
        uncertainties.append(f"{omitted} alert(s) were left out of this analysis (it keeps the origin alert and "
                             "one per threat first, then the most severe).")

    return Analysis.model_validate({
        "summary": _cut(summary, SUMMARY_MAX),
        "attack_path": path,
        "findings": findings,
        "next_steps": steps,
        "referenced": {
            "ips": [e["ip"] for e in inc["entities"]][:30],
            "hostnames": [e["hostname"] for e in inc["entities"] if e["hostname"]][:30],
            "accounts": inc["users"][:30],
            "mitre_ids": [m["id"] for m in inc["mitre"]][:30],
        },
        "uncertainties": uncertainties,
    })
