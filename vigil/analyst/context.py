"""Build the evidence bundle the LLM sees, from an explicit allowlist of fields.

The input is a `Runtime.analysis_snapshot()`: an incident plus its full alert
dicts. Those dicts carry simulation ground truth (`ground_truth`), analyst free
text (`notes`) and triage state, so nothing is passed through wholesale. Every
field in the bundle is picked by name below; a field added to `Alert.to_dict()`
later stays out until someone adds it here on purpose.

An optional size budget (`max_chars`, on the canonical JSON) trims big incidents
to fit a provider's request limit, in a fixed order that keeps the incident's
shape for as long as possible: first fewer evidence events and explanation items
per alert (see TRIM_STEPS), then the lowest-severity alerts. What was cut is
recorded in `coverage`, and the allowed identifiers are computed from what is
left, so the model can cite only what it was actually shown.

Two renames keep the bundle unambiguous: explanation `label` becomes
`description` and evidence `status` becomes `http_status`, so neither name
(both also used for ground truth and triage state elsewhere) appears in it.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from ..schema import SEVERITY_RANK

# Size limits, all in one place.
MAX_ALERTS = 15
MAX_EVIDENCE = 8
MAX_EXPLANATION = 6
MAX_STR = 200
MAX_LIST = 10  # targets, ports, users, compromised users per alert
MAX_INCIDENT_USERS = 20

# Under a size budget: (evidence events, explanation items) per alert, tried in order before dropping alerts.
TRIM_STEPS = ((MAX_EVIDENCE, MAX_EXPLANATION), (6, 6), (4, 6), (4, 4), (3, 4), (2, 3), (1, 3), (1, 2))

EVIDENCE_FIELDS = (
    "ts", "layer", "kind", "src_ip", "dst_ip", "dst_port", "bytes_out", "bytes_in", "duration",
    "user", "outcome", "method", "path", "status", "process",
)
EVIDENCE_RENAME = {"status": "http_status"}


def clip(s: str) -> str:
    """Cut a string to MAX_STR characters, marking the cut with an ellipsis."""
    return s if len(s) <= MAX_STR else s[: MAX_STR - 1] + "…"


def _s(x: Any) -> str | None:
    return None if x is None else clip(str(x))


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class Allowed:
    """Identifiers the analysis may mention: everything else is unknown.

    IPs, hostnames and accounts come only from *structured* fields (alert entity,
    targets, evidence src/dst, incident entities and users), never from scanning
    free text. An IP written inside an attacker-controlled username therefore
    does not become citable just because it appears in the evidence.
    """

    alert_ids: frozenset[str]
    tactics: frozenset[str]
    mitre_ids: frozenset[str]
    ips: frozenset[str]
    hostnames: frozenset[str]  # lower-cased
    accounts: frozenset[str]


@dataclass(frozen=True)
class EvidenceBundle:
    incident_id: str
    data: dict
    text: str  # canonical JSON: sorted keys, compact separators
    snapshot_hash: str  # SHA-256 of `text`
    omitted_alerts: int
    allowed: Allowed
    trimmed_for_size: bool = False  # a size budget cut evidence, explanation items or alerts


def _select(alerts: list[dict], origin_id: str | None, limit: int = MAX_ALERTS) -> list[dict]:
    """Up to `limit` alerts: the origin alert, then the strongest alert of each threat not yet covered, then
    the rest by severity; output in time order.

    The origin (earliest) alert is always kept because the incident title names its host. One alert per threat
    comes next so that a cut incident keeps every stage of its attack path: by severity alone, a kill chain cut
    to 7 alerts kept 6 lateral-movement alerts and lost its beacon, scan and brute force.
    """
    rank = sorted(alerts, key=lambda a: (-SEVERITY_RANK[a["severity"]], -a["confidence"], a["first_seen"], a["id"]))
    chosen = [a for a in alerts if a["id"] == origin_id][:1]
    covered = {a["threat"] for a in chosen}
    for a in rank:
        if a["threat"] not in covered:
            chosen.append(a)
            covered.add(a["threat"])
    picked = {a["id"] for a in chosen}
    chosen += [a for a in rank if a["id"] not in picked]
    chosen = chosen[:limit]
    return sorted(chosen, key=lambda a: (a["first_seen"], a["id"]))


def _evidence(ev: dict) -> dict:
    out: dict[str, Any] = {}
    for k in EVIDENCE_FIELDS:
        if ev.get(k) is None:
            continue
        v = ev[k]
        if k == "ts":
            v = iso(v)
        elif k == "duration":
            v = round(float(v), 3)
        elif isinstance(v, str):
            v = clip(v)
        out[EVIDENCE_RENAME.get(k, k)] = v
    return out


def _alert(a: dict, n_evidence: int = MAX_EVIDENCE, n_explanation: int = MAX_EXPLANATION) -> dict:
    return {
        "id": a["id"],
        "threat": a["threat"],
        "title": _s(a["title"]),
        "tactic": a["tactic"],
        "mitre": [{"id": m["id"], "name": m["name"]} for m in a["mitre"]],
        "severity": a["severity"],
        "confidence": a["confidence"],
        "detector": a["detector"],
        "entity": _s(a["entity"]),
        "hostname": _s(a["hostname"]),
        "role": a["role"],
        "first_seen": iso(a["first_seen"]),
        "last_seen": iso(a["last_seen"]),
        "event_count": a["event_count"],
        "layers": list(a["layers"]),
        "summary": _s(a["summary"]),
        "targets": [{"ip": _s(t["ip"]), "count": t["count"]} for t in a["targets"][:MAX_LIST]],
        "ports": list(a["ports"][:MAX_LIST]),
        "users": [_s(u) for u in a["users"][:MAX_LIST]],
        "compromised_users": [_s(u) for u in a["compromised_users"][:MAX_LIST]],
        "bytes_out": a["bytes_out"],
        "auth_failures": a["auth_failures"],
        "explanation": [
            {"feature": x["feature"], "description": _s(x["label"]), "value": _s(x["value"]),
             "weight": x["weight"], "method": x["method"]}
            for x in a["explanation"][:n_explanation]
        ],
        "evidence": [_evidence(ev) for ev in a["evidence"][-n_evidence:]],
    }


def build_bundle(snapshot: dict, max_chars: int | None = None) -> EvidenceBundle:
    """The bundle for a snapshot. With `max_chars`, trimmed until its JSON text fits (or nothing more can go).

    Without a budget the result is the same as before budgets existed, so the default limits stay the ceiling.
    """
    all_alerts = snapshot["alerts"]
    n_alerts = min(MAX_ALERTS, len(all_alerts))
    bundle = _assemble(snapshot, n_alerts, *TRIM_STEPS[0], trimmed=False)
    if max_chars is None or len(bundle.text) <= max_chars:
        return bundle
    for n_ev, n_ex in TRIM_STEPS[1:]:
        bundle = _assemble(snapshot, n_alerts, n_ev, n_ex, trimmed=True)
        if len(bundle.text) <= max_chars:
            return bundle
    n_ev, n_ex = TRIM_STEPS[-1]
    while n_alerts > 1:
        n_alerts -= 1
        bundle = _assemble(snapshot, n_alerts, n_ev, n_ex, trimmed=True)
        if len(bundle.text) <= max_chars:
            break
    return bundle  # possibly still over budget: one alert at the smallest level is as far as trimming goes


def _assemble(snapshot: dict, n_alerts: int, n_evidence: int, n_explanation: int, trimmed: bool) -> EvidenceBundle:
    inc = snapshot["incident"]
    all_alerts = snapshot["alerts"]
    origin = min(all_alerts, key=lambda a: (a["first_seen"], a["id"]))["id"] if all_alerts else None
    picked = [_alert(a, n_evidence, n_explanation) for a in _select(all_alerts, origin, n_alerts)]
    ids = [a["id"] for a in picked]
    id_set = set(ids)

    tactics = list(dict.fromkeys(a["tactic"] for a in picked))
    mitre = list({m["id"]: m for a in picked for m in a["mitre"]}.values())
    entities, seen_ip = [], set()
    for a in picked:
        if a["entity"] not in seen_ip:
            seen_ip.add(a["entity"])
            entities.append({"ip": a["entity"], "hostname": a["hostname"], "role": a["role"]})
    users = sorted({u for a in picked for u in a["compromised_users"]})[:MAX_INCIDENT_USERS]

    incident = {
        "id": inc["id"],
        "title": _s(inc["title"]),
        "severity": inc["severity"],
        "risk": inc["risk"],
        "confidence": inc["confidence"],
        "first_seen": iso(inc["first_seen"]),
        "last_seen": iso(inc["last_seen"]),
        "tactics": [t for t in inc["tactics"] if t in tactics],
        "entities": entities,
        "users": users,
        "layers": sorted({layer for a in picked for layer in a["layers"]}),
        "mitre": mitre,
        "story": [
            {"ts": iso(s["ts"]), "alert_id": s["alert_id"], "threat": s["threat"], "text": _s(s["text"])}
            for s in inc["story"] if s["alert_id"] in id_set
        ],
    }
    omitted = len(all_alerts) - len(picked)
    data = {
        "incident": incident,
        "alerts": picked,
        "coverage": {
            "alerts_total": len(all_alerts),
            "alerts_included": len(picked),
            "alerts_omitted": omitted,
            "evidence_per_alert": f"the most recent events only, at most {n_evidence} per alert",
            "max_string_chars": MAX_STR,
        },
    }
    if trimmed:
        data["coverage"]["trimmed_for_size"] = (
            f"cut to fit a size limit: at most {n_evidence} evidence events and {n_explanation} explanation items "
            f"per alert, and {n_alerts} of {len(all_alerts)} alerts"
        )
    text = json.dumps(data, sort_keys=True, ensure_ascii=False, separators=(",", ":"))

    ips = {e["ip"] for e in entities}
    hostnames = {e["hostname"] for e in entities if e["hostname"]}
    accounts = set(users)
    for a in picked:
        ips.add(a["entity"])
        ips.update(t["ip"] for t in a["targets"])
        if a["hostname"]:
            hostnames.add(a["hostname"])
        accounts.update(a["users"])
        accounts.update(a["compromised_users"])
        for ev in a["evidence"]:
            ips.update(ev[k] for k in ("src_ip", "dst_ip") if k in ev)
            if "user" in ev:
                accounts.add(ev["user"])
    allowed = Allowed(
        alert_ids=frozenset(ids),
        tactics=frozenset(tactics),
        mitre_ids=frozenset(m["id"] for m in mitre),
        ips=frozenset(ips),
        hostnames=frozenset(h.lower() for h in hostnames),
        accounts=frozenset(accounts),
    )
    return EvidenceBundle(
        incident_id=inc["id"], data=data, text=text,
        snapshot_hash=hashlib.sha256(text.encode("utf-8")).hexdigest(),
        omitted_alerts=omitted, allowed=allowed, trimmed_for_size=trimmed,
    )
