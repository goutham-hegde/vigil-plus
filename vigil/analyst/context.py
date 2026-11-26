"""Build the evidence bundle the LLM sees, from an explicit allowlist of fields.

The input is a `Runtime.analysis_snapshot()`: an incident plus its full alert
dicts. Those dicts carry simulation ground truth (`ground_truth`), analyst free
text (`notes`) and triage state, so nothing is passed through wholesale. Every
field in the bundle is picked by name below; a field added to `Alert.to_dict()`
later stays out until someone adds it here on purpose.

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


def _select(alerts: list[dict], origin_id: str | None) -> list[dict]:
    """Up to MAX_ALERTS alerts: the origin alert, then highest severity first; output in time order.

    The origin (earliest) alert is always kept because the incident title names its host.
    """
    rank = sorted(alerts, key=lambda a: (-SEVERITY_RANK[a["severity"]], -a["confidence"], a["first_seen"], a["id"]))
    chosen = [a for a in alerts if a["id"] == origin_id][:1]
    chosen += [a for a in rank if a["id"] != origin_id][: MAX_ALERTS - len(chosen)]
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


def _alert(a: dict) -> dict:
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
            for x in a["explanation"][:MAX_EXPLANATION]
        ],
        "evidence": [_evidence(ev) for ev in a["evidence"][-MAX_EVIDENCE:]],
    }


def build_bundle(snapshot: dict) -> EvidenceBundle:
    inc = snapshot["incident"]
    all_alerts = snapshot["alerts"]
    origin = min(all_alerts, key=lambda a: (a["first_seen"], a["id"]))["id"] if all_alerts else None
    picked = [_alert(a) for a in _select(all_alerts, origin)]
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
            "evidence_per_alert": f"the most recent events only, at most {MAX_EVIDENCE} per alert",
            "max_string_chars": MAX_STR,
        },
    }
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
        omitted_alerts=omitted, allowed=allowed,
    )
