import copy
import json

import pytest

from vigil.analyst.context import Allowed
from vigil.analyst.schema import SUMMARY_MAX
from vigil.analyst.validate import fallback_reason, strip_fence, validate

ALLOWED = Allowed(
    alert_ids=frozenset({"AL-00001", "AL-00002"}),
    tactics=frozenset({"Credential Access", "Lateral Movement"}),
    mitre_ids=frozenset({"T1110", "T1021.002"}),
    ips=frozenset({"10.20.0.16", "10.10.1.21"}),
    hostnames=frozenset({"ws-0006", "file-02"}),
    accounts=frozenset({"zoe.003"}),
)

VALID = {
    "summary": "ws-0006 (10.20.0.16) brute-forced accounts (T1110), then moved to file-02 as zoe.003 (AL-00002).",
    "attack_path": [
        {"order": 1, "tactic": "Credential Access", "description": "Password spraying from 10.20.0.16.",
         "alert_ids": ["AL-00001"]},
        {"order": 2, "tactic": "Lateral Movement", "description": "SMB admin share use (T1021.002) to 10.10.1.21.",
         "alert_ids": ["AL-00002"]},
    ],
    "findings": [
        {"claim": "246 failed logins preceded one success.", "basis": "observed", "alert_ids": ["AL-00001"]},
        {"claim": "The account zoe.003 is likely compromised.", "basis": "inferred",
         "alert_ids": ["AL-00001", "AL-00002"]},
    ],
    "next_steps": [
        {"phase": "contain", "priority": 1, "action": "Isolate ws-0006.", "alert_ids": ["AL-00001"]},
        {"phase": "investigate", "priority": 2, "action": "Review zoe.003 sessions on file-02.",
         "alert_ids": ["AL-00002"]},
    ],
    "referenced": {"ips": ["10.20.0.16", "10.10.1.21"], "hostnames": ["WS-0006", "file-02"],
                   "accounts": ["zoe.003"], "mitre_ids": ["T1110", "T1021.002"]},
    "uncertainties": ["Evidence is a sample of recent events."],
}


def mutate(fn):
    d = copy.deepcopy(VALID)
    fn(d)
    return json.dumps(d)


def kinds(text):
    return {v.kind for v in validate(text, ALLOWED).violations}


def test_valid_answer_passes():
    result = validate(json.dumps(VALID), ALLOWED)
    assert result.ok, result.violations
    assert result.analysis.findings[1].basis == "inferred"


def test_one_code_fence_is_stripped_but_nothing_else_is_repaired():
    body = json.dumps(VALID)
    assert validate(f"```json\n{body}\n```", ALLOWED).ok
    assert validate(f"```\n{body}\n```", ALLOWED).ok
    assert kinds(f"Here is the analysis:\n{body}") == {"invalid_json"}
    assert kinds(body[:-1]) == {"invalid_json"}
    assert kinds(body.replace('"summary"', "'summary'", 1)) == {"invalid_json"}
    assert strip_fence("```json\n```json\n{}\n```\n```") == "```json\n{}\n```"


@pytest.mark.parametrize("fn", [
    lambda d: d.update(confidence=0.9),
    lambda d: d["findings"][0].update(severity="high"),
    lambda d: d["referenced"].update(domains=[]),
], ids=["top-level", "nested", "referenced"])
def test_extra_keys_are_rejected(fn):
    assert kinds(mutate(fn)) == {"schema"}


@pytest.mark.parametrize("fn", [
    lambda d: d["findings"][0].update(alert_ids=[]),
    lambda d: d["next_steps"][0].pop("alert_ids"),
    lambda d: d["attack_path"][0].update(alert_ids=[]),
], ids=["empty-finding", "missing-step", "empty-path"])
def test_missing_citation_is_rejected(fn):
    assert kinds(mutate(fn)) == {"schema"}


@pytest.mark.parametrize("fn", [
    lambda d: d.update(summary="x" * (SUMMARY_MAX + 1)),
    lambda d: d["findings"][0].update(claim="x" * 401),
    lambda d: d.update(findings=d["findings"] * 5),
    lambda d: d.update(uncertainties=["u"] * 6),
    lambda d: d.update(attack_path=[]),
    lambda d: d["findings"][0].update(claim="   "),
], ids=["summary", "claim", "too-many-findings", "too-many-uncertainties", "empty-path", "blank"])
def test_length_limits(fn):
    assert kinds(mutate(fn)) == {"schema"}


@pytest.mark.parametrize("fn", [
    lambda d: d["next_steps"][0].update(priority="1"),
    lambda d: d["findings"][0].update(basis="certain"),
    lambda d: d["next_steps"][0].update(phase="eradicate"),
    lambda d: d.update(referenced=[]),
], ids=["string-int", "basis", "phase", "referenced-type"])
def test_wrong_types_and_values_are_not_coerced(fn):
    assert kinds(mutate(fn)) == {"schema"}


def test_top_level_must_be_an_object():
    assert kinds("[]") == {"schema"}


def test_unknown_alert_id():
    assert kinds(mutate(lambda d: d["findings"][0]["alert_ids"].append("AL-00099"))) == {"unknown_alert_id"}
    assert kinds(mutate(lambda d: d.update(summary="See AL-00099 for details."))) == {"unknown_alert_id"}
    # Exact match only: no case folding or zero-padding games.
    assert kinds(mutate(lambda d: d["findings"][0].update(alert_ids=["al-00001"]))) == {"unknown_alert_id"}
    assert kinds(mutate(lambda d: d["findings"][0].update(alert_ids=["AL-1"]))) == {"unknown_alert_id"}


def test_unknown_ip_in_list_and_in_free_text():
    assert kinds(mutate(lambda d: d["referenced"]["ips"].append("10.20.0.99"))) == {"unknown_ip"}
    assert kinds(mutate(lambda d: d["findings"][0].update(claim="Traffic went to 8.8.8.8."))) == {"unknown_ip"}
    assert kinds(mutate(lambda d: d.update(uncertainties=["Maybe 10.20.0.161 too"]))) == {"unknown_ip"}
    # A longer near-miss is captured whole and rejected, not shortened into an allowed address.
    assert kinds(mutate(lambda d: d.update(summary="Host 10.20.0.1600 seen."))) == {"unknown_ip"}


def test_surrounding_punctuation_and_hostname_case_are_forgiven():
    ok = mutate(lambda d: d["referenced"].update(ips=["(10.20.0.16),"], hostnames=["File-02."]))
    assert validate(ok, ALLOWED).ok
    assert validate(mutate(lambda d: d.update(summary="Beacon from 10.20.0.16.")), ALLOWED).ok


def test_unknown_mitre_id():
    assert kinds(mutate(lambda d: d["referenced"]["mitre_ids"].append("T1059"))) == {"unknown_mitre"}
    assert kinds(mutate(lambda d: d["findings"][0].update(claim="Consistent with T1078."))) == {"unknown_mitre"}
    # A sub-technique is not allowed just because its parent is.
    assert kinds(mutate(lambda d: d["referenced"]["mitre_ids"].append("T1110.003"))) == {"unknown_mitre"}
    assert kinds(mutate(lambda d: d.update(summary="Spraying (T1110.003)."))) == {"unknown_mitre"}
    # ...nor the parent because a sub-technique is.
    assert kinds(mutate(lambda d: d.update(summary="Remote services (T1021)."))) == {"unknown_mitre"}


def test_unknown_tactic():
    assert kinds(mutate(lambda d: d["attack_path"][0].update(tactic="Exfiltration"))) == {"unknown_tactic"}
    assert validate(mutate(lambda d: d["attack_path"][0].update(tactic="credential access")), ALLOWED).ok


def test_unknown_hostname_and_account_in_lists():
    assert kinds(mutate(lambda d: d["referenced"]["hostnames"].append("dc-01"))) == {"unknown_hostname"}
    assert kinds(mutate(lambda d: d["referenced"]["accounts"].append("administrator"))) == {"unknown_account"}


def test_free_text_hostnames_are_not_checked():
    # A documented limit: invented hostnames and accounts in prose slip through.
    assert validate(mutate(lambda d: d.update(summary="Also check dc-99 and user root.")), ALLOWED).ok


def test_violations_are_typed_and_located():
    result = validate(mutate(lambda d: d["next_steps"][1].update(action="Block 1.2.3.4 and see AL-7.")), ALLOWED)
    assert sorted((v.kind, v.where, v.detail) for v in result.violations) == [
        ("unknown_alert_id", "next_steps[1].action", "AL-7"),
        ("unknown_ip", "next_steps[1].action", "1.2.3.4"),
    ]
    assert result.analysis is None


def test_fallback_reason_mapping():
    assert fallback_reason(validate("nope", ALLOWED).violations) == "invalid_json"
    assert fallback_reason(validate(mutate(lambda d: d.update(x=1)), ALLOWED).violations) == "schema_error"
    assert fallback_reason(validate(mutate(lambda d: d.update(summary="8.8.8.8")), ALLOWED).violations) \
        == "grounding_error"
