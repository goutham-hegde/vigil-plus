import threading

import pytest
from analyst_fakes import FakeClient, valid_reply
from conftest import played_runtime
from fastapi.testclient import TestClient

from vigil.analyst.schema import AnalysisResponse
from vigil.analyst.service import AnalystService, Settings
from vigil.api import create_app


@pytest.fixture(scope="module")
def played(detector, env):
    rt = played_runtime(detector, env)
    incident_id = max(rt.engine.correlator.incidents.values(), key=lambda i: len(i.alert_ids)).id
    return rt, incident_id


def app_client(runtime, analyst):
    return TestClient(create_app(runtime, start_loop=False, analyst=analyst))


def test_analysis_with_llm(played):
    rt, iid = played
    client = FakeClient(valid_reply(rt.analysis_snapshot(iid)))
    with app_client(rt, AnalystService(client, Settings("k", "fake-model"))) as c:
        res = c.post(f"/api/incidents/{iid}/analysis")
        assert res.status_code == 200
        body = res.json()
        assert set(body) == set(AnalysisResponse.model_fields)
        assert (body["source"], body["model"], body["incident_id"], body["cached"]) == ("llm", "fake-model", iid, False)
        assert c.post(f"/api/incidents/{iid}/analysis").json()["cached"] is True
        assert c.post(f"/api/incidents/{iid}/analysis", params={"refresh": "true"}).json()["cached"] is False
        assert len(client.calls) == 2


def test_analysis_falls_back_with_200(played):
    rt, iid = played
    with app_client(rt, AnalystService(None)) as c:
        body = c.post(f"/api/incidents/{iid}/analysis").json()
        assert (body["source"], body["fallback_reason"], body["model"]) == ("template", "disabled", None)
    with app_client(rt, AnalystService(FakeClient("not json"), Settings("k", "fake-model"),
                                       sleep=lambda s: None)) as c:
        res = c.post(f"/api/incidents/{iid}/analysis")
        assert res.status_code == 200 and res.json()["fallback_reason"] == "invalid_json"


def test_unknown_incident_is_404(played):
    rt, _ = played
    with app_client(rt, AnalystService(None)) as c:
        assert c.post("/api/incidents/IN-9999/analysis").status_code == 404


def test_default_app_has_analyst_disabled(played):
    rt, iid = played
    with TestClient(create_app(rt, start_loop=False)) as c:  # existing call style still works
        assert c.post(f"/api/incidents/{iid}/analysis").json()["fallback_reason"] == "disabled"


def test_engine_lock_is_free_during_the_llm_call(played):
    rt, iid = played
    seen = []

    def probe():
        # From another thread: an RLock held by the request thread would refuse this.
        def try_lock():
            got = rt._lock.acquire(blocking=False)
            seen.append(got)
            if got:
                rt._lock.release()

        t = threading.Thread(target=try_lock)
        t.start()
        t.join(5)

    client = FakeClient(valid_reply(rt.analysis_snapshot(iid)), on_call=probe)
    with app_client(rt, AnalystService(client, Settings("k", "fake-model"))) as c:
        assert c.post(f"/api/incidents/{iid}/analysis").json()["source"] == "llm"
    assert seen == [True]
