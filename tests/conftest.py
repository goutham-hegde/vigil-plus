import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from vigil.data import lanl
from vigil.data.fixture import write_fixture
from vigil.environment import Environment
from vigil.model import Detector


@pytest.fixture(scope="session")
def env() -> Environment:
    return Environment()


@pytest.fixture(scope="session")
def model_dir(tmp_path_factory) -> Path:
    """A small model trained once per test session (about a minute).

    Set VIGIL_TEST_MODEL_DIR to reuse an existing model and skip training.
    """
    existing = os.environ.get("VIGIL_TEST_MODEL_DIR")
    if existing:
        return Path(existing)
    out = tmp_path_factory.mktemp("model")
    subprocess.run([sys.executable, "-m", "vigil.train", "--quick", "--out", str(out)], check=True,
                   stdout=subprocess.DEVNULL)
    return out


@pytest.fixture(scope="session")
def detector(model_dir) -> Detector:
    return Detector.load(model_dir)


def build_lanl(root: Path, raw: Path) -> dict:
    """Ingest and build a LANL-format dataset under `root`; returns a benchmark config for it."""
    c = yaml.safe_load((lanl.REPO / "configs" / "fixture.yaml").read_text())
    c["data"].update(raw=str(raw), parquet=str(root / "parquet"), derived=str(root / "derived"))
    lanl.ingest(lanl.TABLES, raw, root / "parquet", log=lambda m: None)
    lanl.build_derived(lanl.connect(root / "parquet"), root / "derived", log=lambda m: None)
    return c


@pytest.fixture(scope="session")
def lanl_fixture(tmp_path_factory) -> tuple[Path, dict]:
    """The generated LANL-format dataset, ingested and built once per session."""
    root = tmp_path_factory.mktemp("lanl")
    return root, build_lanl(root, write_fixture(root / "raw"))


ANALYST_SIM_START = 1_767_605_400.0  # 2026-01-05 09:30 UTC, fixed so bundles are reproducible


def played_runtime(detector, env, seed: int = 7, scenario: str = "intrusion_chain", minutes: int = 50):
    """A Runtime that has played one scenario to completion, driven without the background loop."""
    import random

    from vigil.runtime import Runtime

    rt = Runtime(detector, env, speed=60, sim_start=ANALYST_SIM_START)
    rt.rng = random.Random(seed)
    rt.reset()
    rt.launch(scenario)
    for _ in range(minutes * 2):  # 30 simulated seconds per step
        rt.step(0.5)
    return rt


@pytest.fixture(scope="session")
def analyst_runtime(detector, env):
    """The full kill chain, played once per session for the analyst tests. Treat as read-only."""
    return played_runtime(detector, env)


@pytest.fixture(scope="session")
def chain_incident_id(analyst_runtime) -> str:
    incidents = analyst_runtime.engine.correlator.incidents.values()
    return max(incidents, key=lambda i: len(i.alert_ids)).id


@pytest.fixture(autouse=True)
def _no_llm_credentials(monkeypatch):
    """No test may reach a real LLM, even if the developer's shell has a key set."""
    for name in ("VIGIL_LLM_API_KEY", "VIGIL_LLM_MODEL", "VIGIL_LLM_TIMEOUT", "VIGIL_LLM_MAX_PER_MINUTE",
                 "VIGIL_LLM_MAX_BUNDLE_CHARS"):
        monkeypatch.delenv(name, raising=False)
