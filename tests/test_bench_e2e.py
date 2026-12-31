"""The end-to-end bench: its plan, its arithmetic, that the chart's tenants and network rule fit it, and its load generator against
the fake model server. The cluster isn't needed."""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import bench_e2e as bench  # noqa: E402
import bench_e2e_load as pod  # noqa: E402
import bench_overhead as base  # noqa: E402

from gateway.config import GatewayConfig  # noqa: E402

CHART = ROOT / "charts/secure-ai-gateway"
DEFAULTS, LOCAL = (yaml.safe_load((CHART / name).read_text()) for name in ("values.yaml", "values-local.yaml"))


def test_the_plan():
    runs = base.matrix(bench.CELLS, 3)
    assert len(runs) == len(set(runs)) == 63 and 65 < bench.duration(runs) / 60 < 70
    for kind in ("whole", "stream"):
        first = [next(s for r, k, c, s in runs if (r, k, c) == (repeat, kind, 8)) for repeat in (1, 2, 3)]
        assert len(set(first)) == 3  # another setting goes first each time
    work = bench.plan(runs)
    assert work["runs"][0]["name"] == "" and [r["name"] for r in work["runs"][1:]] == [base.name(*r) for r in runs]
    assert all((r["url"] == bench.VLLM) == ("direct" in r["name"] or not r["name"]) for r in work["runs"])
    assert len(json.dumps(bench.job("x:y", work))) < 100_000  # a process argument or variable may have 128 KiB


def test_the_plan_for_the_holdback():
    runs = base.matrix(bench.HOLDBACK, 3)
    assert len(runs) == len(set(runs)) == 24 and 25 < bench.duration(runs) / 60 < 32 and {(k, c) for _, k, c, _ in runs} == {("stream", 1), ("stream", 8)}
    assert [next(s for r, _, c, s in runs if (r, c) == (n, 8)) for n in (1, 2, 3)] == ["direct", "hold-64", "hold-128"]
    assert [p["setting"] for p in bench.plan(runs)["probes"]] == ["direct", "hold-64", "hold-128", "hold-256"]


def test_the_chart_has_the_tenants_and_lets_the_job_through():
    cfg = GatewayConfig.model_validate({**DEFAULTS["config"], **LOCAL["config"]})
    tenants = {t.name: t for t in cfg.tenants}
    got = {}
    for setting, (_, tenant, probes) in bench.SETTINGS.items():
        if tenant:
            t = tenants[tenant]
            assert t.key_sha256 == [hashlib.sha256(bench.key(tenant).encode()).hexdigest()] and t.models == [bench.MODEL]
            policy = cfg.input_policy_for(t)
            looks = [any(policy.action(c) != "off" for c in ("secrets", "pii", "injection")), cfg.output_policy_for(t) is not None]
            got[setting] = looks
            assert probes == [400 if x else 200 for x in looks]
    assert got == {"off": [False, False], "input": [True, False], **dict.fromkeys(("input-output", "hold-64", "hold-128", "hold-256"), [True, True])}
    assert {s: cfg.stream_holdback_for(tenants[bench.SETTINGS[s][1]]) for s in got if s.startswith("hold")} == {"hold-64": 64, "hold-128": 128, "hold-256": 256}
    assert cfg.stream_holdback_for(tenants["demo"]) == 256
    as_deployed, demo = tenants["bench-all"], tenants["demo"]
    assert (cfg.input_policy_for(as_deployed), cfg.output_policy_for(as_deployed)) == (cfg.input_policy_for(demo), cfg.output_policy_for(demo))
    assert bench.LABELS in LOCAL["upstreamLockdown"]["allowPodSelectors"]
    job = bench.job("x:y", {})
    assert job["spec"]["template"]["metadata"]["labels"] == bench.LABELS


def test_the_share_of_a_request_inside_the_window():
    assert [pod.share(s, d, 10, 20) for s, d in ((11, 13), (9, 11), (18, 22), (0, 40), (1, 5), (21, 25))] == [1, 0.5, 0.5, 0.25, 0, 0]


@pytest.fixture(scope="module")
def model(tmp_path_factory):
    port = 19183
    with base.server("bench_upstream:app", port, tmp_path_factory.mktemp("log") / "u.log"):
        yield f"http://127.0.0.1:{port}"


def generate(model, *runs, tokens=100, **probe):
    runs = [{"name": n, "url": model, "key": "k", "kind": k, "clients": 4, "warmup_s": warmup, "window_s": seconds} for n, k, warmup, seconds in runs]
    work = {"body": {"max_tokens": tokens}, "health": [f"{model}/health"], "runs": runs,
            "probes": [{"setting": "x", "url": model, "key": "k", "bodies": [{}], "want": [200], **probe}]}
    return subprocess.run([sys.executable, "-c", (ROOT / "scripts/bench_e2e_load.py").read_text()], env={**os.environ, "PLAN": json.dumps(work)},
                          capture_output=True, text=True, timeout=60)


def test_the_load_generator(model):
    r = generate(model, ("", "whole", 0, 0.1), ("w", "whole", 0.3, 1), ("s", "stream", 1, 1.7))
    first, *results, last = r.stdout.splitlines()
    assert (r.returncode, first, last) == (0, "READY", "DONE"), r.stderr
    whole, stream = (json.loads(x.removeprefix("RESULT ")) for x in results)
    assert (whole["name"], stream["name"]) == ("w", "s")
    for x, seconds in ((whole, 0.050), (stream, 0.545)):
        assert x["errors"] == {} and x["errors_outside_window"] == 0 and len(x["total_ms"]) == x["requests"] > 4
        assert seconds * 1000 - 5 <= min(x["total_ms"]) and max(x["total_ms"]) < seconds * 1000 + 200
        assert 0.6 < x["output_tokens_per_second"] / (4 * 100 / seconds) <= 1.01
    assert whole["first_text_ms"] == [] and 45 <= min(stream["first_text_ms"]) and max(stream["first_text_ms"]) < 250


def test_an_answer_of_another_length_is_an_error_and_a_wrong_setting_stops_everything(model):
    r = generate(model, ("w", "whole", 0, 0.6), tokens=99)
    assert json.loads(r.stdout.splitlines()[1].removeprefix("RESULT "))["errors"].keys() == {"another number of tokens"}
    r = generate(model, ("w", "whole", 0, 0.6), want=[400])
    assert r.returncode == 1 and "RESULT" not in r.stdout and "setting x: the probes got [200] instead of [400]" in r.stderr


def test_the_summary_pairs_repeats(tmp_path):
    def write(repeat, setting, ms):
        base.save(tmp_path / base.name(repeat, "whole", 8, setting), {
            "repeat": repeat, "kind": "whole", "clients": 8, "setting": setting, "commit": "c" * 40, "gateway_image": "gateway:abc", "requests": 3,
            "errors": {}, "errors_outside_window": 0, "output_tokens_per_second": 500.0, "load_cpu_share": 0.05, "total_ms": ms, "first_text_ms": [],
            "gateway_cpu_share": 0.1, "gpu": {"clocks.sm": 2000.0 + repeat, "power.draw": 120.0, "temperature.gpu": 60.0}})
    for r, direct, through in ((1, 2000.0, 2005.0), (2, 2100.0, 2098.0), (3, 2000.0, 2009.0)):
        write(r, "direct", [direct - 10, direct, direct + 50])
        write(r, "input-output", [through - 10, through, through + 60])
    state = {"at": "now", "load_average": [1, 2, 3], "top_cpu": [], "power_plan": "Balanced", "on_ac": True, "gpu": {"clocks.sm": 2000.0},
             "pods": [{"pod": "default/x", "phase": "Running", "restarts": 2}]}
    base.save(tmp_path / "session-1.json", {"machine": {"cpu": "CPU", "logical_cpus": 2}, "start": state, "end": state, "minutes": 1, "failed_runs": 0,
                                            "deployed": {"helm_revision": "10", "vllm_image": "vllm:1", "vllm_args": ["--model", "m"]},
                                            "access_log": {"bench-all": {"requests": 9, "status 200": 7, "status 400": 2, "with_findings": 0, "with_an_outcome": 0}}})
    (tmp_path / "redteam-64.json").write_text(json.dumps({"holdback": 64, "cases": {"D24": {"status": "FAILED", "actual": "x", "stream": True}}}))  # no run
    bench.summary(tmp_path)
    text = (tmp_path / "summary.md").read_text()
    assert "from the 6 raw files" in text and "| D24 | not blocked: x |" in text
    assert "| 8 | Direct, no gateway | 2000 (2000 to 2100) | 2050 (2050 to 2150) | - | - | 500 (500 to 500) | - | 0 | 3 |" in text
    # 5, -2 and 9 ms: compared with the direct run of the same repeat, not with the median of all direct runs.
    assert "| 8 | Input + output, as deployed | 2009 | 2069 | 5.0 (-2.0 to 9.0) | 15.0 (8.0 to 19.0) | 500 (500 to 500) | 10% | 0 | 3 |" in text
    assert "clock 2001 to 2003 MHz" in text and "9 requests of the bench tenants, 2 without status 200" in text


def test_the_attacks_in_the_holdback_summary(tmp_path):
    assert bench.attacks(tmp_path) == []
    for size, status, actual in ((128, "blocked", "fine"), (64, "FAILED", "returned: a token")):
        cases = {"D01": {"status": "blocked", "actual": "x", "stream": False}, "D24": {"status": status, "actual": actual, "stream": True}}
        (tmp_path / f"redteam-{size}.json").write_text(json.dumps({"holdback": size, "cases": cases}))
    text = "\n".join(bench.attacks(tmp_path))
    assert "| Case | 64 | 128 |" in text and "| D24 | not blocked: returned: a token | blocked |" in text and "D01" not in text
    assert "The other 1 cases inspect no stream; they came out the same" in text
