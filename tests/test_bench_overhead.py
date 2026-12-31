"""The latency bench: what it plans, how it calculates, and that its settings and texts are what they claim. The load itself isn't run here."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import bench_overhead as bench  # noqa: E402
import bench_upstream as fake  # noqa: E402

from gateway.config import GatewayConfig  # noqa: E402
from gateway.detectors import scan_whole  # noqa: E402
from gateway.injection import score  # noqa: E402


def test_the_plan():
    runs = bench.matrix(bench.MAIN, 3)
    assert len(runs) == len(set(runs)) == 102 and 60 < bench.duration(runs) / 60 < 65
    for repeat in (1, 2, 3):
        assert sorted(r[1:] for r in runs if r[0] == repeat) == sorted((k, c, s) for (k, s), cs in bench.MAIN.items() for c in cs)
    first = [next(s for r, k, c, s in runs if (r, k, c) == (repeat, "whole", 8)) for repeat in (1, 2, 3)]
    assert len(set(first)) == 3  # another setting goes first each time
    assert len(bench.matrix(bench.DIAGNOSTIC, 3)) == 18


def test_quantiles_against_a_known_list():
    xs = [float(x) for x in range(1, 101)]
    assert (bench.quantile(xs, 0.5), bench.quantile(xs, 0.99), bench.quantile([7.0], 0.99)) == (50, 99, 7)
    got = bench.stats([0.003, 0.001, 0.002])
    assert (got["p50"], got["p99"], got["mean"], got["max"]) == (2, 3, 2, 3)
    assert got["histogram_0.1ms"] == {"1.0": 1, "2.0": 1, "3.0": 1}


def test_the_settings_are_what_their_names_say():
    got = {}
    for name in set(bench.SETTINGS) - {"direct"}:
        cfg = GatewayConfig.model_validate(bench.gateway_config(name, "/tmp/audit"))
        tenant = cfg.tenants[0]
        got[name] = (cfg.input_policy_for(tenant) is not None, cfg.output_policy_for(tenant) is not None,
                     cfg.tracing.otlp_endpoint is not None, cfg.audit.directory == "/tmp/audit")
        assert cfg.rate_limit.backend == "redis"
    assert got == {"off": (False, False, False, False), "input": (True, False, False, False), "input-output": (True, True, False, False),
                   "tracing": (True, True, True, False), "audit": (True, True, False, True), "all": (True, True, True, True),
                   "all-pool100": (True, True, True, True)}


def test_the_texts_have_nothing_to_redact():
    assert len(bench.PROMPT) == 2000 and len(fake.TEXT) == 500 and len(fake.EVENTS) == 100
    assert not scan_whole(bench.PROMPT) and not scan_whole(fake.TEXT) and not score(bench.PROMPT)[0]
    streamed = "".join(json.loads(e[6:])["choices"][0]["delta"]["content"] for e in fake.EVENTS)
    assert streamed == json.loads(fake.WHOLE)["choices"][0]["message"]["content"] == fake.TEXT
    assert bench._TEXT.search(fake.EVENTS[0]) and not bench._TEXT.search(b'{"delta":{"content":""}}')


@pytest.fixture
def results(tmp_path):
    """Three repeats of two settings, with p50s that are easy to check by hand."""
    def write(repeat, setting, p50, **extra):
        ms = {"p50": p50, "p99": p50 + 10, "mean": p50 + 1, "max": p50 + 20}
        x = {"repeat": repeat, "kind": "whole", "clients": 8, "setting": setting, "commit": "c" * 40, "requests": 100, "errors": {},
             "requests_per_second": 10.0, "cpu_share": {"upstream": 0.1}, "total_ms": ms, **extra}
        bench.save(tmp_path / "main" / bench.name(repeat, "whole", 8, setting), x)
    for r, direct, through in ((1, 50.0, 55.0), (2, 60.0, 62.0), (3, 50.0, 53.0)):
        write(r, "direct", direct)
        write(r, "all", through, cpu_share={"upstream": 0.1, "gateway": 0.5}, errors={"ReadError": 1} if r == 2 else {})
    state = {"at": "now", "load_average": [1, 2, 3], "top_cpu": [{"process": "k3s-server", "cpu_percent": 12.0}], "power_plan": "Balanced", "on_ac": True}
    machine = {"cpu": "CPU", "logical_cpus": 2, "wsl2": True, "python": "3", "governor": "not visible", "redis_server": "Redis 7"}
    bench.save(tmp_path / "main" / "session-1.json", {"machine": machine, "start": state, "end": state, "minutes": 1, "failed_runs": 0})
    return tmp_path


@pytest.mark.parametrize("added,errors,code,says", [
    (10.2, {}, 0, "added 10.2 ms (limit 30); errors 0; gateway CPU 74%: ok"), (30.0, {}, 0, "ok"),
    (30.1, {}, 1, "FAILED, more than 30 ms added"), (1.0, {"status 502": 2}, 1, "errors 2; gateway CPU 74%: FAILED, requests failed")])
def test_the_smoke_fails_above_its_limit(capsys, added, errors, code, says):
    direct, through = ({"total_ms": {"p50": p50}, "errors": e, "cpu_share": {"gateway": 0.74}} for p50, e in ((50.0, {}), (50.0 + added, errors)))
    assert bench.judge(direct, through) == code
    assert says in capsys.readouterr().out


def test_added_time_is_paired_by_repeat(results):
    bench.summary("main", results)
    text = (results / "summary.md").read_text()
    # 5, 2 and 3 ms: compared with the direct run of the same repeat, not with the median of all direct runs.
    assert "| 8 | Everything on, as deployed | 55.0 | 65.0 | 56.0 | 3.0 (2.0 to 5.0) | 3.0 (2.0 to 5.0) | 3.0 (2.0 to 5.0) | 10 | 50% | 1 | 100 |" in text
    assert "| 8 | Direct, no gateway | 50.0 | 60.0 | 51.0 | - | - | - | 10 | - | 0 | 100 |" in text
    assert "on AC" in text and "k3s-server 12%" in text and "Repeats per row: 0 to 3" in text  # most rows are missing here
