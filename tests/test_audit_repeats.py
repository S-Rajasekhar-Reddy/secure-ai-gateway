"""Refusals and model lists that come in floods: the first per client address or tenant and minute is written, the rest are
counted."""
import asyncio
import json
import logging

import httpx
import pytest

from gateway import audit, client_ref
from gateway.asgi import create_starlette_app
from gateway.config import AuditSettings

from .conftest import KEY_A, KEY_B, make_cfg
from .test_audit import CHAT, EMAIL, Collected, break_writes, cfg_with, chat, events, verify
from .test_mcp import mcp_cfg

BAD = {"authorization": "Bearer sk-gw-nope"}
ADDRESS = "203.0.113.7"  # reserved for documentation
KEY = "test-address-key-0123"
REF = "7a6f827b496cf6be"  # printf %s 203.0.113.7 | openssl dgst -sha256 -hmac test-address-key-0123


@pytest.fixture(autouse=True)
def address_key(monkeypatch):
    monkeypatch.setenv("AUDIT_ADDRESS_KEY", KEY)


class Gateway:
    """A running gateway that can be called from any address, on one event loop, as uvicorn runs it."""

    def __init__(self, app):
        self.app, self.audit = app, app.state.gw.audit

    async def call(self, method="GET", path="/v1/models", *, address=ADDRESS, **kw):
        transport = httpx.ASGITransport(self.app, client=(address, 40_000))
        async with httpx.AsyncClient(transport=transport, base_url="http://gw") as c:
            return await c.request(method, path, **kw)


def run(cfg, use, exporter=None):
    """Start a gateway, await use(gateway), stop it."""
    async def main():
        app = create_starlette_app(cfg, transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"choices": []})))
        async with app.router.lifespan_context(app):
            app.state.gw.audit._exporter = exporter
            return await use(Gateway(app))
    return asyncio.run(main())


def names(tmp_path):
    return [e["event"] for e in events(tmp_path)][1:]


def summaries(tmp_path):
    return [e for e in events(tmp_path) if e["event"] == "refusals.repeated"]


def test_the_first_is_written_and_the_rest_are_counted(tmp_path):
    async def use(gw):
        first = await gw.call(headers=BAD)
        assert names(tmp_path) == ["auth.denied", "request.completed"]
        for r in (await gw.call(headers=BAD), await gw.call(), await gw.call("POST", CHAT, json=chat(), headers=BAD)):
            assert r.status_code == 401 and r.json()["error"].keys() == first.json()["error"].keys()
        assert len(names(tmp_path)) == 2
    run(cfg_with(tmp_path), use)
    *_, last = events(tmp_path)
    assert names(tmp_path) == ["auth.denied", "request.completed", "refusals.repeated"]
    assert (last["count"], last["decision"], last["reason"], last["client_ref"]) == (3, "deny", "repeated_refusals", REF)
    assert last["reasons"] == {"invalid_api_key": 2, "missing_api_key": 1} and last["paths"] == {"/v1/models": 2, CHAT: 1}
    assert events(tmp_path)[0]["ts"] <= last["since"] <= last["ts"]
    assert verify(tmp_path)[0] == 0


def test_the_count_is_written_before_the_last_checkpoint(tmp_path):
    got = Collected()
    logs = tmp_path / "logs"
    logs.mkdir()

    async def main():
        a = audit.AuditLog(AuditSettings(directory=str(logs)), "0" * 64, got.exporter)
        a.start()
        from gateway.errors import GatewayError
        e, fields = GatewayError(401, "invalid_api_key", "x"), {"path": "/v1/models"}
        assert not a.only_counted(e, fields, ADDRESS) and a.refused(e, fields, ADDRESS)
        assert a.only_counted(e, fields, ADDRESS)
        await a.stop()
    asyncio.run(main())
    assert events(logs)[-1]["event"] == "refusals.repeated"
    assert got.points()[-1]["audit.seq"] == events(logs)[-1]["seq"]
    assert verify(logs, "--checkpoints", got.save(tmp_path / "points.jsonl"))[0] == 0


def test_the_address_is_only_in_the_access_log(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="gateway.access")

    async def use(gw):
        for _ in range(3):
            await gw.call(headers=BAD)
        await gw.call(headers={"authorization": f"Bearer {KEY_A}"})
    run(cfg_with(tmp_path), use)
    text = next(tmp_path.glob("audit-*")).read_text()
    assert ADDRESS not in text and "client_address" not in text
    assert events(tmp_path)[1]["client_ref"] == REF
    lines = [json.loads(r.getMessage()) for r in caplog.records if r.name == "gateway.access"]
    assert [(x.get("client_address"), x.get("audit_counted")) for x in lines] == \
        [(ADDRESS, None), (ADDRESS, True), (ADDRESS, True), (None, None)]  # a caller with a tenant is known by that


def test_x_forwarded_for_changes_nothing(tmp_path):
    async def use(gw):
        for i in range(5):
            await gw.call(headers={**BAD, "x-forwarded-for": f"198.51.100.{i}", "forwarded": f"for=198.51.100.{i}"})
    run(cfg_with(tmp_path), use)
    assert [(e["client_ref"], e["count"]) for e in summaries(tmp_path)] == [(REF, 4)]


def test_an_ipv6_client_is_its_64(tmp_path):
    async def use(gw):
        for a in ("2001:db8:1:2::1", "2001:db8:1:2:ffff::9", "2001:db8:1:3::1", ADDRESS, f"::ffff:{ADDRESS}"):
            await gw.call(headers=BAD, address=a)
    run(cfg_with(tmp_path), use)
    assert names(tmp_path).count("auth.denied") == 3
    assert [(e["client_ref"], e["count"]) for e in summaries(tmp_path)] == \
        [(client_ref.client_ref(KEY.encode(), "2001:db8:1:2::"), 1), (REF, 1)]


def test_more_addresses_than_are_told_apart(tmp_path):
    n = audit._MAX_ADDRESSES

    async def use(gw):
        for i in range(n + 20):
            await gw.call(headers=BAD, address=f"198.51.{i // 250}.{i % 250}")
        await gw.call(headers=BAD, address="198.51.0.0")  # one of the first: still told apart
    run(cfg_with(tmp_path), use)
    assert names(tmp_path).count("auth.denied") == n + 1  # and the first of the others
    assert [(e["client_ref"] == "others", e["count"]) for e in summaries(tmp_path)] == [(False, 1), (True, 19)]


def test_429s_are_counted_per_tenant(tmp_path):
    async def use(gw):
        for key, n in ((KEY_A, 4), (KEY_B, 3), (KEY_A, 1)):
            for i in range(n):  # wherever they come from
                r = await gw.call("POST", CHAT, address=f"198.51.100.{i}", headers={"authorization": f"Bearer {key}"}, json=chat("hi", "m"))
        assert r.status_code == 429 and "retry-after" in r.headers
    cfg = cfg_with(tmp_path, default_limits={"requests_per_minute": 1, "tokens_per_minute": 100_000})
    run(cfg, use)
    assert names(tmp_path).count("ratelimit.denied") == 2
    got = [(e["tenant"], e["count"], e["reasons"]) for e in summaries(tmp_path)]
    assert got == [("team-a", 3, {"requests_rate_limit_exceeded": 3}), ("team-b", 1, {"requests_rate_limit_exceeded": 1})]
    assert not any("client_ref" in e for e in events(tmp_path))


def test_a_429_after_a_finding_is_written_in_full(tmp_path):
    async def use(gw):
        h = {"authorization": f"Bearer {KEY_A}"}
        for text in ("hi", "hi", "hi", EMAIL):
            r = await gw.call("POST", CHAT, headers=h, json=chat(text, max_tokens=1000))
        assert r.status_code == 429
    run(cfg_with(tmp_path, default_limits={"requests_per_minute": 100, "tokens_per_minute": 1200}), use)
    assert names(tmp_path)[-4:-1] == ["inspection.input", "ratelimit.denied", "request.completed"]
    assert summaries(tmp_path)[0]["count"] == 1 and summaries(tmp_path)[0]["reasons"] == {"tokens_rate_limit_exceeded": 1}


def test_refusals_of_the_mcp_proxy_before_the_key(tmp_path):
    async def use(gw):
        rs = [await gw.call("POST", "/mcp/tools", headers={"origin": "https://evil.example"}, json={}) for _ in range(3)]
        assert rs[0].json()["error"]["code"] == rs[2].json()["error"]["code"] == -31403
        assert (await gw.call("GET", "/mcp/tools")).status_code == 405
    run(mcp_cfg(tmp_path), use)
    assert names(tmp_path) == ["mcp.denied", "request.completed", "refusals.repeated"]
    assert summaries(tmp_path)[0]["count"] == 3 and summaries(tmp_path)[0]["paths"] == {"/mcp/{server}": 3}


def test_the_window_ends_by_itself_and_a_new_one_starts(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "_REPEAT_WINDOW_S", 0.2)

    async def use(gw):
        for _ in range(3):
            await gw.call(headers=BAD)
        await asyncio.sleep(0.4)
        assert names(tmp_path) == ["auth.denied", "request.completed", "refusals.repeated"]
        assert gw.audit._window is None  # nothing left to wait for
        await gw.call(headers=BAD)
        await asyncio.sleep(0.4)
    run(cfg_with(tmp_path), use)
    assert names(tmp_path)[3:] == ["auth.denied", "request.completed"]  # refused once: no summary
    assert verify(tmp_path)[0] == 0


def test_counts_that_cant_be_written_are_kept(tmp_path, monkeypatch, caplog):
    monkeypatch.setattr(audit, "_REPEAT_WINDOW_S", 0.1)

    async def use(gw):
        await gw.call(headers=BAD)
        assert (await gw.call(headers=BAD)).status_code == 401
        repair = break_writes(monkeypatch)
        await asyncio.sleep(0.15)
        assert summaries(tmp_path) == []
        assert (await gw.call(headers=BAD)).status_code == 401  # still counted: the disk may be full because of this caller
        assert (await gw.call(headers=BAD, address="198.51.100.1")).status_code == 503  # a new one can't be recorded
        repair()
        await asyncio.sleep(0.2)
    run(cfg_with(tmp_path), use)
    assert [e["count"] for e in summaries(tmp_path)] == [2]
    assert "their counts are kept" in caplog.text
    assert verify(tmp_path)[0] == 0


def lists(tmp_path):
    return [e for e in events(tmp_path) if e["event"] == "requests.repeated"]


def test_model_lists_are_counted_per_tenant(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="gateway.access")

    async def use(gw):
        for key, n in ((KEY_A, 4), (KEY_B, 2), (KEY_A, 1)):
            for i in range(n):  # wherever they come from
                r = await gw.call(address=f"198.51.100.{i}", headers={"authorization": f"Bearer {key}"})
                assert r.status_code == 200 and r.json()["data"]
        await gw.call(headers=BAD)
        assert (await gw.call("POST", CHAT, headers={"authorization": f"Bearer {KEY_A}"}, json=chat())).status_code == 200
    run(cfg_with(tmp_path), use)
    assert names(tmp_path) == ["request.completed"] * 2 + ["auth.denied"] + ["request.completed"] * 2 + ["requests.repeated"] * 2
    assert [(e["tenant"], e["count"]) for e in lists(tmp_path)] == [("team-a", 4), ("team-b", 1)]
    for e in lists(tmp_path):
        assert (e["decision"], e["reason"], e["paths"]) == ("allow", "repeated_model_lists", {"/v1/models": e["count"]})
        assert "reasons" not in e and "client_ref" not in e
    lines = [json.loads(r.getMessage()) for r in caplog.records if r.name == "gateway.access"]
    assert len(lines) == 9 and sum(x.get("audit_counted", False) for x in lines) == 5
    assert verify(tmp_path)[0] == 0


def test_model_lists_and_429s_of_a_tenant_have_counts_of_their_own(tmp_path):
    async def use(gw):
        h = {"authorization": f"Bearer {KEY_A}"}
        for _ in range(3):
            assert (await gw.call(headers=h)).status_code == 200
            await gw.call("POST", CHAT, headers=h, json=chat("hi", "m"))
    run(cfg_with(tmp_path, default_limits={"requests_per_minute": 1, "tokens_per_minute": 100_000}), use)
    assert [e["count"] for e in lists(tmp_path)] == [2] and [e["count"] for e in summaries(tmp_path)] == [1]


def test_a_model_list_every_minute_is_written_each_time(tmp_path, monkeypatch):
    monkeypatch.setattr(audit, "_REPEAT_WINDOW_S", 0.1)

    async def use(gw):
        for _ in range(2):
            await gw.call(headers={"authorization": f"Bearer {KEY_A}"})
            await asyncio.sleep(0.2)
        assert gw.audit._window is None
    run(cfg_with(tmp_path), use)
    assert names(tmp_path) == ["request.completed"] * 2


def test_no_model_list_goes_out_uncounted_while_events_are_lost(tmp_path, monkeypatch):
    async def use(gw):
        h = {"authorization": f"Bearer {KEY_A}"}
        assert [(await gw.call(headers=h)).status_code for _ in range(2)] == [200, 200]
        repair = break_writes(monkeypatch)
        assert (await gw.call(headers={"authorization": f"Bearer {KEY_B}"})).status_code == 503  # the gateway learns of it
        assert (await gw.call(headers=h)).status_code == 503
        repair()
        assert [(await gw.call(headers=h)).status_code for _ in range(2)] == [200, 200]
    run(cfg_with(tmp_path), use)
    assert names(tmp_path) == ["request.completed", "audit.recovered", "request.completed", "requests.repeated"]
    assert [e["count"] for e in lists(tmp_path)] == [2]  # one before, one after
    assert verify(tmp_path)[0] == 0


def test_without_the_key_there_is_no_hash(tmp_path, monkeypatch, caplog):
    monkeypatch.delenv("AUDIT_ADDRESS_KEY")

    async def use(gw):
        for a in (ADDRESS, ADDRESS, "198.51.100.1"):
            await gw.call(headers=BAD, address=a)
    run(cfg_with(tmp_path), use)
    assert names(tmp_path).count("auth.denied") == 2 and [e["count"] for e in summaries(tmp_path)] == [1]
    assert not any("client_ref" in e for e in events(tmp_path)) and "AUDIT_ADDRESS_KEY is not set" in caplog.text


def test_a_short_key_is_refused(tmp_path, monkeypatch):
    monkeypatch.setenv("AUDIT_ADDRESS_KEY", "short")
    with pytest.raises(RuntimeError, match="at least 16 characters"):
        run(cfg_with(tmp_path), None)


def test_with_the_audit_log_off_nothing_is_counted():
    async def use(gw):
        for _ in range(3):
            assert (await gw.call(headers=BAD)).status_code == 401
            assert (await gw.call(headers={"authorization": f"Bearer {KEY_A}"})).status_code == 200
        assert gw.audit._repeats == {} and gw.audit._window is None
    run(make_cfg(), use)


def test_the_command_that_checks_an_address(tmp_path, monkeypatch, capsys):
    f = tmp_path / "gateway.yaml"
    f.write_text(json.dumps(make_cfg().model_dump(mode="json")))
    monkeypatch.setenv("GATEWAY_CONFIG", str(f))
    assert client_ref.main([ADDRESS]) == 0 and capsys.readouterr().out == REF + "\n"
    assert client_ref.main(["2001:db8::1"]) == 0
    assert client_ref.main([]) == client_ref.main(["nonsense"]) == 2
    monkeypatch.delenv("AUDIT_ADDRESS_KEY")
    assert client_ref.main([ADDRESS]) == 1
