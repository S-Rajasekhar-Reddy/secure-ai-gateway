"""Whose X-Forwarded-For is believed, on the gateway as its image starts it (uvicorn's own setting, FORWARDED_ALLOW_IPS). The test's
connection comes from 127.0.0.1."""
import httpx
import pytest

from gateway import client_ref

from .image_command import dockerfile, gateway
from .test_audit import cfg_with, events, verify

KEY = "test-address-key-0123"
OTHER_PROXY = "10.42.0.9"


def ref(address: str) -> str:
    return client_ref.client_ref(KEY.encode(), address)


def refused(folder, *headers: list[tuple[str, str]], trusted: str | None) -> tuple[list, list, list]:
    """Send a request with a bad key per set of headers. (addresses in the access log, client_ref of the refusals written, of those counted)"""
    env = {} if trusted is None else {"FORWARDED_ALLOW_IPS": trusted}
    with gateway(folder, cfg_with(folder), AUDIT_ADDRESS_KEY=KEY, **env) as (port, access):
        with httpx.Client(trust_env=False) as c:
            for h in headers:
                r = c.get(f"http://127.0.0.1:{port}/v1/models", headers=[("authorization", "Bearer sk-gw-nope"), *h])
                assert r.status_code == 401
    assert verify(folder)[0] == 0
    log = events(folder)
    return ([x["client_address"] for x in access if x["path"] == "/v1/models"], [e["client_ref"] for e in log if e["event"] == "auth.denied"],
            [(e["client_ref"], e["count"]) for e in log if e["event"] == "refusals.repeated"])


def xff(*values: str) -> list[tuple[str, str]]:
    return [("x-forwarded-for", v) for v in values]


def test_a_trusted_proxy_names_the_client(tmp_path):
    a, b = "203.0.113.7", "203.0.113.8"
    access, written, counted = refused(tmp_path, xff(a), xff(b), xff(a), xff(b), xff(a), trusted="127.0.0.1")
    assert access == [a, b, a, b, a]
    assert written == [ref(a), ref(b)] and sorted(counted) == sorted([(ref(a), 2), (ref(b), 1)])  # each client has its own count


def test_what_the_client_put_in_front_is_not_believed(tmp_path):
    """A proxy adds the address it sees at the end: only that one counts, and not the ones of other trusted proxies behind it."""
    a, claimed = "203.0.113.7", "198.51.100.1"
    access, written, _ = refused(tmp_path, xff(f"{claimed}, {a}"), xff(claimed, a), xff(f"{claimed}, {a}, {OTHER_PROXY}"), [],
                                 trusted="10.42.0.0/24,127.0.0.1")
    assert access == [a, a, a, "127.0.0.1"] and written == [ref(a), ref("127.0.0.1")]  # without the header: the connection's


@pytest.mark.parametrize("trusted", [None, "", OTHER_PROXY, "10.42.0.0/24"])
def test_from_anybody_else_the_header_is_ignored(tmp_path, trusted):
    access, written, counted = refused(tmp_path, *(xff(f"203.0.113.{i}") for i in range(4)), trusted=trusted)
    assert access == ["127.0.0.1"] * 4 and written == [ref("127.0.0.1")] and counted == [(ref("127.0.0.1"), 3)]


def test_the_image_trusts_nobody():
    command, env = dockerfile()
    assert env["FORWARDED_ALLOW_IPS"] == ""  # not only absent: uvicorn's default is 127.0.0.1
    assert not {"--proxy-headers", "--no-proxy-headers", "--forwarded-allow-ips"} & {*command}  # they would override the variable
