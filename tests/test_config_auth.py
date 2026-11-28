import pytest
from pydantic import ValidationError

from gateway.auth import KeyStore, hash_key
from gateway.errors import GatewayError
from gateway.keys import new_key

from .conftest import KEY_A, KEY_B, make_cfg


def test_example_config_loads():
    from gateway.config import load_config
    cfg = load_config("config/gateway.example.yaml")
    assert cfg.tenants and cfg.models


def test_new_key_format_and_entropy():
    k1, k2 = new_key(), new_key()
    assert k1.startswith("sk-gw-") and len(k1) >= 6 + 43 and k1 != k2


@pytest.mark.parametrize("bad", [
    {"models": {"m": {"upstream": "nope"}}},                                         # unknown upstream
    {"tenants": [{"name": "t", "key_sha256": ["abc"], "models": ["small"]}]},          # not a sha256
    {"tenants": [{"name": "t", "key_sha256": [hash_key(KEY_A)], "models": ["ghost"]}]},  # unknown model
    {"tenants": [{"name": "t", "key_sha256": [hash_key(KEY_A)], "models": ["small"]},
                 {"name": "u", "key_sha256": [hash_key(KEY_A)], "models": ["small"]}]},  # shared key
    {"tenants": [{"name": "t", "key_sha256": [hash_key(KEY_A)], "models": ["small"]},
                 {"name": "t", "key_sha256": [hash_key(KEY_B)], "models": ["small"]}]},  # duplicate name
    {"upstreams": {"local": {"base_url": "vllm:8000"}}},                                # no scheme
    {"unknown_field": 1},                                                               # typo in config
])
def test_config_rejects(bad):
    with pytest.raises(ValidationError):
        make_cfg(**bad)


def test_authenticate():
    ks = KeyStore(make_cfg())
    assert ks.authenticate(f"Bearer {KEY_A}").name == "team-a"
    assert ks.authenticate(f"bearer {KEY_B}").name == "team-b"


@pytest.mark.parametrize("header,code", [
    (None, "missing_api_key"),
    ("", "missing_api_key"),
    (f"Basic {KEY_A}", "invalid_auth_scheme"),
    ("Bearer ", "invalid_auth_scheme"),
    ("Bearer sk-gw-unknown", "invalid_api_key"),
    ("Bearer not-a-gateway-key", "invalid_api_key"),
    (f"Bearer {KEY_A}x", "invalid_api_key"),
])
def test_authenticate_rejects(header, code):
    with pytest.raises(GatewayError) as e:
        KeyStore(make_cfg()).authenticate(header)
    assert e.value.status == 401 and e.value.code == code
