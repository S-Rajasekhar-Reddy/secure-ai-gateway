"""The MCP proxy between the official SDK's client and server, over real connections."""
import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")

from gateway.asgi import create_starlette_app  # noqa: E402

from .conftest import KEY_A, KEY_B, make_cfg  # noqa: E402
from .test_mcp import events  # noqa: E402

ROOT = Path(__file__).parent.parent
LIMITED = {"allow": ["echo", "add", "count", "fail", "region_status", "read_*"], "deny": ["read_secret*"]}


def run(script, *args, **env):
    return subprocess.run([sys.executable, str(ROOT / "scripts" / script), *args], capture_output=True, text=True,
                          timeout=60, env={**os.environ, **env})


def demo_app():
    spec = importlib.util.spec_from_file_location("mcp_demo_server", ROOT / "deploy/mcp-demo/server.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.create_app()


def test_live_check(serve, tmp_path):
    base = make_cfg().model_dump()
    base["mcp"] = {"servers": {"demo-tools": {"url": f"http://127.0.0.1:{serve(demo_app())}/mcp"}}}
    base["tenants"][0]["mcp"] = {"demo-tools": {"tools": {"allow": ["*"]}}}
    base["tenants"][1]["mcp"] = {"demo-tools": {"tools": LIMITED}}
    base["audit"] = {"directory": str(tmp_path)}
    port = serve(create_starlette_app(make_cfg(**base)))

    done = run("live_check_mcp.py", GATEWAY_URL=f"http://127.0.0.1:{port}/mcp", GATEWAY_KEY=KEY_A,
               GATEWAY_KEY_LIMITED=KEY_B)
    print(done.stdout, done.stderr)
    assert done.returncode == 0

    log = events(tmp_path)
    denied = [(e["tenant"], e["server"], e.get("tool"), e["tool_rule"]) for e in log if e.get("reason") == "tool_denied"]
    # The `*` in team-a's rules matches every name, so no denied name is hashed here.
    assert denied == [("team-b", "demo-tools", "delete_everything", "default"),
                      ("team-b", "demo-tools", "read_secret_note", "deny:read_secret*"),
                      ("team-b", "demo-tools", "no_such_tool", "default")]
    outcomes = {e["tool"]: e["tool_outcome"] for e in log if "tool_outcome" in e}
    assert outcomes["fail"] == "is_error" and outcomes["echo"] == outcomes["count"] == "ok"
    assert any(e["stream"] for e in log if e.get("tool") == "count" and e["event"] == "request.completed")
    checked = run("verify_audit.py", str(tmp_path))
    assert checked.returncode == 0, checked.stdout
