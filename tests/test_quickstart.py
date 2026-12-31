"""`make quickstart` as a newcomer uses it: started as a process, then the printed curl commands in a shell."""
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "quickstart.py"


def free_ports(n: int) -> list[int]:
    socks = [socket.socket() for _ in range(n)]
    for s in socks:
        s.bind(("127.0.0.1", 0))
    ports = [s.getsockname()[1] for s in socks]
    for s in socks:
        s.close()
    return ports


@pytest.fixture(scope="module")
def quickstart(tmp_path_factory):
    """(port, everything it printed before the first request, its log file)"""
    port, upstream = free_ports(2)
    out = tmp_path_factory.mktemp("quickstart") / "out.txt"
    env = {k: v for k, v in os.environ.items() if k not in ("REDIS_URL", "GATEWAY_CONFIG")}
    with out.open("wb") as f:
        p = subprocess.Popen([sys.executable, str(SCRIPT)], stdout=f, stderr=f,
                             env={**env, "PORT": str(port), "UPSTREAM_PORT": str(upstream), "PYTHONUNBUFFERED": "1"})
    try:
        deadline = time.monotonic() + 20
        while "Ctrl+C stops it" not in out.read_text():
            assert p.poll() is None and time.monotonic() < deadline, out.read_text()
            time.sleep(0.05)
        yield port, out.read_text(), out
        p.send_signal(signal.SIGINT)
        assert p.wait(20) == 0 and out.read_text().rstrip().endswith("Stopped.")
        for used in (port, upstream):  # both processes are gone
            with socket.socket() as s:
                assert s.connect_ex(("127.0.0.1", used)) != 0
    finally:
        p.kill()


def commands_in(text: str) -> list[str]:
    return re.findall(r"^curl .*\\\n.*\\\n.*'$", text, re.M)


def run(command: str, printed: str) -> str:
    key = re.search(r"export GATEWAY_KEY=(\S+)", printed).group(1)
    return subprocess.run(["bash", "-c", command], env={**os.environ, "GATEWAY_KEY": key, "no_proxy": "*"}, capture_output=True, text=True,
                          timeout=20, check=True).stdout


def test_the_three_printed_commands(quickstart):
    port, printed, out = quickstart
    normal, secret, stream = (run(c, printed) for c in commands_in(printed))

    assert json.loads(normal)["choices"][0]["message"]["content"].startswith("Hello from the quickstart's fake model")

    error = json.loads(secret)["error"]
    assert error["code"] == "content_blocked" and "aws_access_key" in error["message"] and "AKIA" not in secret

    events = [json.loads(line[6:]) for line in stream.splitlines() if line.startswith("data: {")]
    text = "".join(c["delta"].get("content") or "" for e in events for c in e["choices"])
    assert text == "Please write to [EMAIL_1], she looks after the north rack." and stream.rstrip().endswith("data: [DONE]")

    log = [json.loads(line) for line in out.read_text().splitlines() if line.startswith('{"request_id"')]
    assert [e["status"] for e in log] == [200, 400, 200] and log[2]["output_findings"] == {"email": 1}
    assert log[2]["tokens_charged"] < 100  # from the stream's usage, not the estimate


def test_the_address_was_in_the_model_s_answer():
    """Otherwise the third request would show nothing."""
    sys.path.insert(0, str(ROOT / "scripts"))
    try:
        import quickstart_upstream as fake
    finally:
        sys.path.remove(str(ROOT / "scripts"))
    assert "priya.nair@example.com" in fake.CONTACT and len("priya.nair@example.com") > 2 * fake.PIECE


def test_a_taken_port_is_named(quickstart):
    port, *_ = quickstart
    r = subprocess.run([sys.executable, str(SCRIPT)], env={**os.environ, "PORT": str(port)}, capture_output=True, text=True, timeout=20)
    assert r.returncode == 1 and f"Port {port} is in use" in r.stderr and "PORT=" in r.stderr
