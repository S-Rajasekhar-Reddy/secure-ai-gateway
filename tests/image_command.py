"""The gateway as its image starts it: the command and the environment are read from the Dockerfile, so a test of a setting there fails if
the setting goes."""
import json
import os
import re
import shlex
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parent.parent


def dockerfile() -> tuple[list[str], dict[str, str]]:
    """(CMD, all ENV variables)"""
    text = (ROOT / "Dockerfile").read_text().replace("\\\n", " ")
    env = dict(x.split("=", 1) for line in re.findall(r"^ENV (.+)$", text, re.M) for x in shlex.split(line))
    return json.loads(re.findall(r"^CMD (.+)$", text, re.M)[-1]), env


@contextmanager
def gateway(folder: Path, cfg, **env: str):
    """(port, the lines of its access log, complete once the block has ended). `cfg` is a GatewayConfig; `env` is what the chart would set."""
    (folder / "gateway.yaml").write_text(cfg.model_dump_json())
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    command, image_env = dockerfile()
    swap = {"python": sys.executable, "0.0.0.0": "127.0.0.1", "8080": str(port)}
    outside = {k: v for k, v in os.environ.items() if k != "FORWARDED_ALLOW_IPS" and not k.startswith("UVICORN_")}
    out, access = folder / "gateway.log", []
    with out.open("wb") as f:
        p = subprocess.Popen([swap.get(x, x) for x in command], cwd=folder, stdout=f, stderr=f, env={
            **outside, **image_env, "PYTHONPATH": str(ROOT), "GATEWAY_CONFIG": str(folder / "gateway.yaml"), **env})
    try:
        deadline = time.monotonic() + 20
        while True:
            assert p.poll() is None and time.monotonic() < deadline, out.read_text()[-2000:]
            try:
                httpx.get(f"http://127.0.0.1:{port}/healthz", timeout=1, trust_env=False)
                break
            except httpx.HTTPError:
                time.sleep(0.05)
        yield port, access
    finally:
        p.terminate()
        p.wait(20)
        access += [x for line in out.read_text().splitlines() if line.startswith("{") and "path" in (x := json.loads(line))]
