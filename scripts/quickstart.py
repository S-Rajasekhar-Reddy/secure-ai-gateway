"""`make quickstart`: the gateway on this machine, in front of a fake model. No GPU, cluster, Redis or config file needed.

Starts scripts/quickstart_upstream.py and the gateway with its default inspection policy and limits kept in memory, prints a demo
key and three requests to try, and stops both on Ctrl+C. The gateway's access log appears below: one line per request.

    PORT=8090 make quickstart            # if 8080 is taken; UPSTREAM_PORT for the fake model (19180)
"""
import hashlib
import importlib.util
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
KEY = "sk-gw-demo-local-only-do-not-use-in-shared-clusters"  # public: it is in config/gateway.example.yaml too
_CURL = """curl -s{flags} http://localhost:{port}/v1/chat/completions \\
  -H "Authorization: Bearer $GATEWAY_KEY" -H 'Content-Type: application/json' \\
  -d '{body}'"""
# The README shows the same three commands; tests/test_quickstart.py runs them from there.
REQUESTS = [
    ("A normal answer", "", '{"model": "demo", "messages": [{"role": "user", "content": "Hello"}]}'),
    ("A secret in the request: refused (the key is the example from AWS's documentation)", "",
     '{"model": "demo", "messages": [{"role": "user", "content": "My key is AKIAIOSFODNN7EXAMPLE"}]}'),
    ("An email address in a streamed answer: redacted", "N",
     '{"model": "demo", "stream": true, "messages": [{"role": "user", "content": "Who is the contact?"}]}'),
]


def commands(port: int) -> list[str]:
    return [_CURL.format(flags=flags, port=port, body=body) for _, flags, body in REQUESTS]


def config(upstream_port: int) -> dict:
    return {"upstreams": {"fake": {"base_url": f"http://127.0.0.1:{upstream_port}"}}, "models": {"demo": {"upstream": "fake"}},
            "default_limits": {"requests_per_minute": 60, "tokens_per_minute": 20000}, "rate_limit": {"backend": "memory"},
            "tenants": [{"name": "demo", "key_sha256": [hashlib.sha256(KEY.encode()).hexdigest()], "models": ["demo"]}]}


def check_port(port: int, variable: str) -> None:
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", port))
        except OSError:
            sys.exit(f"Port {port} is in use. Choose another one: {variable}={port + 1000} make quickstart")


def start(app: str, port: int, folder: Path, out, **env: str) -> subprocess.Popen:
    return subprocess.Popen([sys.executable, "-m", "uvicorn", app, "--host", "127.0.0.1", "--port", str(port), "--no-access-log",
                             "--no-proxy-headers", "--log-level", "warning"], cwd=folder, env={**os.environ, **env}, stdout=out, stderr=out)


def wait_until_up(process: subprocess.Popen, port: int) -> None:
    for _ in range(200):
        if process.poll() is not None:
            sys.exit("It didn't start; the reason is above.")
        try:
            return urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=2).close()
        except OSError:
            time.sleep(0.05)
    sys.exit("It didn't answer within 10 seconds.")


def main() -> None:
    if not importlib.util.find_spec("uvicorn"):
        sys.exit("The packages aren't installed: run `make install` first, inside a virtual environment (see the README).")
    port, upstream_port = int(os.environ.get("PORT") or 8080), int(os.environ.get("UPSTREAM_PORT") or 19180)
    check_port(port, "PORT")
    check_port(upstream_port, "UPSTREAM_PORT")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))  # so that the block below stops both processes
    running = []
    with tempfile.TemporaryDirectory(prefix="sag-quickstart-") as tmp:
        file = Path(tmp, "gateway.yaml")
        file.write_text(json.dumps(config(upstream_port)))  # JSON is YAML
        try:
            running.append(start("quickstart_upstream:app", upstream_port, ROOT / "scripts", None))
            wait_until_up(running[0], upstream_port)
            running.append(start("gateway.app:app", port, ROOT, None, GATEWAY_CONFIG=str(file)))
            wait_until_up(running[1], port)
            print(f"\nThe gateway is up on http://localhost:{port}, in front of a fake model. Tenant: demo. In another terminal:\n\n"
                  f"export GATEWAY_KEY={KEY}")
            for (title, _, _), command in zip(REQUESTS, commands(port)):
                print(f"\n# {title}\n{command}")
            print("\nCtrl+C stops it. The gateway's log, one line per request:\n", flush=True)
            while all(p.poll() is None for p in running):
                time.sleep(0.2)
            sys.exit("One of the two processes stopped.")
        except KeyboardInterrupt:
            print("\nStopped.")
        finally:
            for p in reversed(running):
                p.terminate()
            for p in running:
                p.wait(20)


if __name__ == "__main__":
    main()
