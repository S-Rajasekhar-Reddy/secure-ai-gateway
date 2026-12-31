"""Delivery of audit checkpoints to a Collector that starts late, goes away or stays away, over real sockets; and what
scripts/verify_audit.py says about the log afterwards."""
import asyncio
import json
import logging
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from opentelemetry.sdk.logs.export import LogRecordExportResult

from gateway import checkpoints
from gateway.audit import AuditLog
from gateway.checkpoints import Checkpoints
from gateway.config import AuditSettings

from .test_audit import verify


class Collector:
    """Takes OTLP over HTTP on a port that is its own, and writes what the real one's file exporter writes. Can be started and stopped."""

    def __init__(self, path: Path):
        self.path, self.server, self.status = path, None, 200
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        path.touch()

    def start(self):
        from google.protobuf.json_format import MessageToDict
        from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

        class Handler(BaseHTTPRequestHandler):
            def do_POST(handler):
                data = handler.rfile.read(int(handler.headers["content-length"]))
                if self.status == 200:
                    with self.path.open("a") as f:
                        f.write(json.dumps(MessageToDict(ExportLogsServiceRequest.FromString(data))) + "\n")
                handler.send_response(self.status)
                handler.end_headers()

            def log_message(self, *a):
                pass
        self.server = HTTPServer(("127.0.0.1", self.port), Handler)
        threading.Thread(target=self.server.serve_forever, args=(0.02,), daemon=True).start()

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None

    def seqs(self) -> list[int]:
        return [int(a["value"]["intValue"]) for line in self.path.read_text().splitlines()
                for r in json.loads(line)["resourceLogs"][0]["scopeLogs"][0]["logRecords"] for a in r["attributes"] if a["key"] == "audit.seq"]


@pytest.fixture
def collector(tmp_path):
    c = Collector(tmp_path / "checkpoints.jsonl")
    yield c
    c.stop()


@pytest.fixture
def start(tmp_path, collector, monkeypatch):
    """Starts an audit log; `retry` is the first wait before a checkpoint is sent again."""
    logs = tmp_path / "logs"
    logs.mkdir()

    def _start(retry: float, every=100) -> AuditLog:
        for name, value in (("_BATCH_DELAY_MS", 20), ("_EXPORT_TIMEOUT_S", 0.5), ("_FIRST_RETRY_S", retry)):
            monkeypatch.setattr(checkpoints, name, value)
        a = AuditLog(AuditSettings(directory=str(logs), checkpoint_every=every, checkpoint_otlp_endpoint=f"http://127.0.0.1:{collector.port}"),
                     "0" * 64)
        a.start()
        return a
    return _start


def wait_for(condition, seconds=10.0):
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "waited too long"
        time.sleep(0.02)


def failed_once(a: AuditLog) -> bool:
    return a._checkpoints._timer is not None


NEVER = 3600.0  # so that only the shutdown can send again


def test_a_collector_that_starts_late_gets_the_first_checkpoint(start, collector):
    a = start(retry=0.1)
    wait_for(lambda: failed_once(a))
    collector.start()
    wait_for(lambda: collector.seqs() == [0])  # nothing was written since: only the retry can have sent it
    code, out = verify(Path(a.path).parent, "--checkpoints", collector.path)
    print(out)
    assert code == 0 and "1 lines; 1 checkpoints match; 0 lines after the last one" in out
    asyncio.run(a.stop())
    assert collector.seqs() == [0]  # it was taken, so it isn't sent again


def test_only_the_newest_is_sent_again(start, collector):
    a = start(retry=0.1, every=2)
    for i in range(6):
        a.record("test.event", {"n": i})
    wait_for(lambda: failed_once(a))
    collector.start()
    wait_for(lambda: 6 in collector.seqs())
    assert 0 not in collector.seqs()  # that one failed, and 6 stands for it
    asyncio.run(a.stop())
    code, out = verify(Path(a.path).parent, "--checkpoints", collector.path)
    assert code == 0 and "7 lines; 1 checkpoints match; 0 lines after" in out


def test_a_collector_that_answers_with_an_error_has_not_taken_it(start, collector):
    collector.status = 400  # not retried by the SDK
    collector.start()
    a = start(retry=0.1)
    wait_for(lambda: failed_once(a))
    assert collector.seqs() == []
    collector.status = 200
    wait_for(lambda: collector.seqs() == [0])
    asyncio.run(a.stop())


def test_the_wait_doubles_up_to_a_minute(monkeypatch):
    waits = []

    class Timer:
        def __init__(self, seconds, function):
            waits.append(seconds)

        def start(self):
            pass

        def cancel(self):
            pass

    class Down:
        def export(self, batch):
            return LogRecordExportResult.FAILURE

        def shutdown(self):
            pass
    monkeypatch.setattr(checkpoints.threading, "Timer", Timer)
    c = Checkpoints(None, Down())  # sends in this thread
    c.send("chain", 0, "hash", "here")
    for _ in range(7):
        c._again()
    assert waits == [1, 2, 4, 8, 16, 32, 60, 60]


def test_the_shutdown_sends_a_checkpoint_that_was_never_taken(start, collector):
    a = start(retry=NEVER)
    wait_for(lambda: failed_once(a))
    collector.start()
    time.sleep(0.2)
    assert collector.seqs() == []
    asyncio.run(a.stop())  # nothing was written since the start
    assert collector.seqs() == [0]
    code, out = verify(Path(a.path).parent, "--checkpoints", collector.path)
    assert code == 0 and "1 checkpoints match; 0 lines after the last one" in out


def test_a_collector_that_is_down_at_shutdown(start, collector, caplog):
    collector.start()
    a = start(retry=NEVER)
    wait_for(lambda: collector.seqs() == [0])
    collector.stop()
    for i in range(3):
        assert a.record("test.event", {"n": i})
    t = time.monotonic()
    with caplog.at_level(logging.ERROR, "gateway.error"):
        asyncio.run(a.stop())
    assert time.monotonic() - t < 4  # the shutdown's limit is 3 s
    assert "the last checkpoint (seq 3) was not delivered; lines after seq 0 are covered by the hash chain only" in caplog.text
    code, out = verify(Path(a.path).parent, "--checkpoints", collector.path)
    print(out)
    assert code == 0 and "4 lines; 1 checkpoints match; 3 lines after the last one are covered by the chain only" in out


def test_a_collector_that_never_comes(start, collector, caplog):
    a = start(retry=0.1)
    with caplog.at_level(logging.ERROR, "gateway.error"):
        asyncio.run(a.stop())
    assert "(seq 0) was not delivered; this log has none" in caplog.text
    code, out = verify(Path(a.path).parent, "--checkpoints", collector.path)
    print(out)
    assert code == 0 and "NO CHECKPOINTS for this chain" in out
