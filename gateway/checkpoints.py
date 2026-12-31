"""Delivery of the audit log's checkpoints to the OpenTelemetry Collector (audit.py says what they are for).

The SDK sends in a thread of its own and drops what it can't deliver in about 2 seconds. A gateway that starts together with
the Collector, as after a reboot, would then have a log without any checkpoint. So this keeps the newest one and sends it again,
after 1, 2, 4 ... 60 seconds, until the Collector has taken it, and once more at shutdown. Only the newest: it stands for every
line before it. One that is sent twice does no harm, the verifier compares hashes.

"Taken" means that the Collector answered with a success, not that its file has the checkpoint. A checkpoint that can't be delivered
by the end of the shutdown is lost: another process can't vouch for a file that may have been changed since.
"""
from __future__ import annotations

import logging
import threading
import time

from . import __version__
from .tracing import shutdown_in_background

log = logging.getLogger("gateway.error")

_EXPORT_TIMEOUT_S = 2.0
_BATCH_DELAY_MS = 1000
_FIRST_RETRY_S = 1.0
_LONGEST_RETRY_S = 60.0


class Checkpoints:
    """`exporter` is for tests: checkpoints go to it at once, in the caller's thread."""

    def __init__(self, endpoint: str | None, exporter=None) -> None:
        from opentelemetry.sdk.logs import LoggerProvider
        from opentelemetry.sdk.logs.export import BatchLogRecordProcessor, SimpleLogRecordProcessor
        from opentelemetry.sdk.resources import Resource
        if exporter is not None:
            self._exporter = exporter
            processor = SimpleLogRecordProcessor(self)
        else:
            from opentelemetry.exporter.otlp.proto.http.log_exporter import OTLPLogExporter
            self._exporter = OTLPLogExporter(endpoint=f"{endpoint}/v1/logs", timeout=_EXPORT_TIMEOUT_S)
            processor = BatchLogRecordProcessor(self, schedule_delay_millis=_BATCH_DELAY_MS)
        # Private to the audit log, like the tracer provider; stop() shuts it down with a time limit.
        self._provider = LoggerProvider(
            resource=Resource.create({"service.name": "secure-ai-gateway", "service.version": __version__}),
            shutdown_on_exit=False)
        self._provider.add_log_record_processor(processor)
        self._logger = self._provider.get_logger("gateway.audit", __version__)
        self._newest: dict | None = None  # its attributes
        self._taken = -1                  # seq of the newest one the Collector has taken
        self._retry_s = _FIRST_RETRY_S
        self._timer: threading.Timer | None = None
        self._stopping = False
        self._lock = threading.Lock()     # for the timer: export() runs in the SDK's thread

    def send(self, chain: str, seq: int, digest: str, instance: str) -> None:
        self._newest = {"audit.chain": chain, "audit.seq": seq, "audit.hash": digest, "audit.instance": instance}
        self._emit()

    def _emit(self) -> None:
        from opentelemetry.logs import LogRecord, SeverityNumber
        self._logger.emit(LogRecord(timestamp=time.time_ns(), severity_number=SeverityNumber.INFO, body="chain.checkpoint",
                                    attributes=self._newest))

    def _outstanding(self) -> bool:
        return self._newest is not None and self._taken < self._newest["audit.seq"]

    def _again(self) -> None:
        with self._lock:
            self._timer = None
            if self._stopping:
                return
        if self._outstanding():
            self._emit()

    async def stop(self) -> None:
        with self._lock:
            self._stopping = True
            if self._timer is not None:
                self._timer.cancel()
        if self._outstanding():
            self._emit()
        await shutdown_in_background(self._provider, "audit checkpoints")
        if self._outstanding():
            log.error("audit log: the last checkpoint (seq %d) was not delivered; %s", self._newest["audit.seq"],
                      f"lines after seq {self._taken} are covered by the hash chain only" if self._taken >= 0 else
                      "this log has none, so a cut-off end or a full rewrite would not show")

    # ---------------------------------------------------------------- the SDK's exporter interface

    def export(self, batch):
        from opentelemetry.sdk.logs.export import LogRecordExportResult
        result = LogRecordExportResult.FAILURE
        try:
            result = self._exporter.export(batch)
        finally:
            with self._lock:
                if result is LogRecordExportResult.SUCCESS:
                    self._taken = max(self._taken, *(r.log_record.attributes["audit.seq"] for r in batch))
                    self._retry_s = _FIRST_RETRY_S
                elif self._timer is None and not self._stopping:
                    self._timer = threading.Timer(self._retry_s, self._again)
                    self._timer.daemon = True
                    self._timer.start()
                    self._retry_s = min(2 * self._retry_s, _LONGEST_RETRY_S)
        return result

    def force_flush(self, timeout_millis: int = 10_000) -> bool:
        return True

    def shutdown(self, timeout_millis: float = 30_000) -> None:  # the time limit is shutdown_in_background's
        self._exporter.shutdown()
