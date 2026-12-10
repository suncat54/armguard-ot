"""Append-only local event journal integration; no listening network port."""
from __future__ import annotations

import json
import os
import time

from .events import MAX_LINE, sign_event
from .storage import atomic_json, exclusive_lock


def emit(path, sensor, data, key, timestamp=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    with exclusive_lock(path.with_name(path.name + ".writer.lock")):
        counter_path = path.with_name(path.name + ".producer.json")
        counters = json.loads(counter_path.read_text(encoding="utf-8")) if counter_path.exists() else {}
        sequence = counters.get(sensor, 0) + 1
        event = sign_event(sensor, sequence, data, key, timestamp)
        encoded = json.dumps(event, ensure_ascii=True, allow_nan=False).encode("utf-8") + b"\n"
        if len(encoded) > MAX_LINE:
            raise ValueError("Event too large")
        # Reserve sequence before append; gaps after a crash are harmless.
        counters[sensor] = sequence
        atomic_json(counter_path, counters)
        with path.open("ab") as stream:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        return event


class JournalReader:
    def __init__(self, path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch(exist_ok=True)
        self.stream = path.open("rb")
        self.identity = os.fstat(self.stream.fileno()).st_ino
        self.offset = 0
        self.partial_since = None

    def poll(self, engine):
        try:
            stat = self.path.stat()
            if stat.st_ino != self.identity or stat.st_size < self.offset:
                engine.trip("EVENT_JOURNAL_REPLACED_OR_TRUNCATED")
                return
            for _ in range(256):
                self.stream.seek(self.offset)
                line = self.stream.readline(MAX_LINE + 1)
                if not line:
                    return
                if len(line) > MAX_LINE:
                    engine.trip("EVENT_LINE_TOO_LARGE")
                    return
                if not line.endswith(b"\n"):
                    now = time.monotonic()
                    if self.partial_since is None:
                        self.partial_since = now
                    elif now - self.partial_since >= engine.config.heartbeat_timeout:
                        engine.trip("EVENT_JOURNAL_STALLED")
                    return
                self.partial_since = None
                self.offset += len(line)
                engine.consume(line)
        except OSError:
            engine.trip("EVENT_JOURNAL_UNAVAILABLE")

    def close(self):
        self.stream.close()
