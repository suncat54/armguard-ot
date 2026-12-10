"""Latched detection state machine. This software is not safety certified."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import shutil
import time
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from .adapters import request_stop
from .events import EventError, verify_event
from .storage import append_json, atomic_json


class Engine:
    def __init__(self, config, key, *, wall=time.time, monotonic=time.monotonic, sender=request_stop):
        self.config, self.key = config, key
        self.wall, self.monotonic, self.sender = wall, monotonic, sender
        self.started = monotonic()
        self.last_heartbeat = {}
        self.auth_events = deque()
        self.scan_events = deque()
        self.audit_failed = False
        self.storage_failed = False
        self.last_reject_log = float("-inf")
        self.rejected = 0
        self.last_integrity = float("-inf")
        self.pending = {}
        self.next_retry = {}
        self.executor = ThreadPoolExecutor(max_workers=len(config.targets), thread_name_prefix="stop")
        fingerprint = hashlib.sha256(config.path.read_bytes()).hexdigest()
        self.state = {"version": 1, "config_sha256": fingerprint, "latched": False,
                      "incident": None, "acknowledged": [], "sequences": {}}
        fault = "INITIAL_STARTUP_REVIEW_REQUIRED"
        if config.state_file.exists():
            try:
                saved = json.loads(config.state_file.read_text(encoding="utf-8"))
                self._validate_state(saved)
                self.state = saved
                fault = None
                if saved["config_sha256"] != fingerprint:
                    self.state["config_sha256"] = fingerprint
                    # A new target must receive the latched request even after a config change.
                    self.state["acknowledged"] = []
                    fault = "CONFIG_CHANGED"
                if self.state["latched"]:
                    # A restarted gateway may have lost its state. Re-send the same idempotent request.
                    self.state["acknowledged"] = []
            except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError):
                fault = "STATE_CORRUPT"
                try:
                    backup = config.state_file.with_name(config.state_file.name + ".corrupt-" + uuid.uuid4().hex)
                    shutil.copyfile(config.state_file, backup)
                except OSError:
                    pass
        if fault:
            self.trip(fault)
        else:
            self._save()
        self.audit("supervisor_started", simulation=all(t.driver == "mock" for t in config.targets))

    def _validate_state(self, value):
        if (not isinstance(value, dict) or type(value.get("version")) is not int
                or value["version"] != 1 or type(value.get("latched")) is not bool):
            raise ValueError("Invalid state")
        if not isinstance(value["config_sha256"], str) or len(value["config_sha256"]) != 64:
            raise ValueError("Invalid fingerprint")
        if not isinstance(value["acknowledged"], list) or any(not isinstance(x, str) for x in value["acknowledged"]):
            raise ValueError("Invalid acknowledgement state")
        if not isinstance(value["sequences"], dict) or any(
            k not in self.config.sensor_ids or type(v) is not int or not 1 <= v <= 2**63 - 1
            for k, v in value["sequences"].items()
        ):
            raise ValueError("Invalid sequence state")
        if value["latched"]:
            incident = value["incident"]
            if not isinstance(incident, dict) or not isinstance(incident.get("request_id"), str):
                raise ValueError("Invalid incident identifier")
            uuid.UUID(incident["request_id"])
            if (not isinstance(incident["reason"], str) or type(incident["triggered_at"]) not in (int, float)
                    or not math.isfinite(incident["triggered_at"])):
                raise ValueError("Invalid incident")
        elif value.get("incident") is not None or value["acknowledged"]:
            raise ValueError("Inconsistent state")

    @property
    def latched(self):
        return self.state["latched"]

    def _save(self):
        try:
            atomic_json(self.config.state_file, self.state)
            self.storage_failed = False
        except OSError:
            self.storage_failed = True

    def audit(self, action, **fields):
        try:
            append_json(self.config.audit_file, {"timestamp": self.wall(), "action": action, **fields})
        except OSError:
            self.audit_failed = True

    def trip(self, reason):
        if self.latched:
            return
        self.state["latched"] = True
        self.state["incident"] = {"request_id": str(uuid.uuid4()), "reason": reason,
                                  "triggered_at": self.wall()}
        # Durable latch first. If durability fails, continue attempting the stop in memory.
        self._save()
        self.audit("stop_latched", **self.state["incident"])

    def reject(self):
        self.rejected += 1
        if self.monotonic() - self.last_reject_log >= 1:
            self.audit("event_rejected", rejected_total=self.rejected)
            self.last_reject_log = self.monotonic()

    def consume(self, raw):
        try:
            event = verify_event(raw, self.key, self.config.sensor_ids, self.wall(),
                                 self.config.max_event_age, self.config.future_tolerance)
            sensor = event["sensor_id"]
            if event["sequence"] <= self.state["sequences"].get(sensor, 0):
                raise EventError("Replay or out-of-order event")
        except EventError:
            self.reject()
            return False
        self.state["sequences"][sensor] = event["sequence"]
        self.inspect(event["data"], sensor)
        self._save()
        return True

    def protected(self, address):
        return any(address in net for net in self.config.protected)

    def inspect(self, data, sensor):
        kind = data["kind"]
        now = self.monotonic()
        if kind == "heartbeat":
            if data["status"] == "healthy":
                self.last_heartbeat[sensor] = now
            else:
                self.trip("SENSOR_FAULT")
        elif kind == "integrity_alert":
            self.trip("INTEGRITY_ALERT")
        elif kind == "ids_alert" and data["severity"] <= self.config.ids_max_severity:
            self.trip("IDS_ALERT")
        elif kind in ("network_connection", "auth_failure"):
            src, dst = ipaddress.ip_address(data["src_ip"]), ipaddress.ip_address(data["dst_ip"])
            if not self.protected(src) and not self.protected(dst):
                return
            if kind == "auth_failure":
                self.auth_events.append((now, str(src), str(dst)))
                while self.auth_events and self.auth_events[0][0] < now - self.config.window_seconds:
                    self.auth_events.popleft()
                if len(self.auth_events) > 10000:
                    self.trip("AUTH_EVENT_OVERFLOW")
                    self.auth_events.clear()
                elif sum(1 for _, s, d in self.auth_events if s == str(src) and d == str(dst)) >= self.config.auth_threshold:
                    self.trip("AUTH_FAILURE_BURST")
            else:
                port, proto = data["dst_port"], data["protocol"]
                if not any(flow.allows(src, dst, proto, port) for flow in self.config.flows):
                    self.trip("UNAUTHORIZED_FLOW")
                self.scan_events.append((now, str(src), str(dst), port))
                while self.scan_events and self.scan_events[0][0] < now - self.config.window_seconds:
                    self.scan_events.popleft()
                if len(self.scan_events) > 10000:
                    self.trip("NETWORK_EVENT_OVERFLOW")
                    self.scan_events.clear()
                elif len({(d, p) for _, s, d, p in self.scan_events if s == str(src)}) >= self.config.scan_threshold:
                    self.trip("PORT_SCAN")

    def tick(self):
        now = self.monotonic()
        if self.audit_failed:
            self.trip("AUDIT_UNAVAILABLE")
        if self.storage_failed:
            self.trip("STATE_UNAVAILABLE")
            self._save()
        for sensor in self.config.sensor_ids:
            last = self.last_heartbeat.get(sensor)
            if last is None and now - self.started >= self.config.startup_grace:
                self.trip("SENSOR_STARTUP_TIMEOUT")
            elif last is not None and now - last >= self.config.heartbeat_timeout:
                self.trip("SENSOR_HEARTBEAT_LOST")
        if now - self.last_integrity >= 1:
            self.last_integrity = now
            for path, expected in self.config.integrity:
                try:
                    with path.open("rb") as stream:
                        actual = hashlib.file_digest(stream, "sha256").hexdigest()
                    if actual != expected:
                        self.trip("FILE_INTEGRITY_CHANGED")
                except OSError:
                    self.trip("FILE_INTEGRITY_UNAVAILABLE")
        if self.latched:
            self.dispatch()

    def dispatch(self):
        now = self.monotonic()
        for asset, future in list(self.pending.items()):
            if not future.done():
                continue
            del self.pending[asset]
            try:
                if future.result() is not True:
                    raise ValueError("Stop adapter returned no acknowledgement")
                self.state["acknowledged"].append(asset)
                self._save()
                self.audit("stop_request_acknowledged", asset_id=asset,
                           request_id=self.state["incident"]["request_id"])
            except Exception as exc:
                # Do not log URLs, bearer tokens, response bodies, or exception text.
                self.audit("stop_request_failed", asset_id=asset, error_type=type(exc).__name__)
                self.next_retry[asset] = now + self.config.retry_interval
        for target in self.config.targets:
            asset = target.asset_id
            if asset not in self.state["acknowledged"] and asset not in self.pending and now >= self.next_retry.get(asset, 0):
                self.pending[asset] = self.executor.submit(self.sender, target,
                                                         dict(self.state["incident"]), self.config.mock_file)

    def close(self):
        self.executor.shutdown(wait=True, cancel_futures=False)
