"""Signed, bounded JSON event envelopes; keys never appear in the journal."""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import time

MAX_LINE = 65536
KINDS = {"heartbeat", "network_connection", "ids_alert", "auth_failure", "integrity_alert"}


class EventError(ValueError):
    pass


def secret_from_env(name):
    value = os.environ.get(name, "")
    # The CLI generates 32 random bytes encoded as hex. Never accept example keys.
    if not re.fullmatch(r"[0-9a-fA-F]{64,128}", value) or len(value) % 2:
        raise EventError(f"{name} must contain 32..64 random bytes encoded as hex")
    return bytes.fromhex(value)


def canonical(obj):
    return json.dumps(obj, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise EventError("Duplicate JSON key")
        out[key] = value
    return out


def decode_json(raw):
    return json.loads(raw, object_pairs_hook=_unique_pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(EventError("Nonfinite JSON number")))


def validate_data(data):
    if not isinstance(data, dict) or data.get("kind") not in KINDS:
        raise EventError("Unknown event kind")
    kind = data["kind"]
    if kind in ("network_connection", "auth_failure"):
        for field in ("src_ip", "dst_ip"):
            ipaddress.ip_address(data[field])
    if kind == "network_connection":
        if data.get("protocol") not in ("tcp", "udp"):
            raise EventError("Unsupported protocol")
        if type(data.get("dst_port")) is not int or not 1 <= data["dst_port"] <= 65535:
            raise EventError("Invalid destination port")
    if kind == "ids_alert":
        if type(data.get("severity")) is not int or data["severity"] not in (1, 2, 3):
            raise EventError("IDS severity must be 1 (highest), 2 or 3")
    if kind == "heartbeat" and data.get("status") not in ("healthy", "fault"):
        raise EventError("Heartbeat status must be healthy or fault")


def sign_event(sensor_id, sequence, data, key, timestamp=None):
    validate_data(data)
    body = {"version": 1, "sensor_id": sensor_id, "sequence": sequence,
            "timestamp": time.time() if timestamp is None else timestamp, "data": data}
    body["signature"] = hmac.new(key, canonical(body), hashlib.sha256).hexdigest()
    return body


def verify_event(raw, key, sensor_ids, now, max_age, future_tolerance):
    try:
        if len(raw) > MAX_LINE:
            raise EventError("Event too large")
        event = decode_json(raw)
        if not isinstance(event, dict) or set(event) != {"version", "sensor_id", "sequence", "timestamp", "data", "signature"}:
            raise EventError("Invalid event envelope")
        sig = event.pop("signature")
        expected = hmac.new(key, canonical(event), hashlib.sha256).hexdigest()
        if not isinstance(sig, str) or not hmac.compare_digest(sig, expected):
            raise EventError("Invalid signature")
        if type(event["version"]) is not int or event["version"] != 1 or event["sensor_id"] not in sensor_ids:
            raise EventError("Invalid version or sensor")
        if type(event["sequence"]) is not int or not 1 <= event["sequence"] <= 2**63 - 1:
            raise EventError("Invalid sequence")
        stamp = event["timestamp"]
        if type(stamp) not in (int, float) or not math.isfinite(stamp) or not now - max_age <= stamp <= now + future_tolerance:
            raise EventError("Stale or future event")
        validate_data(event["data"])
        return event
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
        raise EventError("Invalid, unauthenticated or expired event") from exc
