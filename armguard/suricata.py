"""Trusted local EVE JSON bridge. Capture health remains an IDS responsibility."""
from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path

from .events import MAX_LINE
from .journal import emit


def normalize(record):
    kind = record.get("event_type")
    if kind == "alert":
        alert = record["alert"]
        return {"kind": "ids_alert", "severity": alert["severity"],
                "rule_id": str(alert.get("signature_id", "unknown"))}
    if kind == "flow" and record.get("proto", "").lower() in ("tcp", "udp"):
        # EVE flow uses the initiating endpoints, not individual response packets.
        return {"kind": "network_connection", "src_ip": record["src_ip"],
                "dst_ip": record["dest_ip"], "dst_port": record["dest_port"],
                "protocol": record["proto"].lower()}
    return None


def _timestamp(record):
    stamp = datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("Suricata timestamps must include a timezone")
    return stamp.timestamp()


def follow_eve(source, config, key, sensor, upstream_timeout=20.0):
    source = Path(source).resolve()
    if source in (config.event_file, config.state_file, config.audit_file, config.mock_file):
        raise ValueError("EVE source must be distinct from ArmGuard files")
    last_stats = float("-inf")
    last_heartbeat = float("-inf")
    previous_drops = None
    with source.open("rb") as stream:
        original = source.stat().st_ino
        try:
            while True:
                now = time.monotonic()
                stat = source.stat()
                if stat.st_ino != original or stat.st_size < stream.tell():
                    raise ValueError("EVE was rotated or truncated; inspect and restart the bridge")
                position = stream.tell()
                line = stream.readline(MAX_LINE + 1)
                if len(line) > MAX_LINE:
                    raise ValueError("EVE line exceeds the bridge limit")
                if line and not line.endswith(b"\n"):
                    stream.seek(position)
                    line = b""
                if line:
                    record = json.loads(line)
                    timestamp = _timestamp(record)
                    age = time.time() - timestamp
                    if record.get("event_type") == "stats" and -config.future_tolerance <= age <= upstream_timeout:
                        stats = record["stats"]
                        if not isinstance(stats, dict) or not isinstance(stats.get("uptime"), (int, float)):
                            raise ValueError("EVE stats must include uptime")
                        drops = stats.get("capture", {}).get("kernel_drops")
                        if drops is not None:
                            if type(drops) is not int or drops < 0:
                                raise ValueError("Invalid kernel drop counter")
                            if previous_drops is not None and drops > previous_drops:
                                raise ValueError("IDS reported increasing capture drops")
                            previous_drops = drops
                        last_stats = now
                    normalized = normalize(record)
                    if normalized is not None:
                        # Old alerts conservatively stop the cell instead of being silently replayed as fresh.
                        if not -config.future_tolerance <= age <= config.max_event_age:
                            raise ValueError("EVE backlog is too old or has future timestamps")
                        emit(config.event_file, sensor, normalized, key, timestamp)
                if now - last_heartbeat >= min(1.0, config.heartbeat_timeout / 3):
                    if now - last_stats > upstream_timeout:
                        # Until the first fresh stats record, emit no healthy heartbeat.
                        if last_stats != float("-inf"):
                            raise ValueError("Fresh upstream IDS stats are missing")
                    else:
                        emit(config.event_file, sensor, {"kind": "heartbeat", "status": "healthy"}, key)
                    last_heartbeat = now
                if not line:
                    time.sleep(.05)
        except (OSError, ValueError, KeyError, TypeError, KeyboardInterrupt):
            emit(config.event_file, sensor, {"kind": "heartbeat", "status": "fault"}, key)
            raise
