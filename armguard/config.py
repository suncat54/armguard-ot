"""Strict, dependency-free configuration loading."""
from __future__ import annotations

import ipaddress
import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


class ConfigError(ValueError):
    pass


def _keys(obj, allowed, name):
    extra = set(obj) - set(allowed)
    if extra:
        raise ConfigError(f"Unknown {name} keys: {sorted(extra)}")


def _number(value, name, low, high):
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not low <= value <= high:
        raise ConfigError(f"{name} must be between {low} and {high}")
    return value


def _identifier(value, name):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", value):
        raise ConfigError(f"Invalid {name}")
    return value


def _path(base, value):
    if not isinstance(value, str) or not value:
        raise ConfigError("Expected a nonempty path")
    p = Path(value).expanduser()
    return p.resolve() if p.is_absolute() else (base / p).resolve()


def _network(value):
    net = ipaddress.ip_network(value, strict=False)
    if net.version != 4:
        raise ConfigError("This release supports IPv4 policy only; block IPv6 on the OT gateway")
    return net


@dataclass(frozen=True)
class Flow:
    source: ipaddress.IPv4Network
    destination: ipaddress.IPv4Network
    protocol: str
    ports: tuple[int, ...]

    def allows(self, source, destination, protocol, port):
        return (source in self.source and destination in self.destination
                and protocol == self.protocol and port in self.ports)


@dataclass(frozen=True)
class Target:
    asset_id: str
    brand: str
    driver: str
    url: str = ""
    token_env: str = ""
    ca_file: Path | None = None
    timeout: float = 2.0


@dataclass(frozen=True)
class Config:
    path: Path
    state_file: Path
    audit_file: Path
    event_file: Path
    mock_file: Path
    key_env: str
    sensor_ids: tuple[str, ...]
    poll_interval: float
    heartbeat_timeout: float
    startup_grace: float
    max_event_age: float
    future_tolerance: float
    retry_interval: float
    ids_max_severity: int
    auth_threshold: int
    scan_threshold: int
    window_seconds: float
    ot_interface: str
    protected: tuple[ipaddress.IPv4Network, ...]
    flows: tuple[Flow, ...]
    targets: tuple[Target, ...]
    integrity: tuple[tuple[Path, str], ...]


def load_config(filename) -> Config:
    path = Path(filename).resolve()
    with path.open("rb") as stream:
        raw = tomllib.load(stream)
    _keys(raw, ["runtime", "security", "detection", "network", "targets", "integrity"], "root")
    runtime = raw.get("runtime", {})
    _keys(runtime, ["state_file", "audit_file", "event_file", "mock_file", "poll_interval"], "runtime")
    security = raw.get("security", {})
    _keys(security, ["key_env", "sensor_ids", "max_event_age", "future_tolerance"], "security")
    detection = raw.get("detection", {})
    _keys(detection, ["heartbeat_timeout", "startup_grace", "retry_interval", "ids_max_severity",
                      "auth_threshold", "scan_threshold", "window_seconds"], "detection")
    network = raw.get("network", {})
    _keys(network, ["protected_networks", "ot_interface", "allowed_flows"], "network")
    sensor_ids = tuple(security.get("sensor_ids", ["ot-sensor-1"]))
    if not sensor_ids or len(sensor_ids) != len(set(sensor_ids)):
        raise ConfigError("sensor_ids must be nonempty and unique")
    for sensor in sensor_ids:
        _identifier(sensor, "sensor id")
    key_env = _identifier(security.get("key_env", "ARMGUARD_EVENT_KEY"), "key_env")
    protected = tuple(_network(x) for x in network.get("protected_networks", []))
    if not protected:
        raise ConfigError("protected_networks cannot be empty")
    flows = []
    for row in network.get("allowed_flows", []):
        _keys(row, ["source", "destination", "protocol", "ports"], "flow")
        ports = row["ports"]
        if not ports or any(type(p) is not int or not 1 <= p <= 65535 for p in ports):
            raise ConfigError("Flow ports must be integers from 1 to 65535")
        if row["protocol"] not in ("tcp", "udp"):
            raise ConfigError("Only tcp and udp flows are supported")
        flows.append(Flow(_network(row["source"]), _network(row["destination"]),
                          row["protocol"], tuple(sorted(set(ports)))))
    targets = []
    for row in raw.get("targets", []):
        _keys(row, ["asset_id", "brand", "driver", "url", "token_env", "ca_file", "timeout"], "target")
        asset = _identifier(row["asset_id"], "asset_id")
        brand = _identifier(row.get("brand", "generic"), "brand")
        driver = row.get("driver", "mock")
        if driver not in ("mock", "https_gateway"):
            raise ConfigError("driver must be mock or https_gateway")
        url = row.get("url", "")
        token_env = row.get("token_env", "")
        if driver == "https_gateway":
            parts = urlsplit(url)
            if (parts.scheme != "https" or not parts.hostname or parts.username or parts.password
                    or parts.fragment or parts.query):
                raise ConfigError("Gateway URL must be HTTPS without credentials, query or fragment")
            _identifier(token_env, "token_env")
        targets.append(Target(asset, brand, driver, url, token_env,
                              _path(path.parent, row["ca_file"]) if row.get("ca_file") else None,
                              _number(row.get("timeout", 2), "timeout", 0.1, 10)))
    if not targets or len(targets) > 32 or len({t.asset_id for t in targets}) != len(targets):
        raise ConfigError("Configure 1..32 targets with unique asset_id values")
    integrity = []
    for row in raw.get("integrity", []):
        _keys(row, ["path", "sha256"], "integrity")
        digest = row["sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ConfigError("sha256 must be a lowercase hexadecimal digest")
        integrity.append((_path(path.parent, row["path"]), digest))
    paths = [_path(path.parent, runtime.get(name, f"../runtime/{default}")) for name, default in [
        ("state_file", "state.json"), ("audit_file", "audit.jsonl"),
        ("event_file", "events.jsonl"), ("mock_file", "stop-requests.jsonl")]]
    if len(set(paths + [path])) != 5:
        raise ConfigError("Configuration, state, audit, event and mock paths must be distinct")
    return Config(path, *paths, key_env, sensor_ids,
        _number(runtime.get("poll_interval", .1), "poll_interval", .02, 2),
        _number(detection.get("heartbeat_timeout", 5), "heartbeat_timeout", .2, 300),
        _number(detection.get("startup_grace", 5), "startup_grace", .2, 300),
        _number(security.get("max_event_age", 30), "max_event_age", 1, 300),
        _number(security.get("future_tolerance", 3), "future_tolerance", 0, 30),
        _number(detection.get("retry_interval", 1), "retry_interval", .1, 60),
        int(_number(detection.get("ids_max_severity", 2), "ids_max_severity", 1, 3)),
        int(_number(detection.get("auth_threshold", 3), "auth_threshold", 1, 1000)),
        int(_number(detection.get("scan_threshold", 10), "scan_threshold", 2, 1000)),
        _number(detection.get("window_seconds", 10), "window_seconds", 1, 300),
        _identifier(network.get("ot_interface", "ot0"), "ot_interface"),
        protected, tuple(flows), tuple(targets), tuple(integrity))
