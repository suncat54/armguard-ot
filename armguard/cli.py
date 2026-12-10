from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import sys
import time
from pathlib import Path

from .adapters import preflight
from .config import load_config
from .engine import Engine
from .events import secret_from_env
from .firewall import render_nftables
from .journal import JournalReader, emit
from .storage import append_json, atomic_json, exclusive_lock
from .suricata import follow_eve


CONFIRM = "LOCAL_INSPECTION_COMPLETE"


def lock_path(config):
    return config.state_file.with_name(config.state_file.name + ".lock")


def reset_state(config, confirm):
    if confirm != CONFIRM:
        raise ValueError(f"Local inspection is required. Use --confirm {CONFIRM}")
    value = json.loads(config.state_file.read_text(encoding="utf-8"))
    # Validate through the same state validator without changing files or starting workers.
    validator = object.__new__(Engine)
    validator.config = config
    validator._validate_state(value)
    if value["config_sha256"] != hashlib.sha256(config.path.read_bytes()).hexdigest():
        raise ValueError("Configuration changed. Run init to latch the new configuration before local review")
    append_json(config.audit_file, {"timestamp": time.time(), "action": "local_latch_reset",
                                    "previous_incident": value["incident"]})
    value.update(latched=False, incident=None, acknowledged=[])
    # Keep anti-replay sequence numbers. This operation never sends a start/reset command.
    atomic_json(config.state_file, value)


def run(config, key):
    preflight(config)
    with exclusive_lock(lock_path(config)):
        engine = Engine(config, key)
        reader = None
        previous = None
        try:
            try:
                reader = JournalReader(config.event_file)
            except OSError:
                engine.trip("EVENT_JOURNAL_UNAVAILABLE")
            print("Supervisor running. Acknowledged requests do not prove physical standstill.", flush=True)
            while True:
                if reader:
                    reader.poll(engine)
                engine.tick()
                status = (engine.latched, tuple(engine.state["acknowledged"]))
                if status != previous:
                    print(json.dumps({"latched": engine.latched, "incident": engine.state["incident"],
                                      "request_acknowledged_by": list(status[1]),
                                      "physical_standstill_verified": False}), flush=True)
                    previous = status
                time.sleep(config.poll_interval)
        except KeyboardInterrupt:
            engine.trip("SUPERVISOR_SHUTDOWN")
            engine.dispatch()
            print("Shutdown latched. Independent gateway/PLC watchdog must handle process loss.", flush=True)
        except Exception:
            engine.trip("SUPERVISOR_INTERNAL_FAILURE")
            engine.dispatch()
            raise
        finally:
            if reader:
                reader.close()
            engine.close()


def demo(root):
    root = Path(root).resolve()
    directory = root / "runtime" / ("demo-" + time.strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(3))
    directory.mkdir(parents=True)
    sample = root / "config" / "example.toml"
    # A generated all-mock configuration lives separately from site configuration.
    text = sample.read_text(encoding="utf-8")
    text = text.replace("../runtime/", "./")
    config_path = directory / "demo.toml"
    config_path.write_text(text, encoding="utf-8")
    config = load_config(config_path)
    if any(t.driver != "mock" for t in config.targets):
        raise ValueError("Demo requires all targets to use the mock driver")
    key = secrets.token_bytes(32)
    # Simulate the local review, exclusively within this fresh, all-mock directory.
    engine = Engine(config, key)
    engine.close()
    reset_state(config, CONFIRM)
    engine = Engine(config, key)
    sensor = config.sensor_ids[0]
    try:
        print("[1/4] Simulation only: Kawasaki, FANUC, ABB stop targets are mocked.")
        healthy = emit(config.event_file, sensor, {"kind": "heartbeat", "status": "healthy"}, key)
        engine.consume(json.dumps(healthy))
        allowed = emit(config.event_file, sensor, {"kind": "network_connection", "src_ip": "10.42.10.10",
                       "dst_ip": "10.42.20.11", "dst_port": 443, "protocol": "tcp"}, key)
        engine.consume(json.dumps(allowed))
        if engine.latched:
            raise RuntimeError("Demo allowlist check unexpectedly latched")
        print("[2/4] Approved engineering traffic: accepted; latch remains clear.")
        hostile = emit(config.event_file, sensor, {"kind": "network_connection", "src_ip": "10.99.0.99",
                       "dst_ip": "10.42.20.11", "dst_port": 502, "protocol": "tcp"}, key)
        engine.consume(json.dumps(hostile))
        deadline = time.monotonic() + 3
        while len(engine.state["acknowledged"]) < len(config.targets) and time.monotonic() < deadline:
            engine.tick()
            time.sleep(.02)
        if not engine.latched or len(engine.state["acknowledged"]) != len(config.targets):
            raise RuntimeError("Demo did not obtain all mock acknowledgements")
        print("[3/4] Unauthorized source: latched; all three MOCK stop requests acknowledged.")
        incident = dict(engine.state["incident"])
        engine.close()
        engine = Engine(config, key)
        if not engine.latched or engine.state["incident"] != incident:
            raise RuntimeError("Restart lost the stop latch")
        print("[4/4] Restart: latch and request_id preserved. No automatic robot restart.")
        (directory / "gateway.nft").write_text(render_nftables(config), encoding="utf-8", newline="\n")
        print("Artifacts: " + str(directory))
    finally:
        engine.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description="ArmGuard OT monitor and stop-request orchestrator")
    parser.add_argument("--config", default="config/example.toml")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("keygen", help="Print a random event key; store securely, never commit")
    commands.add_parser("validate", help="Validate configuration; does not contact robots")
    commands.add_parser("init", help="Initialize state with a mandatory local-review latch")
    commands.add_parser("run", help="Run monitor; live targets can receive stop requests")
    commands.add_parser("status", help="Show last persisted state (not process health)")
    reset = commands.add_parser("reset-latch", help="Local inspection only; never restarts equipment")
    reset.add_argument("--confirm", required=True)
    event = commands.add_parser("emit", help="Sign and append a normalized trusted sensor event")
    event.add_argument("--sensor", required=True)
    event.add_argument("--event-file", required=True, help="Unsigned normalized JSON file")
    firewall = commands.add_parser("firewall", help="Generate nftables policy without applying")
    firewall.add_argument("--output", required=True)
    bridge = commands.add_parser("suricata", help="Follow trusted local EVE; require fresh stats")
    bridge.add_argument("--input", required=True)
    bridge.add_argument("--sensor", required=True)
    bridge.add_argument("--upstream-timeout", type=float, default=20)
    demo_parser = commands.add_parser("demo", help="All-mock offline demo; no robot networking")
    demo_parser.add_argument("--project-root", default=str(Path(__file__).resolve().parent.parent))
    digest = commands.add_parser("hash", help="Compute a reviewed local file baseline")
    digest.add_argument("path")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            print(secrets.token_hex(32))
            return 0
        if args.command == "hash":
            with Path(args.path).open("rb") as stream:
                print(hashlib.file_digest(stream, "sha256").hexdigest())
            return 0
        if args.command == "demo":
            demo(args.project_root)
            return 0
        config = load_config(args.config)
        if args.command == "validate":
            print(json.dumps({"valid": True, "targets": [{"asset_id": t.asset_id, "brand": t.brand,
                              "driver": t.driver} for t in config.targets],
                              "all_mock": all(t.driver == "mock" for t in config.targets)}))
        elif args.command == "status":
            print(config.state_file.read_text(encoding="utf-8"))
        elif args.command == "firewall":
            output = Path(args.output).resolve()
            if output in (config.path, config.state_file, config.event_file, config.audit_file, config.mock_file):
                raise ValueError("Firewall output collides with an application file")
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(render_nftables(config), encoding="utf-8", newline="\n")
            print("Generated only; not applied: " + str(output))
        elif args.command == "reset-latch":
            with exclusive_lock(lock_path(config)):
                reset_state(config, args.confirm)
            print("Latch cleared after local acknowledgement. No robot start/reset command was sent.")
        else:
            key = secret_from_env(config.key_env)
            if args.command == "init":
                with exclusive_lock(lock_path(config)):
                    engine = Engine(config, key)
                    engine.close()
                print("State initialized; inspect with status. First initialization requires local review.")
            elif args.command == "run":
                run(config, key)
            elif args.command in ("emit", "suricata"):
                if args.sensor not in config.sensor_ids:
                    raise ValueError("Sensor is not configured")
                if args.command == "emit":
                    data = json.loads(Path(args.event_file).read_text(encoding="utf-8"))
                    event = emit(config.event_file, args.sensor, data, key)
                    print("Appended signed event sequence " + str(event["sequence"]))
                else:
                    if not 1 <= args.upstream_timeout <= 300:
                        raise ValueError("upstream-timeout must be 1..300 seconds")
                    follow_eve(args.input, config, key, args.sensor, args.upstream_timeout)
        return 0
    except KeyboardInterrupt:
        print("Interrupted.", file=sys.stderr)
        return 130
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        # Configuration errors are useful to operators; network errors are sanitized in adapters.
        print(f"ERROR [{type(exc).__name__}]: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
