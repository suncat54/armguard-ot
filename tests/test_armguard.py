from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from armguard.adapters import NoRedirect, preflight, request_stop
from armguard.cli import CONFIRM, reset_state
from armguard.config import ConfigError, Target, load_config
from armguard.engine import Engine
from armguard.events import EventError, MAX_LINE, secret_from_env, sign_event, verify_event
from armguard.firewall import render_nftables
from armguard.journal import JournalReader, emit
from armguard.storage import atomic_json, exclusive_lock
from armguard.suricata import normalize

ROOT = Path(__file__).resolve().parent.parent
KEY = bytes(range(32))


class Clock:
    def __init__(self):
        self.value = 0.0

    def wall(self):
        return 1000 + self.value

    def monotonic(self):
        return self.value


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.path = self.root / "site.toml"
        self.path.write_text((ROOT / "config" / "example.toml").read_text(encoding="utf-8")
                             .replace("../runtime/", "./runtime/"), encoding="utf-8")
        self.config = load_config(self.path)
        self.clock = Clock()

    def engine(self, clear=True, config=None, sender=None):
        config = config or self.config
        kwargs = {"wall": self.clock.wall, "monotonic": self.clock.monotonic}
        if sender is not None:
            kwargs["sender"] = sender
        if clear:
            initial = Engine(config, KEY, **kwargs)
            initial.close()
            reset_state(config, CONFIRM)
        result = Engine(config, KEY, **kwargs)
        self.addCleanup(result.close)
        return result

    def send(self, engine, data, sequence=None, key=KEY):
        sequence = sequence or engine.state["sequences"].get("ot-sensor-1", 0) + 1
        return engine.consume(json.dumps(sign_event("ot-sensor-1", sequence, data, key, self.clock.wall())))

    def heartbeat(self, engine):
        return self.send(engine, {"kind": "heartbeat", "status": "healthy"})

    def await_ack(self, engine):
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            engine.tick()
            if len(engine.state["acknowledged"]) == len(engine.config.targets):
                return
            time.sleep(.005)
        self.fail("Adapters did not acknowledge in time")


class EventTests(unittest.TestCase):
    def encoded(self, **changes):
        return json.dumps(sign_event(changes.get("sensor", "s"), changes.get("sequence", 1),
                                     {"kind": "heartbeat", "status": "healthy"},
                                     changes.get("key", KEY), changes.get("timestamp", 1000)))

    def verify(self, raw):
        return verify_event(raw, KEY, ("s",), 1000, 30, 3)

    def test_valid_signature(self):
        self.assertEqual(self.verify(self.encoded())["sequence"], 1)

    def test_modified_data_rejected(self):
        raw = json.loads(self.encoded())
        raw["data"]["status"] = "fault"
        with self.assertRaises(EventError):
            self.verify(json.dumps(raw))

    def test_wrong_key_rejected(self):
        with self.assertRaises(EventError):
            self.verify(self.encoded(key=b"x" * 32))

    def test_stale_future_unknown_and_bad_sequence(self):
        for params in ({"timestamp": 969}, {"timestamp": 1004}, {"sensor": "untrusted"},
                       {"sequence": 0}, {"sequence": True}):
            with self.subTest(params=params), self.assertRaises(EventError):
                self.verify(self.encoded(**params))

    def test_duplicate_keys_rejected(self):
        raw = self.encoded().replace('{"version": 1', '{"version": 1, "version": 1')
        with self.assertRaises(EventError):
            self.verify(raw)

    def test_size_limit_and_invalid_json(self):
        for raw in ("x" * (MAX_LINE + 1), "{", "[]", '{"value":NaN}', "[" * 1200):
            with self.subTest(length=len(raw)), self.assertRaises(EventError):
                self.verify(raw)

    def test_key_environment(self):
        with patch.dict(os.environ, {"TEST_ARMGUARD_KEY": KEY.hex()}):
            self.assertEqual(secret_from_env("TEST_ARMGUARD_KEY"), KEY)
        with patch.dict(os.environ, {"TEST_ARMGUARD_KEY": "example-key"}):
            with self.assertRaises(EventError):
                secret_from_env("TEST_ARMGUARD_KEY")


class EngineTests(Fixture):
    def test_first_start_requires_local_inspection(self):
        engine = self.engine(clear=False)
        self.assertTrue(engine.latched)
        self.assertEqual(engine.state["incident"]["reason"], "INITIAL_STARTUP_REVIEW_REQUIRED")
        self.assertFalse(self.config.mock_file.exists())

    def test_allowlisted_flow_is_accepted(self):
        engine = self.engine()
        self.heartbeat(engine)
        self.send(engine, {"kind": "network_connection", "src_ip": "10.42.10.10",
                           "dst_ip": "10.42.20.11", "dst_port": 443, "protocol": "tcp"})
        engine.tick()
        self.assertFalse(engine.latched)

    def test_disallowed_source_port_and_outbound(self):
        cases = [("10.99.0.99", "10.42.20.11", 443),
                 ("10.42.10.10", "10.42.20.11", 502),
                 ("10.42.20.11", "8.8.8.8", 443)]
        for src, dst, port in cases:
            with self.subTest(src=src, dst=dst, port=port):
                engine = self.engine()
                self.send(engine, {"kind": "network_connection", "src_ip": src,
                                   "dst_ip": dst, "dst_port": port, "protocol": "tcp"})
                self.assertEqual(engine.state["incident"]["reason"], "UNAUTHORIZED_FLOW")

    def test_irrelevant_network_is_ignored(self):
        engine = self.engine()
        self.send(engine, {"kind": "network_connection", "src_ip": "192.0.2.1",
                           "dst_ip": "192.0.2.2", "dst_port": 443, "protocol": "tcp"})
        self.assertFalse(engine.latched)

    def test_ids_severity_order(self):
        engine = self.engine()
        self.send(engine, {"kind": "ids_alert", "severity": 3})
        self.assertFalse(engine.latched)
        self.send(engine, {"kind": "ids_alert", "severity": 1})
        self.assertEqual(engine.state["incident"]["reason"], "IDS_ALERT")

    def test_authentication_burst(self):
        engine = self.engine()
        data = {"kind": "auth_failure", "src_ip": "10.42.10.10", "dst_ip": "10.42.20.11"}
        self.send(engine, data)
        self.send(engine, data)
        self.assertFalse(engine.latched)
        self.send(engine, data)
        self.assertEqual(engine.state["incident"]["reason"], "AUTH_FAILURE_BURST")

    def test_authentication_window_expires(self):
        engine = self.engine()
        data = {"kind": "auth_failure", "src_ip": "10.42.10.10", "dst_ip": "10.42.20.11"}
        self.send(engine, data)
        self.send(engine, data)
        self.clock.value = 11
        self.send(engine, data)
        self.assertFalse(engine.latched)

    def test_scan_of_allowed_services_still_latches(self):
        flows = tuple(dataclasses.replace(self.config.flows[0], ports=tuple(range(440, 455))) for _ in [0])
        engine = self.engine(config=dataclasses.replace(self.config, flows=flows))
        for port in range(440, 450):
            self.send(engine, {"kind": "network_connection", "src_ip": "10.42.10.10",
                               "dst_ip": "10.42.20.11", "dst_port": port, "protocol": "tcp"})
        self.assertEqual(engine.state["incident"]["reason"], "PORT_SCAN")

    def test_startup_without_heartbeat(self):
        engine = self.engine()
        self.clock.value = 5.1
        engine.tick()
        self.assertEqual(engine.state["incident"]["reason"], "SENSOR_STARTUP_TIMEOUT")

    def test_heartbeat_loss_and_fault(self):
        engine = self.engine()
        self.heartbeat(engine)
        self.clock.value = 5.1
        engine.tick()
        self.assertEqual(engine.state["incident"]["reason"], "SENSOR_HEARTBEAT_LOST")
        engine = self.engine()
        self.send(engine, {"kind": "heartbeat", "status": "fault"})
        self.assertEqual(engine.state["incident"]["reason"], "SENSOR_FAULT")

    def test_each_sensor_requires_heartbeat(self):
        config = dataclasses.replace(self.config, sensor_ids=("ot-sensor-1", "ot-sensor-2"))
        engine = self.engine(config=config)
        self.heartbeat(engine)
        self.clock.value = 5.1
        self.heartbeat(engine)
        engine.tick()
        self.assertEqual(engine.state["incident"]["reason"], "SENSOR_STARTUP_TIMEOUT")

    def test_replay_rejected_across_restart_and_reset(self):
        engine = self.engine()
        raw = json.dumps(sign_event("ot-sensor-1", 1, {"kind": "heartbeat", "status": "healthy"}, KEY, 1000))
        self.assertTrue(engine.consume(raw))
        self.assertFalse(engine.consume(raw))
        engine.close()
        reset_state(self.config, CONFIRM)
        engine = self.engine(clear=False)
        self.assertFalse(engine.consume(raw))
        self.assertNotIn("ot-sensor-1", engine.last_heartbeat)

    def test_unauthenticated_events_do_not_refresh_heartbeat(self):
        engine = self.engine()
        self.assertFalse(self.send(engine, {"kind": "heartbeat", "status": "healthy"}, key=b"x" * 32))
        self.assertFalse(engine.latched)
        self.clock.value = 5.1
        engine.tick()
        self.assertTrue(engine.latched)

    def test_restart_keeps_incident_and_resends_requests(self):
        engine = self.engine()
        engine.trip("TEST")
        self.await_ack(engine)
        incident = dict(engine.state["incident"])
        engine.close()
        engine = self.engine(clear=False)
        self.assertTrue(engine.latched)
        self.assertEqual(engine.state["incident"], incident)
        self.assertEqual(engine.state["acknowledged"], [])
        self.await_ack(engine)
        records = [json.loads(x) for x in self.config.mock_file.read_text().splitlines()]
        self.assertEqual(len(records), 6)
        self.assertEqual({x["request_id"] for x in records}, {incident["request_id"]})

    def test_corrupt_state_latches(self):
        self.config.state_file.parent.mkdir(parents=True)
        self.config.state_file.write_text('{"broken":', encoding="utf-8")
        engine = self.engine(clear=False)
        self.assertEqual(engine.state["incident"]["reason"], "STATE_CORRUPT")
        backups = list(self.config.state_file.parent.glob("state.json.corrupt-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_text(), '{"broken":')

    def test_malformed_incident_type_latches(self):
        engine = self.engine(clear=False)
        engine.close()
        state = json.loads(self.config.state_file.read_text())
        state["incident"]["request_id"] = 123
        atomic_json(self.config.state_file, state)
        engine = self.engine(clear=False)
        self.assertEqual(engine.state["incident"]["reason"], "STATE_CORRUPT")

    def test_changed_configuration_latches(self):
        engine = self.engine()
        engine.close()
        self.path.write_text(self.path.read_text() + "\n# Reviewed config change\n")
        config = load_config(self.path)
        engine = self.engine(clear=False, config=config)
        self.assertEqual(engine.state["incident"]["reason"], "CONFIG_CHANGED")

    def test_failed_request_retries_with_same_id(self):
        attempts = []

        def sender(target, incident, _):
            attempts.append(incident["request_id"])
            if len(attempts) == 1:
                raise TimeoutError("simulated")
            return True

        config = dataclasses.replace(self.config, targets=self.config.targets[:1])
        engine = self.engine(config=config, sender=sender)
        engine.trip("TEST")
        engine.tick()
        deadline = time.monotonic() + 1
        while not engine.next_retry and time.monotonic() < deadline:
            engine.tick()
            time.sleep(.005)
        self.assertIn(config.targets[0].asset_id, engine.next_retry)
        self.clock.value = 1.1
        self.await_ack(engine)
        self.assertEqual(len(attempts), 2)
        self.assertEqual(len(set(attempts)), 1)

    def test_targets_are_dispatched_independently(self):
        release = threading.Event()
        called = set()
        guard = threading.Lock()

        def sender(target, incident, _):
            with guard:
                called.add(target.asset_id)
            release.wait(1)
            return True

        engine = self.engine(sender=sender)
        self.addCleanup(release.set)
        engine.trip("TEST")
        engine.tick()
        deadline = time.monotonic() + .5
        while len(called) < 3 and time.monotonic() < deadline:
            time.sleep(.005)
        self.assertEqual(len(called), 3)
        release.set()
        self.await_ack(engine)

    def test_integrity_change_and_missing_file(self):
        watched = self.root / "robot-program.txt"
        watched.write_bytes(b"reviewed-program")
        config = dataclasses.replace(self.config, integrity=((watched, hashlib.sha256(watched.read_bytes()).hexdigest()),))
        engine = self.engine(config=config)
        self.heartbeat(engine)
        engine.tick()
        self.assertFalse(engine.latched)
        watched.write_bytes(b"changed")
        self.clock.value = 1.1
        engine.tick()
        self.assertEqual(engine.state["incident"]["reason"], "FILE_INTEGRITY_CHANGED")
        engine.close()
        engine = self.engine(config=config)
        watched.unlink()
        engine.tick()
        self.assertEqual(engine.state["incident"]["reason"], "FILE_INTEGRITY_UNAVAILABLE")

    def test_storage_and_audit_failures_latch(self):
        engine = self.engine()
        with patch("armguard.engine.atomic_json", side_effect=OSError("disk unavailable")):
            self.heartbeat(engine)
            engine.tick()
        self.assertEqual(engine.state["incident"]["reason"], "STATE_UNAVAILABLE")
        engine.close()
        engine = self.engine()
        with patch("armguard.engine.append_json", side_effect=OSError("audit unavailable")):
            engine.audit("test")
            engine.tick()
        self.assertEqual(engine.state["incident"]["reason"], "AUDIT_UNAVAILABLE")

    def test_reset_requires_explicit_local_acknowledgement(self):
        engine = self.engine(clear=False)
        engine.close()
        with self.assertRaises(ValueError):
            reset_state(self.config, "yes")
        reset_state(self.config, CONFIRM)
        state = json.loads(self.config.state_file.read_text())
        self.assertFalse(state["latched"])
        self.assertFalse(self.config.mock_file.exists())


class JournalTests(Fixture):
    def test_monotonic_producer_sequences(self):
        first = emit(self.config.event_file, "ot-sensor-1", {"kind": "heartbeat", "status": "healthy"}, KEY)
        second = emit(self.config.event_file, "ot-sensor-1", {"kind": "heartbeat", "status": "healthy"}, KEY)
        self.assertEqual((first["sequence"], second["sequence"]), (1, 2))

    def test_partial_line_waits_then_completes(self):
        engine = self.engine()
        reader = JournalReader(self.config.event_file)
        self.addCleanup(reader.close)
        event = sign_event("ot-sensor-1", 1, {"kind": "heartbeat", "status": "healthy"}, KEY, 1000)
        encoded = json.dumps(event).encode()
        with self.config.event_file.open("ab") as stream:
            stream.write(encoded[:20])
        reader.poll(engine)
        self.assertFalse(engine.last_heartbeat)
        with self.config.event_file.open("ab") as stream:
            stream.write(encoded[20:] + b"\n")
        reader.poll(engine)
        self.assertIn("ot-sensor-1", engine.last_heartbeat)

    def test_truncated_journal_latches(self):
        engine = self.engine()
        reader = JournalReader(self.config.event_file)
        self.addCleanup(reader.close)
        with self.config.event_file.open("ab") as stream:
            stream.write(b"invalid\n")
        reader.poll(engine)
        self.config.event_file.write_bytes(b"")
        reader.poll(engine)
        self.assertEqual(engine.state["incident"]["reason"], "EVENT_JOURNAL_REPLACED_OR_TRUNCATED")

    def test_oversized_line_latches(self):
        engine = self.engine()
        reader = JournalReader(self.config.event_file)
        self.addCleanup(reader.close)
        with self.config.event_file.open("ab") as stream:
            stream.write(b"x" * (MAX_LINE + 1))
        reader.poll(engine)
        self.assertEqual(engine.state["incident"]["reason"], "EVENT_LINE_TOO_LARGE")

    def test_exclusive_state_lock(self):
        path = self.root / "state.lock"
        with exclusive_lock(path):
            with self.assertRaises(RuntimeError):
                with exclusive_lock(path):
                    self.fail("Second process acquired an exclusive lock")


class ConfigurationAndFirewallTests(Fixture):
    def replace(self, old, new):
        self.path.write_text(self.path.read_text().replace(old, new))
        return load_config(self.path)

    def test_reject_unknown_key(self):
        with self.assertRaises(ConfigError):
            self.replace("poll_interval = 0.1", "poll_interval = 0.1\nmisspelled = true")

    def test_reject_ipv6_protected_network(self):
        with self.assertRaises(ConfigError):
            self.replace("10.42.20.0/24", "2001:db8::/64")

    def test_reject_bad_port(self):
        with self.assertRaises(ConfigError):
            self.replace("ports = [443]", "ports = [70000]")

    def test_reject_path_collision(self):
        with self.assertRaises(ConfigError):
            self.replace("./runtime/audit.jsonl", "./runtime/state.json")

    def test_gateway_requires_https(self):
        text = self.path.read_text().replace('driver = "mock"',
             'driver = "https_gateway"\nurl = "http://example.invalid/stop"\ntoken_env = "GATEWAY_TOKEN"')
        self.path.write_text(text)
        with self.assertRaises(ConfigError):
            load_config(self.path)

    def test_firewall_is_scoped_and_blocks_ipv6(self):
        policy = render_nftables(self.config)
        self.assertIn('iifname "ot0" jump ot_guard', policy)
        self.assertIn('oifname "ot0" jump ot_guard', policy)
        self.assertIn("meta nfproto ipv6 counter drop", policy)
        self.assertIn("sport { 443 } ct state established counter accept", policy)
        self.assertNotIn("ct state established,related accept", policy)
        self.assertNotIn("flush ruleset\n", policy)
        self.assertTrue(policy.rstrip().endswith("}"))

    def test_brand_fragment_has_ten_unique_assets(self):
        import tomllib
        profiles = tomllib.loads((ROOT / "config" / "gateway-targets.example.toml").read_text())["targets"]
        self.assertEqual(len(profiles), 10)
        self.assertEqual(len({p["asset_id"] for p in profiles}), 10)
        self.assertTrue(all(p["driver"] == "https_gateway" for p in profiles))


class AdapterAndBridgeTests(Fixture):
    def test_mock_payload_has_no_start_operation(self):
        target = self.config.targets[0]
        incident = {"request_id": "request-1", "reason": "TEST", "triggered_at": 1000}
        self.assertTrue(request_stop(target, incident, self.config.mock_file))
        record = json.loads(self.config.mock_file.read_text())
        self.assertTrue(record["simulation"])
        self.assertEqual(record["operation"], "protective_stop")

    def test_https_ack_must_match_request(self):
        target = Target("test-asset", "generic", "https_gateway",
                        "https://gateway.example.invalid/v1/stop", "TEST_GATEWAY_TOKEN")
        incident = {"request_id": "request-1", "reason": "TEST", "triggered_at": 1000}
        from unittest.mock import MagicMock
        opener = MagicMock()
        response = opener.open.return_value.__enter__.return_value
        response.status = 200
        with patch.dict(os.environ, {"TEST_GATEWAY_TOKEN": "a" * 48}), \
             patch("armguard.adapters.urllib.request.build_opener", return_value=opener):
            response.read.return_value = b'{"request_id":"wrong","asset_id":"test-asset","accepted":true}'
            with self.assertRaises(ValueError):
                request_stop(target, incident, self.config.mock_file)
            response.read.return_value = b'{"request_id":"request-1","asset_id":"different-asset","accepted":true}'
            with self.assertRaises(ValueError):
                request_stop(target, incident, self.config.mock_file)
            response.read.return_value = b'{"request_id":"request-1","asset_id":"test-asset","accepted":true}'
            self.assertTrue(request_stop(target, incident, self.config.mock_file))
            req = opener.open.call_args.args[0]
            self.assertEqual(req.get_method(), "POST")
            self.assertEqual(json.loads(req.data)["operation"], "protective_stop")

    def test_redirect_is_rejected(self):
        with self.assertRaises(ValueError):
            NoRedirect().redirect_request(None, None, 302, "", {}, "https://elsewhere.invalid")

    def test_gateway_token_required(self):
        config = dataclasses.replace(self.config, targets=(Target("test", "generic", "https_gateway",
                             "https://example.invalid", "MISSING_ARMGUARD_TOKEN"),))
        with patch.dict(os.environ, {"MISSING_ARMGUARD_TOKEN": ""}):
            with self.assertRaises(ValueError):
                preflight(config)

    def test_eve_alert_and_flow_normalization(self):
        self.assertEqual(normalize({"event_type": "alert", "alert": {"severity": 1, "signature_id": 42}}),
                         {"kind": "ids_alert", "severity": 1, "rule_id": "42"})
        flow = normalize({"event_type": "flow", "src_ip": "10.42.10.10", "dest_ip": "10.42.20.11",
                          "dest_port": 443, "proto": "TCP"})
        self.assertEqual(flow["kind"], "network_connection")
        self.assertEqual(flow["protocol"], "tcp")
        self.assertIsNone(normalize({"event_type": "dns"}))


if __name__ == "__main__":
    unittest.main()
