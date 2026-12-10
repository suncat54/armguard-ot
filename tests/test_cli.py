"""Real subprocess tests with mock targets, local journals, and no robot networking."""
from __future__ import annotations

import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path

from armguard.config import load_config
from armguard.journal import emit

ROOT = Path(__file__).resolve().parent.parent


class CLIIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.path = self.directory / "site.toml"
        self.path.write_text((ROOT / "config" / "example.toml").read_text(encoding="utf-8")
                             .replace("../runtime/", "./runtime/"), encoding="utf-8")
        self.config = load_config(self.path)
        self.key = secrets.token_bytes(32)
        self.env = {**os.environ, "ARMGUARD_EVENT_KEY": self.key.hex(), "PYTHONUTF8": "1"}

    def command(self, *args):
        return [sys.executable, "-m", "armguard", "--config", str(self.path), *args]

    def invoke(self, *args):
        result = subprocess.run(self.command(*args), cwd=ROOT, env=self.env, capture_output=True,
                                text=True, encoding="utf-8", timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result.stdout

    def start(self, *args):
        process = subprocess.Popen(self.command(*args), cwd=ROOT, env=self.env,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        def cleanup():
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

        self.addCleanup(cleanup)
        return process

    def wait_for(self, predicate):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            try:
                if predicate():
                    return
            except (OSError, ValueError, KeyError):
                pass
            time.sleep(.025)
        self.fail("Expected subprocess state was not reached")

    def state(self):
        return json.loads(self.config.state_file.read_text())

    def prepare(self):
        self.invoke("init")
        self.assertTrue(self.state()["latched"])
        self.invoke("reset-latch", "--confirm", "LOCAL_INSPECTION_COMPLETE")
        self.assertFalse(self.state()["latched"])

    def test_full_monitor_and_local_producer(self):
        self.prepare()
        process = self.start("run")
        self.invoke("emit", "--sensor", "ot-sensor-1", "--event-file", str(ROOT / "examples" / "heartbeat.json"))
        self.wait_for(lambda: self.state()["sequences"].get("ot-sensor-1") == 1)
        self.assertFalse(self.state()["latched"])
        self.invoke("emit", "--sensor", "ot-sensor-1", "--event-file", str(ROOT / "examples" / "unauthorized-flow.json"))
        self.wait_for(lambda: len(self.state()["acknowledged"]) == 3)
        self.assertIsNone(process.poll())
        self.assertEqual(self.state()["incident"]["reason"], "UNAUTHORIZED_FLOW")
        records = [json.loads(x) for x in self.config.mock_file.read_text().splitlines()]
        self.assertEqual(len(records), 3)
        self.assertTrue(all(x["simulation"] for x in records))
        self.assertNotIn(self.key.hex(), self.config.audit_file.read_text())

    def test_suricata_bridge_stats_then_alert(self):
        self.prepare()
        eve = self.directory / "eve.json"
        stats = {"timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "stats",
                 "stats": {"uptime": 1, "capture": {"kernel_drops": 0}}}
        eve.write_text(json.dumps(stats) + "\n", encoding="utf-8")
        monitor = self.start("run")
        bridge = self.start("suricata", "--input", str(eve), "--sensor", "ot-sensor-1")
        self.wait_for(lambda: self.state()["sequences"].get("ot-sensor-1", 0) >= 1)
        self.assertFalse(self.state()["latched"])
        alert = {"timestamp": datetime.now(timezone.utc).isoformat(), "event_type": "alert",
                 "alert": {"severity": 1, "signature_id": 42}}
        with eve.open("a", encoding="utf-8") as stream:
            stream.write(json.dumps(alert) + "\n")
        self.wait_for(lambda: len(self.state()["acknowledged"]) == 3)
        self.assertIsNone(monitor.poll())
        self.assertIsNone(bridge.poll())
        self.assertEqual(self.state()["incident"]["reason"], "IDS_ALERT")

    def test_validate_requires_no_event_secret(self):
        self.env.pop("ARMGUARD_EVENT_KEY")
        result = json.loads(self.invoke("validate"))
        self.assertTrue(result["valid"])
        self.assertTrue(result["all_mock"])
        self.assertFalse(self.config.state_file.exists())

    def test_heartbeat_loss_in_running_process(self):
        # Use a short configured timeout to exercise the actual loop without waiting five seconds.
        self.path.write_text(self.path.read_text().replace("heartbeat_timeout = 5", "heartbeat_timeout = 0.3"))
        self.config = load_config(self.path)
        self.prepare()
        emit(self.config.event_file, "ot-sensor-1", {"kind": "heartbeat", "status": "healthy"}, self.key)
        self.start("run")
        self.wait_for(lambda: len(self.state()["acknowledged"]) == 3)
        self.assertEqual(self.state()["incident"]["reason"], "SENSOR_HEARTBEAT_LOST")


if __name__ == "__main__":
    unittest.main()
