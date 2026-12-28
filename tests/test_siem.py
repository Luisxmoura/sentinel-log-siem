"""Unit and integration tests for Sentinel Log SIEM."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
from pathlib import Path
from urllib.request import Request, urlopen

from sentinel_siem.parsers import parse_line, parse_logs
from sentinel_siem.rules import DETECTION_RULES, DetectionEngine
from sentinel_siem.server import SIEMServer
from sentinel_siem.storage import SIEMStorage


class TestParsers(unittest.TestCase):
    def test_parse_ssh_failed(self) -> None:
        line = "Dec 28 03:14:05 host1 sshd[123]: Failed password for invalid user admin from 198.51.100.10 port 50000 ssh2"
        evt = parse_line(line, default_year=2026)
        self.assertIsNotNone(evt)
        self.assertEqual(evt.source, "ssh")
        self.assertEqual(evt.event_type, "ssh_failed")
        self.assertEqual(evt.source_ip, "198.51.100.10")
        self.assertEqual(evt.username, "admin")

    def test_parse_nginx_combined(self) -> None:
        line = '203.0.113.5 - - [28/Dec/2026:10:00:00 +0000] "GET /login?id=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"'
        evt = parse_line(line)
        self.assertIsNotNone(evt)
        self.assertEqual(evt.source, "nginx")
        self.assertEqual(evt.method, "GET")
        self.assertEqual(evt.path, "/login?id=1")
        self.assertEqual(evt.status_code, 200)
        self.assertEqual(evt.user_agent, "Mozilla/5.0")

    def test_parse_firewall_ufw(self) -> None:
        line = "Dec 28 10:00:00 fw kernel: [UFW BLOCK] IN=eth0 SRC=203.0.113.7 DST=192.0.2.1 PROTO=TCP SPT=1234 DPT=22"
        evt = parse_line(line, default_year=2026)
        self.assertIsNotNone(evt)
        self.assertEqual(evt.source, "firewall")
        self.assertEqual(evt.event_type, "fw_block")
        self.assertEqual(evt.dest_port, 22)
        self.assertEqual(evt.source_ip, "203.0.113.7")

    def test_parse_json(self) -> None:
        line = json.dumps({
            "timestamp": "2026-12-28T12:00:00Z",
            "source": "nginx",
            "event_type": "http_request",
            "source_ip": "192.0.2.42",
            "method": "GET",
            "path": "/search?q=test",
            "status_code": 200,
        })
        evt = parse_line(line)
        self.assertIsNotNone(evt)
        self.assertEqual(evt.source_ip, "192.0.2.42")
        self.assertEqual(evt.status_code, 200)


class TestDetectionEngine(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = DetectionEngine()

    def test_all_ten_rules_fire_on_mixed_attack(self) -> None:
        sample = Path(__file__).resolve().parent.parent / "samples" / "mixed_attack.log"
        events = parse_logs(sample.read_text(encoding="utf-8"), default_year=2026)
        alerts = self.engine.evaluate(events)
        rule_ids = {a.rule_id for a in alerts}
        self.assertEqual(rule_ids, set(DETECTION_RULES.keys()))

    def test_ssh_brute_force_severity_escalation(self) -> None:
        lines_5 = [
            f"Dec 28 12:00:0{i} h sshd[1]: Failed password for root from 198.51.100.1 port 1000{i} ssh2"
            for i in range(5)
        ]
        alerts_5 = self.engine.evaluate(parse_logs(lines_5, default_year=2026))
        bf_5 = [a for a in alerts_5 if a.rule_id == "SSH_BRUTE_FORCE"][0]
        self.assertEqual(bf_5.severity, "HIGH")

        lines_10 = [
            f"Dec 28 12:00:{i:02d} h sshd[1]: Failed password for root from 198.51.100.1 port 100{i:02d} ssh2"
            for i in range(10)
        ]
        alerts_10 = self.engine.evaluate(parse_logs(lines_10, default_year=2026))
        bf_10 = [a for a in alerts_10 if a.rule_id == "SSH_BRUTE_FORCE"][0]
        self.assertEqual(bf_10.severity, "CRITICAL")

    def test_no_false_positive_on_benign_traffic(self) -> None:
        benign = [
            "Dec 28 14:00:00 h sshd[1]: Accepted publickey for alice from 192.0.2.5 port 50000 ssh2",
            '192.0.2.5 - - [28/Dec/2026:14:00:01 +0000] "GET /index.html HTTP/1.1" 200 2048 "-" "Mozilla/5.0"',
            '192.0.2.5 - - [28/Dec/2026:14:00:02 +0000] "GET /about HTTP/1.1" 200 1024 "-" "Mozilla/5.0"',
        ]
        alerts = self.engine.evaluate(parse_logs(benign, default_year=2026))
        self.assertEqual(alerts, [])


class TestStorageAndAPI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self._tmpdir.name) / "test.db")
        self.storage = SIEMStorage(self.db_path)
        self.server = SIEMServer(("127.0.0.1", 0), self.storage)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)
        self.storage.close()
        self._tmpdir.cleanup()

    def test_deduplication_and_triage_lifecycle(self) -> None:
        base = f"http://127.0.0.1:{self.port}"

        # Dashboard HTML + security headers
        with urlopen(f"{base}/") as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
            self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
            self.assertIn("Sentinel", resp.read().decode("utf-8"))

        # Ingest attack log twice -> deduplicated alerts
        sample_text = (Path(__file__).resolve().parent.parent / "samples" / "mixed_attack.log").read_text(encoding="utf-8")
        req = Request(
            f"{base}/api/ingest",
            data=json.dumps({"logs": sample_text}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urlopen(req) as resp:
            self.assertEqual(resp.status, 201)
            body = json.loads(resp.read().decode("utf-8"))
            self.assertGreater(body["ingested"], 20)
            self.assertEqual(body["alerts_created"], 11)

        with urlopen(req) as resp:
            body2 = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(body2["alerts_created"], 0)

        # Stats
        with urlopen(f"{base}/api/stats") as resp:
            stats = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(stats["total_alerts"], 11)

        # Alerts + PATCH triage
        with urlopen(f"{base}/api/alerts?severity=CRITICAL") as resp:
            data = json.loads(resp.read().decode("utf-8"))
            self.assertGreaterEqual(data["count"], 1)
            alert_id = data["alerts"][0]["id"]

        patch_req = Request(
            f"{base}/api/alerts/{alert_id}",
            data=json.dumps({"status": "investigating", "notes": "Escalated to Tier 2"}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PATCH",
        )
        with urlopen(patch_req) as resp:
            updated = json.loads(resp.read().decode("utf-8"))["alert"]
            self.assertEqual(updated["status"], "investigating")
            self.assertEqual(updated["notes"], "Escalated to Tier 2")

        # Export CSV & JSON
        with urlopen(f"{base}/api/export?format=csv") as resp:
            csv_data = resp.read().decode("utf-8")
            self.assertIn("mitre_id", csv_data)
            self.assertIn("T1110.001", csv_data)

        with urlopen(f"{base}/api/export?format=json") as resp:
            json_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(len(json_data["alerts"]), 11)


if __name__ == "__main__":
    unittest.main()
