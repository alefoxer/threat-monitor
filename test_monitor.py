"""Тесты работают без ключа и без сети."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import requests

import monitor as m


class MonitorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events, cls.stats = m.load_events(m.ROOT / "samples/eve.json")

    def setUp(self):
        self.cfg = json.loads((m.ROOT / "config.example.json").read_text(encoding="utf-8"))
        self.info, _ = m.check_cves(self.cfg["cvss"], self.cfg, offline=True)

    def test_log(self):
        self.assertEqual(self.stats["used"], 60)
        self.assertEqual(self.stats["ignored"], 1)

    def test_scores(self):
        rows = m.analyze(self.events, self.cfg, {}, self.info)
        self.assertEqual([r["risk_score"] for r in rows], [86, 57, 49, 30, 15])
        self.assertEqual({r["risk_level"] for r in rows}, set(m.LEVELS))

    def test_dns_minutes(self):
        dns = self.events[self.events.ip == "192.0.2.50"].copy()
        self.assertEqual(m.analyze(dns, self.cfg, {}, {})[0]["dns_peak"], 10)
        dns.loc[dns.index[0], "minute"] = dns.iloc[0].minute.replace(minute=1)
        self.assertEqual(m.analyze(dns, self.cfg, {}, {}), [])

    def test_risk_boundaries(self):
        dns = self.events[self.events.ip == "192.0.2.50"]
        for cuts, level in zip(([16, 20, 25], [15, 20, 25], [10, 15, 25], [5, 10, 15]), m.LEVELS):
            self.cfg["risk_thresholds"] = cuts
            self.assertEqual(m.analyze(dns, self.cfg, {}, {})[0]["risk_level"], level)

    def test_score_limit(self):
        vt = {"example.org": 50}
        self.assertEqual(m.analyze(self.events, self.cfg, vt, self.info)[0]["risk_score"], 100)

    def test_cvss_and_epss(self):
        records = [{"cvss": 9, "epss": 0}, {"cvss": 2, "epss": 1}]
        self.assertEqual(m.risk_points(0, 0, 10, records, 0)["vulnerability"], 36)

    def test_missing_log(self):
        with tempfile.TemporaryDirectory() as folder, self.assertLogs(level="WARNING"):
            events, stats = m.load_events(Path(folder) / "missing.json")
        self.assertEqual(stats["status"], "unavailable")
        self.cfg["cvss_threshold"] = 8
        info, _ = m.check_cves(self.cfg["cvss"], self.cfg, offline=True)
        self.assertEqual(m.analyze(events, self.cfg, {}, info)[0]["cves"], ["CVE-2023-6548"])

    def test_bad_line(self):
        with tempfile.TemporaryDirectory() as folder, self.assertLogs(level="WARNING"):
            path = Path(folder) / "eve.json"
            path.write_bytes(b"\xff\n{\n" + (m.ROOT / "samples/eve.json").read_bytes())
            events, stats = m.load_events(path)
        self.assertEqual((len(events), stats["invalid"]), (60, 2))

    @patch("monitor.requests.get")
    def test_virustotal(self, get):
        self.cfg["virustotal_api_key"] = "test"
        get.return_value.status_code = 200
        get.return_value.json.return_value = {"data": {
            "id": "example.org", "attributes": {"last_analysis_stats": {"malicious": 2}}}}
        vt, status = m.check_domains(self.events, self.cfg)
        self.assertEqual((vt, status, get.call_count), ({"example.org": 2}, "ok", 1))
        rows = m.analyze(self.events, self.cfg, vt, self.info)
        self.assertEqual((rows[0]["ip"], rows[0]["risk_score"]), ("192.0.2.10", 96))
        self.assertTrue(all(not row["checked_domains"] for row in rows[1:]))

    @patch("monitor.requests.get")
    def test_no_key(self, get):
        self.assertEqual(m.check_domains(self.events, self.cfg), ({"example.org": 0}, "sample"))
        self.cfg["log"] = "other.json"
        self.assertEqual(m.check_domains(self.events, self.cfg), ({}, "no_key"))
        get.assert_not_called()

    @patch("monitor.requests.get")
    def test_limit_429(self, get):
        get.return_value.status_code = 429
        self.cfg["virustotal_api_key"] = "test"
        self.assertEqual(m.check_domains(self.events, self.cfg), ({}, "rate_limit_429"))

    @patch("monitor.requests.get", side_effect=requests.Timeout)
    def test_timeout(self, get):
        info, status = m.check_cves(self.cfg["cvss"], self.cfg)
        self.assertEqual((info, status), (self.info, "timeout"))

    @patch("monitor.requests.get", side_effect=requests.ConnectionError)
    def test_connection_error(self, get):
        self.assertEqual(m.check_cves(self.cfg["cvss"], self.cfg)[1], "request_error")

    @patch("monitor.requests.get")
    def test_bad_response(self, get):
        get.return_value.status_code = 200
        get.return_value.json.return_value = {}
        self.assertEqual(m.check_cves(self.cfg["cvss"], self.cfg)[1], "invalid_data")

    @patch("builtins.print")
    def test_actions(self, printer):
        rows = m.analyze(self.events, self.cfg, {}, self.info)
        actions = {r["risk_level"]: m.respond(r, self.cfg) for r in rows}
        self.assertEqual(actions["низкий"], ["logged"])
        self.assertEqual(actions["средний"], ["logged", "console"])
        self.assertEqual(actions["высокий"], ["logged", "console", "email_simulated"])
        self.assertIn("block_simulated", actions["критический"])

    @patch("monitor.smtplib.SMTP_SSL")
    def test_email(self, smtp):
        self.cfg["smtp"].update(host="mail.test", user="a@mail.test", recipient="b@mail.test",
                                password="test")
        self.assertEqual(m.send_email("Проверка", self.cfg), "email_sent")
        smtp.return_value.__enter__.return_value.send_message.assert_called_once()

    @patch("monitor.smtplib.SMTP_SSL", side_effect=OSError)
    def test_email_error(self, smtp):
        self.cfg["smtp"].update(host="mail.test", user="a", recipient="b", password="test")
        with self.assertLogs(level="WARNING"):
            self.assertEqual(m.send_email("Проверка", self.cfg), "email_failed")

    def test_command_line(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            cfg = out / "config.json"
            cfg.write_text(json.dumps({"journal": str(out / "run.log")}), encoding="utf-8")
            subprocess.run([sys.executable, str(m.ROOT / "monitor.py"), "--offline", "--config",
                            str(cfg), "--output", folder, "--dns-threshold", "15"],
                           check=True, capture_output=True, timeout=90)
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(len(report["threats"]), 4)
            self.assertNotIn("virustotal_api_key", report["settings"])
            self.assertIn("192.0.2.10", (out / "run.log").read_text(encoding="utf-8"))
            for name in ("top_ips.png", "risk_levels.png"):
                self.assertEqual((out / name).read_bytes()[:8], b"\x89PNG\r\n\x1a\n")


if __name__ == "__main__":
    unittest.main()
