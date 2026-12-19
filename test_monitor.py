"""Тесты без доступа к сети."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import requests

from monitor import analyze, notify, respond, score_risk
from plots import LEVELS, make_plots
from sources import ROOT, check_domains, cvss_score, enrich, load_events


class MonitorTests(unittest.TestCase):
    def setUp(self):
        self.cfg = json.loads((ROOT / "config.example.json").read_text(encoding="utf-8"))
        self.ids = self.cfg["watch_cves"]

    def test_sample_correlation_and_levels(self):
        events, stats = load_events(ROOT / self.cfg["log"])
        info, _ = enrich(self.ids, self.cfg, offline=True)
        threats = analyze(events, info, self.cfg)
        self.assertEqual((stats["used"], stats["ignored"]), (60, 1))
        self.assertEqual([row["risk_score"] for row in threats], [86, 57, 49, 30, 15])
        self.assertEqual(threats[0]["cves"], ["CVE-2023-6548"])
        self.assertEqual({row["risk_level"] for row in threats}, set(LEVELS))
        self.assertNotIn("192.0.2.60", [row["ip"] for row in threats])

    def test_dns_minutes_and_threshold(self):
        events, _ = load_events(ROOT / self.cfg["log"])
        dns = events[events.ip == "192.0.2.50"].copy()
        self.assertEqual(analyze(dns, {}, self.cfg)[0]["dns_peak"], 10)
        dns.loc[dns.index[0], "minute"] = dns.iloc[0].minute.replace(minute=1)
        self.assertEqual(analyze(dns, {}, self.cfg), [])

    def test_score_caps_and_keeps_cvss_epss_together(self):
        records = [{"cvss": 9, "epss": 0}, {"cvss": 2, "epss": 1}]
        self.assertEqual(score_risk(1, 0, records, 10)[0], 46)
        self.assertEqual(score_risk(50, 900, [{"cvss": 10, "epss": 1}], 10)[0], 100)

    def test_cvss_validation(self):
        self.assertEqual(cvss_score({"cvss": {"score": "7.4"}}), 7.4)
        self.assertIsNone(cvss_score({"cvss": {"score": 11}}))
        self.assertIsNone(cvss_score({"cvss3": None}))

    def test_damaged_lines(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "eve.json"
            line = (ROOT / self.cfg["log"]).read_bytes().splitlines()[0]
            path.write_bytes(b"\xff\n{\n{}\n" + line)
            with self.assertLogs(level="WARNING"):
                data, stats = load_events(path)
        self.assertEqual((len(data), stats["invalid"], stats["status"]), (1, 3, "partial"))

    def test_missing_log_still_analyzes_watch_list(self):
        with tempfile.TemporaryDirectory() as folder, self.assertLogs(level="WARNING"):
            events, stats = load_events(Path(folder) / "missing.json")
        self.assertEqual(stats["status"], "unavailable")
        self.cfg["cvss_threshold"] = 8
        info, _ = enrich(self.ids, self.cfg, offline=True)
        result = analyze(events, info, self.cfg)
        self.assertEqual(len(result), 1)
        self.assertIsNone(result[0]["ip"])

    @patch("sources.requests.request")
    def test_virustotal_domain(self, request):
        events, _ = load_events(ROOT / self.cfg["log"])
        self.cfg["virustotal_api_key"] = "test"
        request.return_value.status_code = 200
        request.return_value.json.return_value = {
            "data": {"id": "example.org", "attributes": {"last_analysis_stats": {"malicious": 2}}}
        }
        vt, status = check_domains(events, self.cfg)
        self.assertEqual(status, "ok")
        request.assert_called_once_with(
            "GET",
            "https://www.virustotal.com/api/v3/domains/example.org",
            headers={"x-apikey": "test"},
            timeout=self.cfg["timeout"],
            allow_redirects=False,
        )
        info, _ = enrich(self.ids, self.cfg, offline=True)
        threats = analyze(events, info, self.cfg, vt)
        self.assertEqual(threats[0]["ip"], "192.0.2.10")
        self.assertEqual(threats[0]["risk_score"], 96)
        self.assertEqual(threats[0]["checked_domains"], ["example.org"])
        self.assertTrue(all(not t["checked_domains"] for t in threats[1:]))

    @patch("sources.requests.request")
    def test_virustotal_limits(self, request):
        events, _ = load_events(ROOT / self.cfg["log"])
        self.assertEqual(check_domains(events, self.cfg), ({}, "no_key"))
        self.cfg["virustotal_api_key"] = "test"
        self.assertEqual(check_domains(events, self.cfg, offline=True), ({}, "offline"))
        request.assert_not_called()
        request.return_value.status_code = 429
        with self.assertLogs(level="WARNING"):
            self.assertEqual(check_domains(events, self.cfg), ({}, "rate_limit"))

    @patch("sources.requests.request")
    def test_public_vulners(self, request):
        cve = self.ids[0]
        public = Mock(status_code=200)
        public.json.return_value = {
            "result": {
                "references": {
                    "nvd": [
                        {"id": "NVD:" + self.ids[1], "cvss": {"score": 3}},
                        {"id": "NVD:" + cve, "cvss": {"score": 9.1}},
                    ]
                }
            }
        }
        first = Mock(status_code=200)
        first.json.return_value = {"data": []}
        request.side_effect = [public, first]
        info, status = enrich([cve], self.cfg)
        self.assertEqual(status["Vulners"], "ok")
        self.assertNotIn("headers", request.call_args_list[0].kwargs)
        self.assertEqual(info[cve]["cvss"], 9.1)

    @patch("sources.requests.request")
    def test_vulners_forbidden(self, request):
        first = Mock(status_code=200)
        first.json.return_value = {"data": [{"cve": self.ids[0], "epss": "0.12"}]}
        request.side_effect = [Mock(status_code=403), first]
        with self.assertLogs(level="WARNING"):
            info, status = enrich(self.ids, self.cfg)
        self.assertEqual(status, {"Vulners": "http_403", "FIRST": "ok"})
        self.assertEqual(info[self.ids[0]]["cvss_source"], "Vulners docs")
        self.assertEqual(info[self.ids[0]]["epss"], 0.12)

    @patch("sources.requests.request")
    def test_api_priority(self, request):
        cve = self.ids[0]
        self.cfg["vulners_api_key"] = "test"
        vulners = Mock(status_code=200)
        vulners.json.return_value = {"data": {"documents": {cve: {"cvss": {"score": 9}}}}}
        first = Mock(status_code=200)
        first.json.return_value = {"data": [{"cve": cve, "epss": "0.5"}]}
        request.side_effect = [vulners, first]
        info, status = enrich([cve], self.cfg)
        self.assertEqual(status, {"FIRST": "ok", "Vulners": "ok"})
        self.assertEqual(info[cve]["cvss_source"], "Vulners API")
        self.assertEqual(score_risk(1, 0, [info[cve]], 10)[0], 51)

    @patch("sources.requests.request")
    def test_rate_limit_and_timeout(self, request):
        self.cfg["vulners_api_key"] = "test"
        request.side_effect = [Mock(status_code=429), requests.Timeout()]
        with self.assertLogs(level="WARNING"):
            info, status = enrich(self.ids, self.cfg)
        self.assertEqual(status, {"Vulners": "rate_limit", "FIRST": "timeout"})
        self.assertEqual(info[self.ids[0]]["cvss"], 8.8)
        self.assertIsNone(info[self.ids[0]]["epss"])

    @patch("sources.requests.request", side_effect=requests.ConnectionError())
    def test_connection_error(self, request):
        with self.assertLogs(level="WARNING"):
            _, status = enrich(self.ids, self.cfg)
        self.assertEqual(status["FIRST"], "request_error")

    @patch("monitor.smtplib.SMTP_SSL")
    @patch("builtins.print")
    def test_response_dry_run(self, printer, smtp):
        with self.assertLogs(level="INFO"):
            actions = [
                respond(
                    {"ip": "192.0.2.5", "reasons": [], "risk_level": level, "risk_score": score},
                    self.cfg,
                )
                for level, score in zip(LEVELS, [10, 30, 60, 80])
            ]
        self.assertEqual(actions[0], ["logged"])
        self.assertEqual(actions[1], ["logged", "console"])
        self.assertEqual(actions[2], ["logged", "console", "email_simulated"])
        self.assertIn("block_simulated", actions[3])
        smtp.assert_not_called()

    @patch("monitor.smtplib.SMTP_SSL")
    def test_email(self, smtp):
        settings = {
            "host": "mail.example.test",
            "port": 465,
            "user": "from@example.test",
            "recipient": "to@example.test",
            "password": "test",
        }
        self.assertEqual(notify("Проверка", settings, 3), "email_sent")
        smtp.return_value.__enter__.return_value.send_message.assert_called_once()
        smtp.side_effect = OSError()
        with self.assertLogs(level="WARNING"):
            self.assertEqual(notify("Проверка", settings, 3), "email_failed")

    def test_risk_boundaries(self):
        events, _ = load_events(ROOT / self.cfg["log"])
        dns = events[events.ip == "192.0.2.50"]
        # У этого IP ровно 15 баллов.
        for cuts, level in zip(([16, 20, 25], [15, 20, 25], [10, 15, 25], [5, 10, 15]), LEVELS):
            self.cfg["risk_thresholds"] = cuts
            self.assertEqual(analyze(dns, {}, self.cfg)[0]["risk_level"], level)

    def test_cli_report_and_log(self):
        with tempfile.TemporaryDirectory() as folder:
            out = Path(folder)
            journal = out / "run.log"
            config = out / "config.json"
            config.write_text(json.dumps({"journal": str(journal)}), encoding="utf-8")
            subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "monitor.py"),
                    "--offline",
                    "--config",
                    str(config),
                    "--dns-threshold",
                    "15",
                    "--output",
                    folder,
                ],
                check=True,
                capture_output=True,
                timeout=90,
            )
            report = json.loads((out / "report.json").read_text(encoding="utf-8"))
            self.assertEqual(report["settings"]["dns_threshold"], 15)
            self.assertEqual(len(report["threats"]), 4)
            self.assertIn("block_simulated", report["threats"][0]["actions"])
            self.assertIn("192.0.2.10", journal.read_text(encoding="utf-8"))
            self.assertNotIn("vulners_api_key", report["settings"])
            for name in ("top_ips.png", "risk_levels.png"):
                self.assertGreater((out / name).stat().st_size, 1000)

    def test_empty_charts(self):
        with tempfile.TemporaryDirectory() as folder:
            report = {"settings": self.cfg, "threats": [], "summary": dict.fromkeys(LEVELS, 0)}
            make_plots(report, Path(folder))
            for name in ("top_ips.png", "risk_levels.png"):
                self.assertEqual((Path(folder) / name).read_bytes()[:8], b"\x89PNG\r\n\x1a\n")


if __name__ == "__main__":
    unittest.main()
