"""Проверки настроек и сбоев в отдельной временной папке, без доступа к API."""

import json
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import requests

import main


ROOT = Path(__file__).resolve().parents[1]


class ReliabilityTests(unittest.TestCase):
    def setUp(self):
        # Проверяем замену файлов на том же диске, где лежит проект.
        directory = TemporaryDirectory(dir=ROOT)
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        # Настройки пользователя могут меняться между запусками тестов.
        self.config = {
            "suricata_log": str(ROOT / "data/eve.json"),
            "virustotal_sample": str(ROOT / "data/virustotal_sample.json"),
            "output_dir": "output",
            "virustotal_max_requests": 4,
            "virustotal_timeout_seconds": 10,
            "dns_requests_per_minute": 10,
            "max_alert_severity": 2,
            "risk_thresholds": {"medium": 25, "high": 50, "critical": 75},
        }
        self.settings = self.root / "test.json"
        self.write_config()
        self.output = self.root / "output"
        self.report = self.output / "report.json"

    def write_config(self):
        self.settings.write_text(json.dumps(self.config), encoding="utf-8-sig")

    def run_program(self, *args):
        with (
            patch.object(main, "ROOT", self.root),
            patch("main.setup_logging", return_value=True),
            redirect_stdout(StringIO()),
            self.assertLogs(level="INFO") as messages,
        ):
            status = main.main(["--config", "test.json", *args])
        self.messages = "\n".join(messages.output)
        return status

    def test_command_line_overrides_only_one_run(self):
        original = self.settings.read_bytes()
        status = self.run_program("--dns-limit", "6", "--severity-limit", "1",
                                  "--output", "experiment")
        self.assertEqual(status, 0)
        path = self.root / "experiment/report.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(data["suricata_thresholds"],
                         {"dns_requests_per_minute": 6, "max_alert_severity": 1})
        rows = {row["src_ip"]: row for row in data["results"]}
        self.assertEqual(rows["192.0.2.20"]["reason"], "частые DNS-запросы")
        self.assertEqual(rows["192.0.2.20"]["risk_score"], 32)
        self.assertEqual(rows["192.0.2.30"]["reason"], "частые DNS-запросы")
        self.assertEqual(self.settings.read_bytes(), original)
        self.assertFalse(self.output.exists())

    def test_bad_settings_stop_before_analysis(self):
        for value in ("{", "[]", "{}", "null"):
            with self.subTest(value=value):
                self.settings.write_text(value, encoding="utf-8")
                self.assertEqual(self.run_program(), 2)
        for key, value in (("output_dir", " "), ("virustotal_max_requests", 5),
                           ("virustotal_timeout_seconds", True), ("max_alert_severity", 256)):
            with self.subTest(key=key):
                with patch.dict(self.config, {key: value}):
                    self.write_config()
                    self.assertEqual(self.run_program(), 2)
        self.write_config()
        self.assertEqual(self.run_program("--dns-limit", "0"), 2)
        self.assertFalse(self.output.exists())

    def test_missing_and_empty_log_preserve_previous_report(self):
        self.output.mkdir()
        self.report.write_bytes(b"previous")
        (self.root / "empty.json").touch()
        for name in ("missing.json", "empty.json"):
            with self.subTest(name=name):
                self.assertEqual(self.run_program("--log", name), 1)
                self.assertEqual(self.report.read_bytes(), b"previous")

    def test_damaged_lines_and_missing_reputation(self):
        event = (ROOT / "data/eve_public.json").read_bytes().strip()
        lines = [event, b"{", b"\xff", b'{"event_type":"dns"}', event]
        (self.root / "mixed.json").write_bytes(b"\n".join(lines))
        self.config["virustotal_sample"] = "missing.json"
        self.write_config()
        self.assertEqual(self.run_program("--log", "mixed.json"), 0)
        data = json.loads(self.report.read_text(encoding="utf-8"))
        self.assertEqual(data["totals"]["dns_requests"], 2)
        self.assertEqual(data["totals"]["incomplete"], 1)
        self.assertEqual(data["results"][0]["action"], "manual_review")

    @patch("main.read_api_key", return_value="test-key")
    @patch("src.virustotal.requests.get", side_effect=requests.ConnectionError)
    def test_connection_error_keeps_local_analysis(self, get, read_key):
        self.config["virustotal_timeout_seconds"] = 3
        self.write_config()
        status = self.run_program("--live", "--log", str(ROOT / "data/eve_public.json"))
        self.assertEqual(status, 0)
        self.assertEqual(get.call_args.kwargs["timeout"], 3)
        row = json.loads(self.report.read_text(encoding="utf-8"))["results"][0]
        self.assertIsNone(row["malicious"])
        self.assertEqual((row["risk_score"], row["risk_upper"]), (2, 52))
        self.assertEqual(row["action"], "manual_review")

    @patch("main.notify")
    def test_email_disabled_by_default(self, notify):
        self.assertEqual(self.run_program(), 0)
        notify.assert_not_called()

    @patch("src.notifier.send_message", side_effect=TimeoutError)
    def test_mail_timeout_preserves_reports(self, send):
        self.assertEqual(self.run_program("--email"), 3)
        send.assert_called_once()
        self.assertIn("TimeoutError", self.messages)
        for name in ("report.json", "top_ips.png", "risk_distribution.png"):
            self.assertTrue((self.output / name).is_file())

    def test_failed_export_restores_previous_chart(self):
        self.output.mkdir()
        chart = self.output / "top_ips.png"
        chart.write_bytes(b"previous")
        # Папка с именем второго графика мешает записать новый файл.
        (self.output / "risk_distribution.png").mkdir()
        self.assertEqual(self.run_program(), 1)
        self.assertIn("Вместо файла найдена папка", self.messages)
        self.assertEqual(chart.read_bytes(), b"previous")
        self.assertFalse(self.report.exists())
