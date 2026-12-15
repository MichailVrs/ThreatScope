"""Локальное реагирование на полные и предварительные оценки."""

import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path

from src.analyzer import add_reputation, analyze_events
from src.responder import choose_action, respond
from src.risk import add_risk
from src.suricata import load_events
from src.virustotal import load_samples


ROOT = Path(__file__).resolve().parents[1]
THRESHOLDS = {"medium": 25, "high": 50, "critical": 75}


class ResponderTests(unittest.TestCase):
    def setUp(self):
        events = load_events(ROOT / "data/eve.json")
        reports = load_samples(ROOT / "data/virustotal_sample.json")
        self.summary = add_reputation(analyze_events(events, 10, 2), reports)

    def test_four_actions_and_only_three_console_messages(self):
        scored = add_risk(self.summary, THRESHOLDS)
        console = StringIO()
        with self.assertLogs(level="INFO") as log, redirect_stdout(console):
            result = respond(scored)
        self.assertEqual(result.set_index("src_ip")["action"].to_dict(), {
            "192.0.2.10": "log",
            "192.0.2.20": "warn",
            "192.0.2.30": "urgent_review",
            "192.0.2.40": "simulate_block",
        })
        self.assertEqual(len(log.records), 4)
        self.assertIn("192.0.2.10", log.output[-1])
        lines = console.getvalue().splitlines()
        self.assertEqual(len(lines), 3)
        self.assertIn("Имитация блокировки", lines[0])
        self.assertNotIn("192.0.2.10", console.getvalue())

    def test_missing_report_requires_manual_review(self):
        incomplete = self.summary.copy()
        incomplete["malicious"] = None
        console = StringIO()
        with self.assertLogs(level="INFO"), redirect_stdout(console):
            result = respond(add_risk(incomplete, THRESHOLDS))
        self.assertTrue((result["action"] == "manual_review").all())
        self.assertIn("36–86", console.getvalue())
        self.assertNotIn("Имитация блокировки", console.getvalue())
        self.assertEqual(choose_action("Критический", False), "manual_review")

    def test_respects_configured_levels(self):
        scored = add_risk(self.summary, dict(THRESHOLDS, high=65))
        with self.assertLogs(level="INFO"), redirect_stdout(StringIO()):
            result = respond(scored)
        self.assertEqual(result.set_index("src_ip").at["192.0.2.30", "action"], "warn")

    def test_show_all_includes_low_risk_once(self):
        console = StringIO()
        with self.assertLogs(level="INFO"), redirect_stdout(console):
            respond(add_risk(self.summary, THRESHOLDS), show_all=True)
        self.assertEqual(len(console.getvalue().splitlines()), 4)
        self.assertEqual(console.getvalue().count("192.0.2.10"), 1)
