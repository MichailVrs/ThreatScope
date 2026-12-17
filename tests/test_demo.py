"""Проверки воспроизводимости демонстрации и анализа нескольких минут."""

import json
import unittest
from collections import Counter
from pathlib import Path

from src.analyzer import add_reputation, analyze_events
from src.risk import add_risk
from src.suricata import load_events
from src.virustotal import load_samples
from tools.generate_demo import build_events, build_reports


DATA = Path(__file__).resolve().parents[1] / "data"


class DemoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.events = load_events(DATA / "eve_demo.json")
        cls.reports = load_samples(DATA / "virustotal_demo.json")
        summary = analyze_events(cls.events, dns_limit=10, severity_limit=2)
        cls.scores = add_risk(add_reputation(summary, cls.reports),
                              {"medium": 25, "high": 50, "critical": 75})

    def test_generator_reproduces_both_files(self):
        self.assertEqual(self.events, build_events())
        raw = (DATA / "virustotal_demo.json").read_text(encoding="utf-8")
        self.assertEqual(json.loads(raw), build_reports())
        times = [event["timestamp"] for event in self.events]
        self.assertEqual(times, sorted(times))

    def test_http_events_do_not_affect_dns_or_risk(self):
        counts = Counter(event["event_type"] for event in self.events)
        self.assertEqual(counts, {"dns": 410, "alert": 12, "http": 66})
        self.assertEqual(self.scores["dns_requests"].sum(), counts["dns"])
        self.assertEqual(self.scores["alerts"].sum(), counts["alert"])
        self.assertEqual(self.scores["minute"].nunique(), 20)
        self.assertEqual(self.scores["src_ip"].nunique(), 24)
        self.assertTrue(self.scores["risk_complete"].all())
        self.assertFalse(self.scores.duplicated(["minute", "src_ip"]).any())
        self.assertEqual(self.scores["risk_level"].value_counts().to_dict(),
                         {"Низкий": 93, "Средний": 13, "Высокий": 7, "Критический": 2})

    def test_same_ip_changes_risk_while_reputation_is_constant(self):
        rows = self.scores[self.scores["src_ip"] == "192.0.2.83"]
        rows = rows[rows["minute"].dt.minute.between(6, 9)].sort_values("minute")
        self.assertEqual(rows["malicious"].tolist(), [6, 6, 6, 6])
        self.assertEqual(rows["risk_score"].tolist(), [34, 64, 80, 36])

    def test_frequent_queries_can_still_have_low_risk(self):
        rows = self.scores[self.scores["src_ip"] == "192.0.2.196"]
        peak = rows.loc[rows["dns_requests"].idxmax()]
        self.assertEqual(peak["dns_requests"], 14)
        self.assertTrue(peak["reason"])
        self.assertEqual(peak["risk_score"], 20)
        self.assertEqual(peak["risk_level"], "Низкий")
