"""Контрольные примеры для формулы ThreatScope. Интернет не нужен."""

import unittest
from pathlib import Path

import pandas as pd

from src.analyzer import add_reputation, analyze_events
from src.risk import add_risk, calculate_risk, risk_level, validate_thresholds
from src.suricata import load_events
from src.virustotal import load_samples


ROOT = Path(__file__).resolve().parents[1]
THRESHOLDS = {"medium": 25, "high": 50, "critical": 75}


class RiskTests(unittest.TestCase):
    def test_high_risk_example(self):
        # 192.0.2.30 из учебного журнала. Ожидаем 25 + 20 + 16 = 61.
        result = calculate_risk(malicious=5, severity=2, dns_requests=8, thresholds=THRESHOLDS)
        self.assertEqual(result["risk_score"], 61)
        self.assertEqual(result["risk_level"], "Высокий")

    def test_sample_from_log_to_score(self):
        events = load_events(ROOT / "data/eve.json")
        reports = load_samples(ROOT / "data/virustotal_sample.json")
        summary = add_reputation(analyze_events(events, 10, 2), reports)
        result = add_risk(summary, THRESHOLDS).set_index("src_ip")
        self.assertEqual(result["risk_score"].to_dict(), {
            "192.0.2.10": 6, "192.0.2.20": 32, "192.0.2.30": 61, "192.0.2.40": 100
        })
        self.assertTrue(result["risk_complete"].all())

    def test_level_boundaries(self):
        for score, expected in [
            (0, "Низкий"), (24, "Низкий"), (25, "Средний"), (49, "Средний"),
            (50, "Высокий"), (74, "Высокий"), (75, "Критический"), (100, "Критический")
        ]:
            with self.subTest(score=score):
                self.assertEqual(risk_level(score, THRESHOLDS), expected)

    def test_small_vt_counts_are_included(self):
        for count in (1, 2):
            self.assertEqual(calculate_risk(count, None, 0, THRESHOLDS)["vt_points"], 5 * count)

    def test_caps(self):
        score = calculate_risk(100, 1, 1000, THRESHOLDS)
        self.assertEqual(score["dns_points"], 20)
        self.assertEqual(score["vt_points"], 50)
        self.assertEqual(score["risk_score"], 100)

    def test_missing_report_is_not_zero(self):
        missing = calculate_risk(pd.NA, 2, 8, THRESHOLDS)
        known = calculate_risk(0, 2, 8, THRESHOLDS)
        self.assertFalse(missing["risk_complete"])
        self.assertIsNone(missing["vt_points"])
        self.assertEqual((missing["risk_score"], missing["risk_upper"]), (36, 86))
        self.assertTrue(known["risk_complete"])
        self.assertEqual((known["risk_score"], known["risk_upper"]), (36, 36))

    def test_one_ip_two_minutes_and_repeated_alerts(self):
        events = [
            {"event_type": "alert", "src_ip": "192.0.2.10",
             "timestamp": f"2026-12-11T10:{minute}:00+00:00", "alert": {"severity": priority}}
            for minute, priority in [("00", 3), ("00", 1), ("00", 1), ("01", 2)]
        ]
        reports = {"192.0.2.10": {"malicious": 0, "suspicious": 0}}
        summary = add_reputation(analyze_events(events, 10, 2), reports)
        self.assertEqual(list(add_risk(summary, THRESHOLDS)["risk_score"]), [30, 20])

    def test_custom_boundaries(self):
        custom = dict(THRESHOLDS, high=65)
        validate_thresholds(custom)
        self.assertEqual(calculate_risk(5, 2, 8, custom)["risk_level"], "Средний")

    def test_invalid_boundaries(self):
        for value in (0, 25, 75, 110, "50", None, True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_thresholds(dict(THRESHOLDS, high=value))
