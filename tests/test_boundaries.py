"""Проверки на границах отбора, оценки риска и реагирования."""

import unittest
from unittest.mock import patch

from src.analyzer import analyze_events
from src.notifier import build_message
from src.responder import choose_action
from src.risk import calculate_risk, risk_level
from src.virustotal import fetch_reports


THRESHOLDS = {"medium": 25, "high": 50, "critical": 75}
EVENT = {"src_ip": "192.0.2.10", "timestamp": "2026-12-11T10:00:00+00:00"}


def included_in_email(score, level, action, complete):
    row = {
        "minute": EVENT["timestamp"], "src_ip": EVENT["src_ip"],
        "risk_score": score, "risk_level": level, "risk_complete": complete,
        "action": action, "dns_requests": 10, "alerts": 1, "malicious": 0,
    }
    return build_message({"virustotal_mode": "sample", "results": [row]}) is not None


class BoundaryTests(unittest.TestCase):
    def test_dns_selection_and_score_cap(self):
        for count, flagged, points in [(9, False, 18), (10, True, 20), (11, True, 20)]:
            with self.subTest(count=count):
                events = [dict(EVENT, event_type="dns", dns={"type": "request"}) for _ in range(count)]
                row = analyze_events(events, 10, 2).iloc[0]
                self.assertEqual(bool(row["reason"]), flagged)
                result = calculate_risk(0, None, row["dns_requests"], THRESHOLDS)
                self.assertEqual(result["dns_points"], points)

    def test_alert_selection_and_points(self):
        for severity, flagged, points in [(1, True, 30), (2, True, 20), (3, False, 10),
                                           (4, False, 0), (255, False, 0)]:
            with self.subTest(severity=severity):
                event = dict(EVENT, event_type="alert", alert={"severity": severity})
                row = analyze_events([event], 10, 2).iloc[0]
                self.assertEqual(bool(row["reason"]), flagged)
                result = calculate_risk(0, row["severity"], 0, THRESHOLDS)
                self.assertEqual(result["alert_points"], points)

    def test_reputation_cap(self):
        for count, points in [(9, 45), (10, 50), (11, 50)]:
            with self.subTest(count=count):
                self.assertEqual(calculate_risk(count, None, 0, THRESHOLDS)["vt_points"], points)

    def test_action_and_email_at_each_boundary(self):
        for scores, action, email in [
            ((0, 24), "log", False),
            ((25, 49), "warn", False),
            ((50, 74), "urgent_review", True),
            ((75, 100), "simulate_block", True),
        ]:
            for score in scores:
                with self.subTest(score=score):
                    level = risk_level(score, THRESHOLDS)
                    actual = choose_action(level, True)
                    self.assertEqual(actual, action)
                    self.assertEqual(included_in_email(score, level, actual, True), email)

    def test_incomplete_high_score_requires_review_without_email(self):
        result = calculate_risk(None, 1, 10, THRESHOLDS)
        self.assertEqual((result["risk_score"], result["risk_upper"]), (50, 100))
        level, complete = result["risk_level"], result["risk_complete"]
        action = choose_action(level, complete)
        self.assertEqual(action, "manual_review")
        self.assertFalse(included_in_email(result["risk_score"], level, action, complete))

    @patch("src.virustotal.requests.get")
    def test_request_limit_counts_attempts(self, get):
        get.return_value.status_code = 404
        ips = ["1.1.1.1", "8.8.8.8", "9.9.9.9", "8.8.4.4", "1.0.0.1"]
        for limit in (1, 4):
            with self.subTest(limit=limit), self.assertLogs(level="WARNING"):
                get.reset_mock()
                self.assertEqual(fetch_reports(ips, "test-key", limit), {})
                self.assertEqual(get.call_count, limit)
